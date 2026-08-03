"""
detectors/gnn_analyzer/bytecode_analyzer.py

GNN analyzer for closed-source (bytecode-only) contracts.

Loads the bytecode-trained CalyxGNN checkpoint and runs inference on a bytecode
hex string by first converting it to a CFG graph via BytecodeGraphBuilder.

Checkpoint (changed 2026-08-02)
------------------------------
Defaults to `bytecode_model_grouped.pt` — the leakage-controlled checkpoint
(F1 = 0.710). It previously defaulted to `bytecode_model.pt`, whose F1 = 0.878
came from a random split with 87.9% incident overlap between train and val. The
docs had already designated the grouped checkpoint as production; this module
had not been updated, so the shipped pipeline was running on the inflated model.

Calibration
-----------
Raw sigmoid output is badly miscalibrated on out-of-distribution contracts: mean
score 0.662 on legitimate infrastructure (WETH, routers, pools), so the default
0.5 cut flags 71% of them. `models/checkpoints/ood_calibration.json`, produced by
`scripts/calibrate_threshold.py`, carries a Platt fit and a recommended operating
point measured on post-training-scrape incidents.

`analyze()` therefore returns both numbers:

    exploit_probability     — calibrated, safe for display and for a 0.5 cut
    exploit_probability_raw — the untouched sigmoid, for continuity with prior
                              measurements and for anything that re-thresholds

If the calibration artifact is absent, the raw score is passed through unchanged
and `calibrated` is False.

Usage:
    from detectors.gnn_analyzer.bytecode_analyzer import BytecodeGNNAnalyzer

    analyzer = BytecodeGNNAnalyzer()
    result   = analyzer.analyze("0x6080604052...")
    # result["exploit_probability"]      → float [0, 1], calibrated
    # result["exploit_probability_raw"]  → float [0, 1], uncalibrated
    # result["risk_level"]               → "HIGH" | "MEDIUM" | "LOW"
    # result["block_count"]              → int
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Union

import torch

from models.gnn.model import CalyxGNN
from models.gnn.bytecode_graph_builder import BytecodeGraphBuilder

_CKPT_DIR = Path(__file__).resolve().parents[2] / "models" / "checkpoints"

DEFAULT_CHECKPOINT = _CKPT_DIR / "bytecode_model_grouped.pt"
DEFAULT_CALIBRATION = _CKPT_DIR / "ood_calibration.json"

_EPS = 1e-6


class BytecodeGNNAnalyzer:
    """
    GNN inference wrapper for bytecode-derived CFG graphs.

    Falls back gracefully if the checkpoint is missing — returns a neutral
    0.5 probability so the rest of the pipeline can still produce a risk score.
    """

    def __init__(
        self,
        checkpoint_path: Union[str, Path] = DEFAULT_CHECKPOINT,
        calibration_path: Union[str, Path, None] = DEFAULT_CALIBRATION,
    ):
        self._builder   = BytecodeGraphBuilder()
        self._available = False
        self.model      = CalyxGNN()

        self._platt: "tuple[float, float] | None" = None
        self.calibration: dict = {}
        if calibration_path is not None:
            calp = Path(calibration_path)
            if calp.exists():
                self.calibration = json.loads(calp.read_text())
                p = self.calibration.get("platt") or {}
                if "a" in p and "b" in p:
                    self._platt = (float(p["a"]), float(p["b"]))

        # Band edges, on whichever scale analyze() will emit.
        thr_raw = self.calibration.get("threshold_raw")
        if self._platt is not None and thr_raw is not None:
            self._high_cut = self._calibrate(float(thr_raw))
            self._medium_cut = self._calibrate(0.5)
        else:
            self._high_cut, self._medium_cut = 0.5, 0.25

        cp = Path(checkpoint_path)
        if not cp.exists():
            import warnings
            warnings.warn(
                f"BytecodeGNNAnalyzer: checkpoint not found at {cp}. "
                "Run models/gnn/bytecode_train.py to generate it. "
                "Returning neutral 0.5 probability until then."
            )
            return

        checkpoint = torch.load(cp, map_location="cpu", weights_only=False)
        self.model.load_state_dict(checkpoint["model_state_dict"])
        self.model.eval()
        self._available = True

    def analyze(self, bytecode_hex: str) -> dict:
        """
        Convert bytecode to a CFG graph and run GNN inference.

        Returns:
            {
                "exploit_probability":     float,   # calibrated when available
                "exploit_probability_raw": float,
                "risk_level":              "HIGH" | "MEDIUM" | "LOW",
                "block_count":             int,
                "edge_count":              int,
                "available":               bool,  # False if checkpoint missing
                "calibrated":              bool,  # False if artifact missing
            }
        """
        graph = self._builder.build_graph(bytecode_hex)
        block_count = graph["num_nodes"]
        edge_count  = graph["num_edges"]

        if not self._available:
            return {
                "exploit_probability":     0.5,
                "exploit_probability_raw": 0.5,
                "risk_level": "MEDIUM",
                "block_count": block_count,
                "edge_count":  edge_count,
                "available":   False,
                "calibrated":  False,
            }

        node_features = torch.tensor(
            [n["features"] for n in graph["nodes"]], dtype=torch.float32
        )
        edges = graph["edge_index"]
        if edges:
            edge_index = torch.tensor(edges, dtype=torch.long).t().contiguous()
        else:
            edge_index = torch.zeros((2, 0), dtype=torch.long)

        batch = torch.zeros(node_features.size(0), dtype=torch.long)

        result = self.model.predict(node_features, edge_index, batch)
        pred   = result[0]

        raw = float(pred["exploit_probability"])
        prob = self._calibrate(raw)

        return {
            "exploit_probability":     round(prob, 4),
            "exploit_probability_raw": round(raw, 4),
            "risk_level":              self._risk_level(prob),
            "block_count":             block_count,
            "edge_count":              edge_count,
            "available":               True,
            "calibrated":              self._platt is not None,
        }

    def _calibrate(self, raw: float) -> float:
        """Platt-scale the raw sigmoid onto a usable probability scale.

        Identity when no calibration artifact is loaded.
        """
        if self._platt is None:
            return raw
        a, b = self._platt
        p = min(max(raw, _EPS), 1.0 - _EPS)
        z = math.log(p / (1.0 - p))
        return 1.0 / (1.0 + math.exp(-(a * z + b)))

    def _risk_level(self, prob: float) -> str:
        """Bands derived from measurement, not from round numbers.

        `CalyxGNN.predict` bands the raw score at 0.8 / 0.5. Those cut points
        were never measured against out-of-distribution input, where the raw
        score averages 0.662 on legitimate infrastructure — so nearly everything
        landed in MEDIUM or above.

        The bands here come from `scripts/calibrate_threshold.py`:

            HIGH   — at or above the measured operating point (the Youden-optimal
                     raw threshold, nested-LOO estimate: recall 48%, FP 8%).
            MEDIUM — above the old shipping default of raw 0.5 but below the
                     measured operating point. This band means "the previous
                     threshold would have warned here and the calibrated one
                     does not", which is advisory, not a detection.
            LOW    — below both.

        Falls back to 0.5 / 0.25 on the raw scale when no artifact is loaded.
        """
        return ("HIGH" if prob >= self._high_cut
                else "MEDIUM" if prob >= self._medium_cut
                else "LOW")
