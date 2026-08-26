# detectors/gnn_analyzer/analyzer.py
"""
GNN analyzer wrapper
Loads trained CalyxGNN checkpoint and runs inference on a single graph dict.

Note: the source-code GNN configuration this wrapper was originally written for is
**withdrawn** — its reported F1 = 0.859 was the always-predict-exploit baseline, and
neither `best_model.pt` nor `data/datasets/processed/` exists in this repository.
See docs/RESULTS.md#withdrawn-the-source-code-gnn-result. The class itself is a generic
CalyxGNN wrapper and is used with the bytecode checkpoint below.

Expected graph_data format:
{
    "nodes": [{"features": [float x 16]}, ...],
    "edge_index": [[src, dst], ...],   # may be empty
    "label": 0 | 1                     # optional, used for evaluation only
}
"""
import torch
from pathlib import Path
from typing import Union
from models.gnn.model import CalyxGNN


# The leakage-controlled checkpoint. This defaulted to `bytecode_model.pt` — the
# random-split model whose evaluation was inflated by 81.5% incident overlap — which
# is the same defect corrected in `bytecode_analyzer.py` on 2026-08-02.
# See docs/AUDIT_LOG.md, finding 3.
DEFAULT_CHECKPOINT = (
    Path(__file__).resolve().parents[2]
    / "models" / "checkpoints" / "bytecode_model_grouped.pt"
)


class GNNAnalyzer:
    def __init__(self, checkpoint_path: Union[str, Path] = DEFAULT_CHECKPOINT):
        self.model = CalyxGNN()
        checkpoint = torch.load(checkpoint_path, map_location="cpu", weights_only=False)
        self.model.load_state_dict(checkpoint["model_state_dict"])
        self.model.eval()

    def analyze(self, graph_data: dict) -> dict:
        """
        Run inference on a single graph.

        Returns:
            {
                "exploit_probability": float,   # 0.0 – 1.0
                "risk_level": "HIGH" | "MEDIUM" | "LOW"
            }
        """
        node_features = torch.tensor(
            [n["features"] for n in graph_data["nodes"]], dtype=torch.float32
        )  # [N, 16]

        edges = graph_data.get("edge_index", [])
        if edges:
            edge_index = torch.tensor(edges, dtype=torch.long).t().contiguous()  # [2, E]
        else:
            edge_index = torch.zeros((2, 0), dtype=torch.long)

        batch = torch.zeros(node_features.size(0), dtype=torch.long)  # single graph

        results = self.model.predict(node_features, edge_index, batch)
        return results[0]  # predict() returns a list; one graph → first element
