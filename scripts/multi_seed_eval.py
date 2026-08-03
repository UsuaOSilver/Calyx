#!/usr/bin/env python3
"""
scripts/multi_seed_eval.py

Report the leakage-controlled bytecode GNN as a distribution rather than a point.

Why
---
`docs/RESULTS.md` quotes F1 = 0.710 from a single run at a single seed. A single
seed is not a measurement — it is one draw from a distribution whose width is
unknown. Two things vary run to run:

  * the **split seed**, which decides how incidents are assigned to train/val/test
  * the **training seed**, which decides weight init and batch order

This script varies both together and reports mean, standard deviation and a 95%
interval over N runs. That is the quantity you can honestly attach to a headline
number, and it is laptop work — no GPU, no API.

Reading the result
------------------
If the interval is wide relative to the gap being claimed, the point estimate was
never meaningful on its own. Small evaluation splits produce wide intervals: with
E exploit records in the test split, one contract moves recall by 1/E, so the
achievable resolution is bounded before any modelling question is asked.

Usage:
    PYTHONPATH=. python scripts/multi_seed_eval.py --src data/datasets/bytecode_merged --seeds 10
    PYTHONPATH=. python scripts/multi_seed_eval.py --out results/multi_seed.json
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import torch
import torch.nn as nn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from models.gnn.bytecode_train import (  # noqa: E402
    CONFIG, evaluate, get_dataloader, train_epoch,
)
from models.gnn.model import CalyxGNN  # noqa: E402

SPLIT_SCRIPT = ROOT / "scripts" / "build_group_split.py"


def set_seed(seed: int) -> None:
    random.seed(seed)
    torch.manual_seed(seed)
    try:
        import numpy as np
        np.random.seed(seed)
    except ImportError:
        pass


def build_split(src: Path, dst: Path, seed: int) -> dict:
    """Rebuild the incident-grouped split at a given seed."""
    dst.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, str(SPLIT_SCRIPT), "--src", str(src), "--dst", str(dst),
         "--seed", str(seed)],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"split failed at seed {seed}:\n{proc.stdout}\n{proc.stderr}")
    stats_path = dst / "split_stats.json"
    return json.loads(stats_path.read_text()) if stats_path.exists() else {}


def run_once(data_dir: Path, seed: int, epochs: int, patience: int) -> dict:
    """Train to early stopping on val, then evaluate the best model on test."""
    set_seed(seed)

    train_loader = get_dataloader("train", CONFIG["batch_size"], True, data_dir=str(data_dir))
    val_loader = get_dataloader("val", CONFIG["batch_size"], False, data_dir=str(data_dir))
    test_loader = get_dataloader("test", CONFIG["batch_size"], False, data_dir=str(data_dir))

    train_ds = train_loader.dataset
    n_benign = sum(1 for g in train_ds.graphs if g["label"] == 0)
    n_exploit = sum(1 for g in train_ds.graphs if g["label"] == 1)
    pos_weight = torch.tensor([n_benign / max(n_exploit, 1)])

    model = CalyxGNN(node_feature_dim=16, hidden_dim=CONFIG["hidden_dim"],
                     dropout=CONFIG["dropout"])
    opt = torch.optim.Adam(model.parameters(), lr=CONFIG["learning_rate"])
    sched = torch.optim.lr_scheduler.ReduceLROnPlateau(opt, patience=5, factor=0.5)
    crit = nn.BCEWithLogitsLoss(pos_weight=pos_weight)

    best_val_f1, best_state, best_epoch, left = -1.0, None, 0, patience
    for epoch in range(1, epochs + 1):
        train_epoch(model, train_loader, opt, crit, "cpu")
        vm = evaluate(model, val_loader, crit, "cpu")
        sched.step(vm["loss"])
        if vm["f1"] > best_val_f1:
            best_val_f1, best_epoch, left = vm["f1"], epoch, patience
            best_state = {k: v.clone() for k, v in model.state_dict().items()}
        else:
            left -= 1
            if left == 0:
                break

    if best_state is not None:
        model.load_state_dict(best_state)
    tm = evaluate(model, test_loader, crit, "cpu")

    return {
        "seed": seed,
        "best_epoch": best_epoch,
        "val_f1": round(best_val_f1, 4),
        "test_f1": round(tm["f1"], 4),
        "test_precision": round(tm["precision"], 4),
        "test_recall": round(tm["recall"], 4),
        "n_train": len(train_ds),
        "n_train_exploit": n_exploit,
    }


def summarize(values: list[float]) -> dict:
    n = len(values)
    mean = statistics.mean(values)
    sd = statistics.stdev(values) if n > 1 else 0.0
    half = 1.96 * sd / math.sqrt(n) if n > 1 else 0.0
    return {
        "n": n,
        "mean": round(mean, 4),
        "sd": round(sd, 4),
        "min": round(min(values), 4),
        "max": round(max(values), 4),
        "ci95_low": round(mean - half, 4),
        "ci95_high": round(mean + half, 4),
        "spread": round(max(values) - min(values), 4),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=str(ROOT / "data" / "datasets" / "bytecode_merged"))
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--start-seed", type=int, default=42)
    ap.add_argument("--epochs", type=int, default=CONFIG["epochs"])
    ap.add_argument("--patience", type=int, default=CONFIG["early_stop_patience"])
    ap.add_argument("--out", default=None)
    ap.add_argument("--workdir", default=None,
                    help="where to build per-seed splits (default: a temp dir)")
    args = ap.parse_args()

    src = Path(args.src)
    workdir = Path(args.workdir) if args.workdir else Path(tempfile.mkdtemp(prefix="calyx_seeds_"))

    print(f"source dataset : {src}")
    print(f"seeds          : {args.seeds} (from {args.start_seed})")
    print(f"epochs         : {args.epochs} (early stop patience {args.patience})")
    print(f"workdir        : {workdir}")
    print(flush=True)

    runs, eval_exploits = [], None
    t_start = time.time()

    for i in range(args.seeds):
        seed = args.start_seed + i
        t0 = time.time()
        dst = workdir / f"seed_{seed}"
        stats = build_split(src, dst, seed)
        r = run_once(dst, seed, args.epochs, args.patience)
        r["split_stats"] = {
            k: stats.get(k) for k in
            ("counts", "distinct_real_incidents", "eval_exploits_sharing_incident_with_train")
        }
        runs.append(r)

        if eval_exploits is None:
            import collections
            c = collections.Counter()
            with open(dst / "test.jsonl") as fh:
                for line in fh:
                    if line.strip():
                        c[json.loads(line)["label"]] += 1
            eval_exploits = c[1]

        print(f"  seed {seed}: test F1={r['test_f1']:.4f}  P={r['test_precision']:.4f}  "
              f"R={r['test_recall']:.4f}  (best epoch {r['best_epoch']}, {time.time()-t0:.0f}s)",
              flush=True)

        # Checkpoint after every seed. A long run that is interrupted should
        # leave usable partial results rather than nothing — the first attempt
        # at this study was killed after eight seeds and lost all of them.
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps({
                "source": str(src),
                "complete": False,
                "seeds_done": [x["seed"] for x in runs],
                "seeds_requested": args.seeds,
                "epochs": args.epochs,
                "summary": {m: summarize([x[f"test_{m}"] for x in runs])
                            for m in ("f1", "precision", "recall")},
                "runs": runs,
            }, indent=2) + "\n")

    print()
    print("=" * 72)
    print(f"RESULT over {len(runs)} seeds  ({time.time()-t_start:.0f}s total)")
    print("=" * 72)

    summary = {m: summarize([r[f"test_{m}"] for r in runs]) for m in ("f1", "precision", "recall")}
    print(f"  {'metric':<12}{'mean':>9}{'sd':>9}{'95% CI':>20}{'min':>9}{'max':>9}")
    for m, s in summary.items():
        ci = f"[{s['ci95_low']:.3f}, {s['ci95_high']:.3f}]"
        print(f"  {m:<12}{s['mean']:>9.4f}{s['sd']:>9.4f}{ci:>20}{s['min']:>9.4f}{s['max']:>9.4f}")

    print()
    print(f"  test-split exploit records: {eval_exploits}")
    if eval_exploits:
        print(f"  one contract is worth {1/eval_exploits:.1%} of recall — the resolution")
        print("  floor of this evaluation, before any modelling question is asked.")
    print(f"  observed F1 spread across seeds: {summary['f1']['spread']:.4f}")

    payload = {
        "source": str(src),
        "complete": True,
        "seeds": [r["seed"] for r in runs],
        "epochs": args.epochs,
        "test_split_exploit_records": eval_exploits,
        "summary": summary,
        "runs": runs,
    }
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(payload, indent=2) + "\n")
        print(f"\n  wrote {args.out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
