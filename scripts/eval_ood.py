#!/usr/bin/env python3
"""
scripts/eval_ood.py

Score a checkpoint against the out-of-distribution incident set built by
build_ood_dataset.py — DeFiHackLabs PoCs published after the training scrape.

Primary metric: per-incident detection rate
-------------------------------------------
For each incident, did the model flag *any* contract involved in it?

Per-address recall is NOT the primary metric and is reported only as a secondary
figure. The DeFiHackLabs scraper labels every address a PoC references as
`exploit`, including the victim protocol's own vaults, tokens and routers — one
incident contributed 31 addresses. Scoring per address therefore counts *correct*
benign classifications of victim contracts as misses, producing a number that is
low for the wrong reason.

Precision is deliberately not computed here. Every row is positive, so any
precision figure would be vacuous. Take precision from the in-distribution
grouped test split and report the two numbers separately — never fused into an
OOD F1. See docs/PROGRESS.md 2026-07-20, Decision 1.

Usage:
    PYTHONPATH=. python scripts/eval_ood.py \
        --checkpoint models/checkpoints/bytecode_model_grouped.pt \
        --data data/datasets/ood/ood.jsonl
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from models.gnn.model import CalyxGNN  # noqa: E402


def load_graphs(path: Path):
    graphs = []
    with open(path) as fh:
        for line in fh:
            if line.strip():
                graphs.append(json.loads(line))
    return graphs


def score(model, g) -> float:
    nodes = g.get("nodes") or []
    if not nodes:
        return 0.0
    x = torch.tensor([n["features"] for n in nodes], dtype=torch.float32)
    ei = g.get("edge_index") or []
    if ei and len(ei) > 0:
        edge_index = torch.tensor(ei, dtype=torch.long).t().contiguous()
    else:
        edge_index = torch.zeros((2, 0), dtype=torch.long)
    batch = torch.zeros(x.size(0), dtype=torch.long)
    with torch.no_grad():
        return torch.sigmoid(model(x, edge_index, batch)).item()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--checkpoint", required=True)
    ap.add_argument("--data", default=str(ROOT / "data" / "datasets" / "ood" / "ood.jsonl"))
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--out", default=None, help="write per-incident JSON results here")
    args = ap.parse_args()

    ck = torch.load(args.checkpoint, map_location="cpu", weights_only=False)
    cfg = ck.get("config", {"hidden_dim": 64, "dropout": 0.3})
    sd = ck["model_state_dict"]
    in_dim = next(v.shape[1] for v in sd.values() if v.ndim == 2)
    model = CalyxGNN(node_feature_dim=in_dim, hidden_dim=cfg["hidden_dim"], dropout=cfg["dropout"])
    model.load_state_dict(sd)
    model.eval()

    graphs = load_graphs(Path(args.data))
    print(f"checkpoint : {args.checkpoint}")
    print(f"  trained_on={ck.get('trained_on')} stored_val_f1={ck.get('val_f1')}")
    print(f"data       : {args.data} — {len(graphs)} contracts")

    by_incident = collections.defaultdict(list)
    for g in graphs:
        meta = g.get("metadata") or {}
        p = score(model, g)
        by_incident[meta.get("incident", "<unknown>")].append({
            "address": meta.get("address"),
            "month": meta.get("month"),
            "prob": p,
        })

    detected, missed = [], []
    for inc, rows in sorted(by_incident.items()):
        top = max(r["prob"] for r in rows)
        hit = top >= args.threshold
        (detected if hit else missed).append((inc, top, len(rows)))

    n_inc = len(by_incident)
    n_det = len(detected)
    n_addr = len(graphs)
    n_addr_flagged = sum(1 for rows in by_incident.values() for r in rows if r["prob"] >= args.threshold)

    print(f"\nthreshold  : {args.threshold}")
    print("=" * 62)
    print(f"PER-INCIDENT DETECTION RATE : {n_det}/{n_inc} = {100*n_det/max(n_inc,1):.1f}%")
    print("=" * 62)
    print(f"(secondary) per-address flag rate : {n_addr_flagged}/{n_addr} = "
          f"{100*n_addr_flagged/max(n_addr,1):.1f}%")
    print("  Not recall — victim contracts share the 'exploit' label, so a low")
    print("  number here partly reflects correct benign classification.")

    by_month = collections.defaultdict(lambda: [0, 0])
    for inc, rows in by_incident.items():
        mth = rows[0]["month"] or "?"
        by_month[mth][1] += 1
        if max(r["prob"] for r in rows) >= args.threshold:
            by_month[mth][0] += 1
    print("\nper-incident detection by month:")
    for mth in sorted(by_month):
        d, t = by_month[mth]
        print(f"  {mth}: {d}/{t}")

    if missed:
        print(f"\nmissed incidents ({len(missed)}), highest score per incident:")
        for inc, top, n in sorted(missed, key=lambda x: -x[1])[:15]:
            print(f"  {top:.3f}  {inc[:44]} ({n} contracts)")

    if args.out:
        Path(args.out).write_text(json.dumps({
            "checkpoint": args.checkpoint,
            "threshold": args.threshold,
            "incidents_total": n_inc,
            "incidents_detected": n_det,
            "detection_rate": n_det / max(n_inc, 1),
            "addresses_total": n_addr,
            "addresses_flagged": n_addr_flagged,
            "by_incident": {i: sorted(r, key=lambda x: -x["prob"]) for i, r in by_incident.items()},
        }, indent=2))
        print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
