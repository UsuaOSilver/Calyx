#!/usr/bin/env python3
"""
scripts/eval_ood.py

Score a checkpoint against the out-of-distribution set — DeFiHackLabs PoCs
published after the training scrape.

What is measured
----------------
Recall over **attacker contracts** and false-positive rate over **infrastructure
contracts**, using roles assigned by extract_attacker_contracts.py from how each
PoC names the address.

Two earlier metrics were tried and discarded; both are recorded here so they are
not reinvented:

1. Per-address recall over the raw scraper labels. Invalid: the scraper labels
   every address a PoC touches as `exploit`, including the victim protocol and
   ordinary infrastructure, so correct benign calls counted as misses.

2. Per-incident detection ("did any contract in this incident get flagged?").
   Scored 87.0%, which looked strong. A permutation test put it at p=0.887
   against a random flagger with the same marginal rate — 90.3% expected by
   chance, because a PoC referencing six addresses gets one flagged ~99% of the
   time regardless of skill. The metric tracked PoC verbosity.

Infrastructure contracts (WETH, DAI, routers, pools) are the negative class.
They come from the same PoC files as the positives, so they are distribution-
matched — unlike a separately scraped benign set — and their labels are
trustworthy, unlike contracts sampled from recent deployments, which would be
contaminated with the adversarial deployments Stage 9 exists to catch.

Victim contracts are reported but excluded from scoring: a victim is not
adversarial, yet it does contain the exploited vulnerability, so neither label
is defensible.

Usage:
    PYTHONPATH=. python scripts/eval_ood.py \
        --checkpoint models/checkpoints/bytecode_model_grouped.pt \
        --roles data/collectors/ood_roles.csv
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import math
import sys
from pathlib import Path

import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from models.gnn.model import CalyxGNN  # noqa: E402


def wilson(k: int, n: int, z: float = 1.96):
    """Wilson score interval — honest for the small n this evaluation has."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - m) / d, (c + m) / d)


def score(model, g) -> float:
    nodes = g.get("nodes") or []
    if not nodes:
        return 0.0
    x = torch.tensor([n["features"] for n in nodes], dtype=torch.float32)
    ei = g.get("edge_index") or []
    edge_index = (torch.tensor(ei, dtype=torch.long).t().contiguous()
                  if ei else torch.zeros((2, 0), dtype=torch.long))
    batch = torch.zeros(x.size(0), dtype=torch.long)
    with torch.no_grad():
        return torch.sigmoid(model(x, edge_index, batch)).item()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--checkpoint", required=True)
    ap.add_argument("--data", default=str(ROOT / "data" / "datasets" / "ood" / "ood.jsonl"))
    ap.add_argument("--roles", default=str(ROOT / "data" / "collectors" / "ood_roles.csv"))
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    ck = torch.load(args.checkpoint, map_location="cpu", weights_only=False)
    cfg = ck.get("config", {"hidden_dim": 64, "dropout": 0.3})
    sd = ck["model_state_dict"]
    in_dim = next(v.shape[1] for v in sd.values() if v.ndim == 2)
    model = CalyxGNN(node_feature_dim=in_dim, hidden_dim=cfg["hidden_dim"], dropout=cfg["dropout"])
    model.load_state_dict(sd)
    model.eval()

    role_of = {r["address"].lower(): r["role"] for r in csv.DictReader(open(args.roles))}

    graphs = []
    with open(args.data) as fh:
        for line in fh:
            if line.strip():
                graphs.append(json.loads(line))

    print(f"checkpoint : {args.checkpoint}  (trained_on={ck.get('trained_on')})")
    print(f"data       : {len(graphs)} contracts, threshold={args.threshold}\n")

    by_role = collections.defaultdict(list)
    for g in graphs:
        meta = g.get("metadata") or {}
        addr = (meta.get("address") or "").lower()
        role = role_of.get(addr, "unknown")
        by_role[role].append({
            "address": addr,
            "incident": meta.get("incident"),
            "prob": score(model, g),
        })

    th = args.threshold
    att = by_role.get("attacker", []) + by_role.get("attacker_eoa", [])
    infra = by_role.get("infrastructure", [])
    vict = by_role.get("victim", [])
    unk = by_role.get("unknown", [])

    tp = sum(1 for r in att if r["prob"] >= th)
    fp = sum(1 for r in infra if r["prob"] >= th)

    print("=" * 66)
    if att:
        lo, hi = wilson(tp, len(att))
        print(f"RECALL  on attacker contracts : {tp}/{len(att)} = {100*tp/len(att):.1f}%"
              f"   95% CI [{100*lo:.0f}%, {100*hi:.0f}%]")
    if infra:
        lo, hi = wilson(fp, len(infra))
        print(f"FP RATE on infrastructure     : {fp}/{len(infra)} = {100*fp/len(infra):.1f}%"
              f"   95% CI [{100*lo:.0f}%, {100*hi:.0f}%]")
    print("=" * 66)

    n_inc = len({r["incident"] for r in att})
    print(f"\nattacker contracts come from {n_inc} incidents")
    print("Small n — quote the interval, not the point estimate.\n")

    if vict:
        vf = sum(1 for r in vict if r["prob"] >= th)
        print(f"victim contracts flagged (ambiguous, not scored): {vf}/{len(vict)}")
    if unk:
        uf = sum(1 for r in unk if r["prob"] >= th)
        print(f"unlabelled addresses flagged (excluded)         : {uf}/{len(unk)}")

    print("\nper-role mean score:")
    for role in ("attacker", "attacker_eoa", "victim", "infrastructure", "unknown"):
        rs = by_role.get(role, [])
        if rs:
            print(f"  {role:16s} n={len(rs):4d}  mean={sum(r['prob'] for r in rs)/len(rs):.3f}")

    if att:
        print("\nattacker contracts, lowest-scoring first:")
        for r in sorted(att, key=lambda x: x["prob"])[:12]:
            mark = "HIT " if r["prob"] >= th else "MISS"
            print(f"  {mark} {r['prob']:.3f}  {r['incident'][:34]:34s} {r['address'][:14]}")

    if args.out:
        Path(args.out).write_text(json.dumps({
            "checkpoint": args.checkpoint,
            "threshold": th,
            "recall_attacker": {"hit": tp, "n": len(att)},
            "fp_infrastructure": {"hit": fp, "n": len(infra)},
            "incidents_with_attacker_contract": n_inc,
            "by_role": {k: v for k, v in by_role.items()},
        }, indent=2))
        print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
