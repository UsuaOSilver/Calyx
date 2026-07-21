#!/usr/bin/env python3
"""
scripts/build_ood_dataset.py

Turn the OOD address list from collect_ood_incidents.py into CFG graphs ready for
evaluation.

Writes a single `ood.jsonl` — there is no train/val/test split because the whole
set is evaluation-only. Nothing here has been seen by any checkpoint.

Read this before using the output
---------------------------------
Every row is labelled `exploit`, but the DeFiHackLabs scraper labels *every address a
PoC file references* — the victim protocol's own vaults, tokens, routers and pools
included. One incident contributed 31 addresses; no exploit has 31 attacker contracts.

So per-address recall over this set counts correct benign classifications of victim
contracts as misses. Score it **per incident** instead: did the model flag any contract
involved in the incident? See scripts/eval_ood.py.

Usage:
    PYTHONPATH=. python scripts/build_ood_dataset.py
    PYTHONPATH=. python scripts/build_ood_dataset.py --limit 20   # smoke test
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from data.collectors.real_bytecode_collector import (  # noqa: E402
    build_graph,
    fetch_bytecode,
    load_cache,
)

DEFAULT_CSV = ROOT / "data" / "collectors" / "ood_exploit_addresses.csv"
DEFAULT_OUT = ROOT / "data" / "datasets" / "ood" / "ood.jsonl"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=str(DEFAULT_CSV))
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--rate-delay", type=float, default=0.25)
    ap.add_argument("--limit", type=int, default=None)
    args = ap.parse_args()

    rows = list(csv.DictReader(open(args.csv)))
    if args.limit:
        rows = rows[: args.limit]
    print(f"{len(rows)} OOD contracts from {len({r['incident'] for r in rows})} incidents")

    cache = load_cache()
    print(f"bytecode cache: {len(cache)} entries")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    graphs = []
    n_nobytecode = n_nograph = 0
    for i, r in enumerate(rows, 1):
        addr, network = r["address"], r["network"]
        bc = fetch_bytecode(addr, network, cache, args.rate_delay)
        if not bc:
            n_nobytecode += 1
            continue
        g = build_graph(
            address=addr,
            bytecode=bc,
            label=1,
            category="exploit-ood",
            incident=r["incident"],
            network=network,
        )
        if g is None:
            n_nograph += 1
            continue
        # Carry provenance so the evaluator can group by incident and month.
        g.setdefault("metadata", {})
        g["metadata"]["month"] = r.get("month")
        g["metadata"]["poc"] = r.get("poc")
        g["metadata"]["ood"] = True
        graphs.append(g)

        if i % 25 == 0:
            print(f"  {i}/{len(rows)} — {len(graphs)} graphs, "
                  f"{n_nobytecode} no-bytecode, {n_nograph} graph-failed")

    with open(out_path, "w") as fh:
        for g in graphs:
            fh.write(json.dumps(g) + "\n")

    incidents = Counter(g["metadata"]["incident"] for g in graphs)
    months = Counter(g["metadata"]["month"] for g in graphs)
    stats = {
        "graphs": len(graphs),
        "incidents": len(incidents),
        "input_rows": len(rows),
        "skipped_no_bytecode": n_nobytecode,
        "skipped_graph_build_failed": n_nograph,
        "by_month": dict(sorted(months.items())),
    }
    (out_path.parent / "ood_stats.json").write_text(json.dumps(stats, indent=2))

    print(f"\nwrote {len(graphs)} graphs -> {out_path}")
    print(f"  incidents: {len(incidents)}")
    print(f"  skipped: {n_nobytecode} no bytecode, {n_nograph} graph build failed")
    print(f"  by month: {dict(sorted(months.items()))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
