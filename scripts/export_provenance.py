#!/usr/bin/env python3
"""
scripts/export_provenance.py

Export the fields the leakage audit needs, and nothing else.

Why this exists
---------------
The graph datasets are 363 MB and gitignored, so a clean checkout cannot re-run
the leakage audit — the central claim of this project would have to be taken on
trust. But the audit never looks at a single node feature. It needs only
provenance: which record, which address, which incident, which label, which
split.

That is a few hundred kilobytes. Committing it makes the finding reproducible
without shipping the dataset, and without asking anyone to believe a number.

Usage:
    python scripts/export_provenance.py --src data/datasets/bytecode_merged \\
        --out data/provenance/bytecode_merged.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

SPLITS = ("train", "val", "test")
FIELDS = ("graph_id", "label", "address", "network", "incident", "source")


def export(src: Path, out: Path) -> dict:
    out.parent.mkdir(parents=True, exist_ok=True)
    counts = {"records": 0, "by_split": {}}

    with open(out, "w") as fh:
        for split in SPLITS:
            path = src / f"{split}.jsonl"
            if not path.exists():
                continue
            n = 0
            with open(path) as src_fh:
                for line in src_fh:
                    if not line.strip():
                        continue
                    rec = json.loads(line)
                    meta = rec.get("metadata") or {}
                    row = {
                        "split": split,
                        "graph_id": rec.get("graph_id"),
                        "label": rec.get("label"),
                        "address": meta.get("address"),
                        "network": meta.get("network"),
                        "incident": meta.get("incident"),
                        "source": meta.get("source"),
                    }
                    fh.write(json.dumps(row, sort_keys=True) + "\n")
                    n += 1
            counts["by_split"][split] = n
            counts["records"] += n

    return counts


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    src = Path(args.src)
    if not src.exists():
        print(f"source dataset not present: {src}", file=sys.stderr)
        return 2

    counts = export(src, Path(args.out))
    size = os.path.getsize(args.out)
    print(f"wrote {args.out}")
    print(f"  records : {counts['records']}  ({counts['by_split']})")
    print(f"  size    : {size/1024:.0f} KB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
