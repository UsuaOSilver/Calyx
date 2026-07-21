#!/usr/bin/env python3
"""
scripts/collect_ood_incidents.py

Collect an out-of-distribution (OOD) evaluation set from DeFiHackLabs PoCs
published *after* the training data was scraped.

Why this exists
---------------
Every metric in RESULTS.md is in-distribution: the eval split is drawn from the
same scrape as the training data. Even a leakage-controlled group split only
proves the model generalises across incidents it was sampled alongside — not that
it generalises forward in time to attack patterns that did not exist during
training.

This script builds a temporal holdout: PoC files from months not present in the
scraper progress cache. Nothing here has been seen by any checkpoint.

It deliberately writes to its own CSV and leaves exploit_addresses.csv and the
scraper progress cache untouched, so the OOD set can never leak into training.

Usage:
    PYTHONPATH=. python scripts/collect_ood_incidents.py --since 2026-03
    PYTHONPATH=. python scripts/collect_ood_incidents.py --since 2026-03 --dry-run
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from data.collectors.defihacklabs_scraper import (  # noqa: E402
    ADDR_RE,
    BENIGN_PROTOCOL_ADDRS,
    PROGRESS_FILE,
    fetch_raw,
    get_all_poc_files,
    infer_network,
    load_progress,
)

MONTH_RE = re.compile(r"src/test/(\d{4}-\d{2})/")
DEFAULT_OUT = ROOT / "data" / "collectors" / "ood_exploit_addresses.csv"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", required=True, help="first month to include, e.g. 2026-03")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--dry-run", action="store_true", help="skip Etherscan contract verification")
    ap.add_argument("--sleep", type=float, default=0.15)
    args = ap.parse_args()

    progress = load_progress()
    already = set(progress.get("processed_files", []))
    print(f"progress cache: {len(already)} PoC files already scraped (training data)")

    files = get_all_poc_files()

    # A file is OOD only if it is in a month >= --since AND absent from the cache.
    # Both conditions matter: the cache is the ground truth for what training saw.
    selected = []
    for e in files:
        path = e["path"]
        m = MONTH_RE.search(path)
        if not m or m.group(1) < args.since:
            continue
        if path in already:
            continue
        selected.append(path)

    by_month = {}
    for p in selected:
        by_month.setdefault(MONTH_RE.search(p).group(1), []).append(p)
    print(f"\nOOD candidates: {len(selected)} PoC files from {len(by_month)} months")
    for mth in sorted(by_month):
        print(f"  {mth}: {len(by_month[mth])}")
    if not selected:
        print("nothing to do")
        return 0

    # Phase 1 — extract candidate addresses from each PoC.
    addr_meta = {}
    for i, path in enumerate(sorted(selected), 1):
        content = fetch_raw(path)
        if content is None:
            continue
        stem = Path(path).stem
        network = infer_network(stem, content)
        label = re.sub(r"_exp\d*$|_\d{8}$|_exp$", "", stem, flags=re.IGNORECASE)
        month = MONTH_RE.search(path).group(1)
        for a in dict.fromkeys("0x" + x.lower() for x in ADDR_RE.findall(content)):
            if a in BENIGN_PROTOCOL_ADDRS or a in addr_meta:
                continue
            addr_meta[a] = {"network": network, "incident": label, "month": month, "poc": path}
        if i % 20 == 0:
            print(f"  {i}/{len(selected)} files, {len(addr_meta)} candidate addresses")
        time.sleep(args.sleep)

    print(f"\nphase 1 complete: {len(addr_meta)} unique candidate addresses")

    # Phase 2 — keep only real contracts.
    rows = []
    if args.dry_run:
        for a, m in addr_meta.items():
            rows.append({"address": a, **m, "verified": "dry-run"})
    else:
        from integrations.etherscan_client import EtherscanClient

        keys = [k for k in (os.getenv("ETHERSCAN_API_KEY", "")).split(",") if k.strip()]
        if not keys:
            print("ERROR: ETHERSCAN_API_KEY not set", file=sys.stderr)
            return 1

        n_contract = n_eoa = n_err = 0
        for j, (a, m) in enumerate(addr_meta.items(), 1):
            key = keys[j % len(keys)]
            try:
                client = EtherscanClient(api_key=key, network=m["network"])
                res = client.get_bytecode(a)
                if res.get("is_contract"):
                    rows.append({"address": a, **m, "verified": "contract"})
                    n_contract += 1
                else:
                    n_eoa += 1
            except Exception as exc:
                n_err += 1
                if n_err <= 3:
                    print(f"  [warn] {a}: {exc}")
            if j % 50 == 0:
                print(f"  {j}/{len(addr_meta)} checked — {n_contract} contracts, {n_eoa} EOA, {n_err} err")
            time.sleep(0.22)
        print(f"\nphase 2 complete: {n_contract} contracts, {n_eoa} EOA, {n_err} errors")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["address", "network", "incident", "month", "poc", "verified"])
        w.writeheader()
        w.writerows(rows)

    print(f"\nwrote {len(rows)} rows -> {out}")
    print(f"distinct incidents: {len({r['incident'] for r in rows})}")
    print(f"NOTE: {PROGRESS_FILE.name} intentionally NOT updated — these stay out of training.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
