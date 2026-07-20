#!/usr/bin/env python3
"""
scripts/build_group_split.py

Rebuild the bytecode dataset splits so that no exploit incident spans more than
one split — a leakage-controlled ("group") split.

Why this exists
---------------
The original splits were produced by a random per-graph shuffle. DeFi exploit
contracts are heavily templated: a single incident contributes many near-identical
attacker/victim contracts, and the synthetic augmentation set is generated from a
handful of templates. A random split therefore places near-duplicates of the same
bytecode in both train and eval, and the reported metric measures memorisation
rather than generalisation.

Measured on the original 13,901-graph split:
  - 87.9% of val exploit records shared an incident with train (85.7% for test)
  - 179 exploit incidents spanned more than one split
  - 76 contract addresses appeared verbatim in more than one split

Rules applied here
------------------
1. Deduplicate by (address, network) — an address appears in exactly one split.
2. Synthetic exploits (no `incident` provenance) are train-only. They are template
   augmentation, so scoring against them inflates the metric.
3. Real exploits are grouped by `metadata.incident`; a whole incident lands in one
   split, so no attacker contract is evaluated against a sibling seen in training.
4. Benign contracts are split by address. Their `incident` field is a *source
   bucket* ("CoinGecko token list"), not an event, so grouping on it would force
   entire sources into a single split for no leakage benefit.

Usage:
    python scripts/build_group_split.py --src <dir> --dst <dir> [--seed 42]
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import random
import re
import sys

SPLITS = ("train", "val", "test")

FIELD = {k: re.compile(r'"%s":\s*"([^"]*)"' % k) for k in ("graph_id", "incident", "address", "network")}
FIELD["label"] = re.compile(r'"label":\s*(\d+)')


def index_source(src: str):
    """Stream every input record, returning lightweight descriptors."""
    recs = []
    for split in SPLITS:
        path = os.path.join(src, f"{split}.jsonl")
        if not os.path.exists(path):
            continue
        with open(path) as fh:
            for lineno, line in enumerate(fh):
                if not line.strip():
                    continue
                r = {"split": split, "lineno": lineno}
                for key, rx in FIELD.items():
                    m = rx.search(line)
                    r[key] = m.group(1) if m else None
                recs.append(r)
    return recs


def assign(recs, seed: int, val_frac: float, test_frac: float, max_incident_frac: float = 0.05):
    """Return {(split, lineno): new_split} plus a stats dict."""
    rng = random.Random(seed)

    # 1. Deduplicate by address, ignoring network: contracts deployed via
    #    deterministic CREATE2 (UniswapV3Factory, GnosisSafeL2, AaveV3Pool) occupy
    #    the same address on several chains with identical bytecode, so keeping
    #    per-network copies would put the same code in train and test.
    #    Records without an address fall back to graph_id so they are not merged.
    seen, deduped, dropped_dupe = set(), [], 0
    for r in sorted(recs, key=lambda r: (r["address"] or "", r["split"], r["lineno"])):
        key = ("addr", r["address"]) if r["address"] else ("gid", r["graph_id"], r["split"], r["lineno"])
        if key in seen:
            dropped_dupe += 1
            continue
        seen.add(key)
        deduped.append(r)

    exploits = [r for r in deduped if r["label"] == "1"]
    benign = [r for r in deduped if r["label"] != "1"]

    # 2. Synthetic exploits (no incident provenance) are train-only.
    synth = [r for r in exploits if not r["incident"]]
    real = [r for r in exploits if r["incident"]]

    # 3. Group real exploits by incident; assign whole incidents.
    by_inc = collections.defaultdict(list)
    for r in real:
        by_inc[r["incident"]].append(r)

    n_real = len(real)
    want = {"val": val_frac * n_real, "test": test_frac * n_real}

    # Any incident large enough to dominate an eval split is forced to train.
    # Without this, one 418-record Dune query became 71% of the val exploits and
    # the reported F1 measured that single event rather than the model.
    cap = max(1, int(min(want.values()) * max_incident_frac))

    # On small datasets the cap can exclude every incident, leaving eval with zero
    # exploits. Relax it to the smallest value that can still fill both eval splits.
    needed = want["val"] + want["test"]
    sizes = sorted({len(rs) for rs in by_inc.values()})
    while cap < (sizes[-1] if sizes else 0):
        if sum(len(rs) for rs in by_inc.values() if len(rs) <= cap) >= needed:
            break
        cap = next((s for s in sizes if s > cap), cap)
    else:
        pass

    inc_split = {}
    poolable = []
    for inc, rs in by_inc.items():
        if len(rs) > cap:
            inc_split[inc] = "train"
        else:
            poolable.append(inc)

    # Fill val then test from the remaining incidents, shuffled, so each eval
    # split draws from many independent events.
    rng.shuffle(poolable)
    got = {"val": 0, "test": 0}
    for inc in poolable:
        size = len(by_inc[inc])
        deficit = {s: want[s] - got[s] for s in ("val", "test")}
        target = max(deficit, key=deficit.get)
        if deficit[target] > 0:
            inc_split[inc] = target
            got[target] += size
        else:
            inc_split[inc] = "train"

    # 4. Benign: independent contracts, split by address.
    rng.shuffle(benign)
    n_val_b = int(len(benign) * val_frac)
    n_test_b = int(len(benign) * test_frac)

    mapping = {}
    for r in synth:
        mapping[(r["split"], r["lineno"])] = "train"
    for r in real:
        mapping[(r["split"], r["lineno"])] = inc_split[r["incident"]]
    for i, r in enumerate(benign):
        mapping[(r["split"], r["lineno"])] = (
            "val" if i < n_val_b else "test" if i < n_val_b + n_test_b else "train"
        )

    stats = {
        "input_records": len(recs),
        "dropped_duplicate_address": dropped_dupe,
        "synthetic_exploits_train_only": len(synth),
        "real_exploits": len(real),
        "distinct_real_incidents": len(by_inc),
        "benign": len(benign),
        "max_incident_records_in_eval": cap,
        "incidents_forced_to_train_by_cap": sum(1 for i, s in inc_split.items() if len(by_inc[i]) > cap),
    }
    return mapping, stats


def write_splits(src: str, dst: str, mapping):
    os.makedirs(dst, exist_ok=True)
    out = {s: open(os.path.join(dst, f"{s}.jsonl"), "w") for s in SPLITS}
    counts = collections.Counter()
    try:
        for split in SPLITS:
            path = os.path.join(src, f"{split}.jsonl")
            if not os.path.exists(path):
                continue
            with open(path) as fh:
                for lineno, line in enumerate(fh):
                    if not line.strip():
                        continue
                    target = mapping.get((split, lineno))
                    if target is None:
                        continue  # dropped duplicate
                    out[target].write(line)
                    counts[target] += 1
    finally:
        for fh in out.values():
            fh.close()
    return counts


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="source dir with train/val/test.jsonl")
    ap.add_argument("--dst", required=True, help="output dir")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--val-frac", type=float, default=0.15)
    ap.add_argument("--test-frac", type=float, default=0.15)
    args = ap.parse_args()

    recs = index_source(args.src)
    print(f"indexed {len(recs)} records from {args.src}")

    mapping, stats = assign(recs, args.seed, args.val_frac, args.test_frac)
    for k, v in stats.items():
        print(f"  {k}: {v}")

    counts = write_splits(args.src, args.dst, mapping)
    print(f"\nwrote to {args.dst}:")

    # Report composition and verify the leakage invariant actually holds.
    idx = index_source(args.dst)
    for s in SPLITS:
        rs = [r for r in idx if r["split"] == s]
        pos = sum(1 for r in rs if r["label"] == "1")
        print(f"  {s:5s} n={len(rs):5d} exploit={pos:4d} ({100*pos/max(len(rs),1):.1f}%)")

    tr_inc = {r["incident"] for r in idx if r["split"] == "train" and r["label"] == "1" and r["incident"]}
    bad = 0
    for s in ("val", "test"):
        ev = [r for r in idx if r["split"] == s and r["label"] == "1" and r["incident"]]
        overlap = [r for r in ev if r["incident"] in tr_inc]
        bad += len(overlap)
        incs = collections.Counter(r["incident"] for r in ev)
        top_n, top_i = (incs.most_common(1)[0][1], incs.most_common(1)[0][0]) if incs else (0, "-")
        print(f"  {s}: {len(overlap)}/{len(ev)} exploit records share an incident with train; "
              f"{len(incs)} distinct incidents, largest = {100*top_n/max(len(ev),1):.1f}% ({top_i[:32]})")

    # Address must not appear in more than one split.
    addr = collections.defaultdict(set)
    for r in idx:
        if r["address"]:
            addr[r["address"]].add(r["split"])
    cross = sum(1 for v in addr.values() if len(v) > 1)
    print(f"  addresses in >1 split: {cross}")
    bad += cross

    stats_path = os.path.join(args.dst, "split_stats.json")
    with open(stats_path, "w") as fh:
        json.dump({**stats, "counts": dict(counts), "seed": args.seed,
                   "eval_exploits_sharing_incident_with_train": bad}, fh, indent=2)
    print(f"\nwrote {stats_path}")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
