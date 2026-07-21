#!/usr/bin/env python3
"""
scripts/extract_attacker_contracts.py

Assign a role to every address in the OOD set by reading how the DeFiHackLabs PoC
that references it names it.

Why this exists
---------------
The scraper labels every address a PoC touches as `exploit`, so the OOD set mixes
attacker contracts with the victim protocols they drained and with ordinary
infrastructure (WETH, DAI, Uniswap routers). Measured consequence: per-incident
detection over those labels scored 87% but a permutation test put it at p=0.887
against a random flagger — the metric tracked how many addresses a PoC mentioned,
not detection ability.

PoCs do carry the information, in two forms:

    address constant SWEEPER = 0x5636...;      // constant name
    vm.label(SWEEPER, "AttackerContract");     // human label

Coverage over the 46 OOD incidents: 43 use vm.label(), 42 have an attacker-named
constant.

Roles emitted
-------------
attacker       — the deployed attack contract. Clean positive.
victim         — the exploited protocol. AMBIGUOUS, excluded from scoring by
                 default: it is not adversarial, but it does contain the
                 vulnerability, so neither label is obviously right.
infrastructure — WETH/DAI/USDC/routers/pools. Clean negative: unambiguously
                 legitimate, and from the same distribution as the positives,
                 which a separately scraped benign set would not be.
unknown        — no naming evidence. Excluded.

Note that `ATTACKER` is usually the attacker's EOA rather than a contract. Those
addresses were already dropped when the OOD set was filtered to contracts, and
any that survive are treated as attacker-controlled contracts.

Usage:
    PYTHONPATH=. python scripts/extract_attacker_contracts.py
"""

from __future__ import annotations

import argparse
import collections
import csv
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from data.collectors.defihacklabs_scraper import fetch_raw  # noqa: E402

DEFAULT_IN = ROOT / "data" / "collectors" / "ood_exploit_addresses.csv"
DEFAULT_OUT = ROOT / "data" / "collectors" / "ood_roles.csv"

# name = 0x...  (with or without `constant`)
CONST_RE = re.compile(
    r'address\s+(?:(?:internal|public|private)\s+)?(?:constant\s+)?'
    r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(0x[0-9a-fA-F]{40})'
)
ASSIGN_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(0x[0-9a-fA-F]{40})')
VM_LABEL_RE = re.compile(
    r'vm\.label\(\s*([A-Za-z_][A-Za-z0-9_]*|0x[0-9a-fA-F]{40})\s*,\s*"([^"]*)"'
)

ATTACKER_PAT = re.compile(
    r'attack|exploit|hack|malicious|sweep|drain|adversar|evil|rogue', re.I)
VICTIM_PAT = re.compile(r'victim|prey|target', re.I)
INFRA_PAT = re.compile(
    r'\b(weth|wbtc|dai|usdc|usdt|frax|busd|token|router|pair|pool|vault|'
    r'factory|entrypoint|permit2|balancer|uniswap|sushi|curve|aave|morpho|'
    r'comptroller|oracle|bridge|proxy|safe|treasury|staking)\b', re.I)

# "Attacker EOA" is an actor, not an attack contract; the contract filter already
# removes EOAs, so this only guards against mislabelled survivors.
EOA_PAT = re.compile(r'\beoa\b|wallet|deployer', re.I)


def classify(name: str, label: str) -> str:
    """Role for one address, from its constant name and vm.label text."""
    blob = f"{name} {label}".strip()
    if not blob:
        return "unknown"
    # Attacker wins over infrastructure: "AttackerContract/Spender" contains
    # neither an infra word nor a victim word, but "attacker sweeper vault" could.
    if ATTACKER_PAT.search(blob):
        return "attacker_eoa" if EOA_PAT.search(blob) else "attacker"
    if VICTIM_PAT.search(blob):
        return "victim"
    if INFRA_PAT.search(blob):
        return "infrastructure"
    return "unknown"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=str(DEFAULT_IN))
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--sleep", type=float, default=0.05)
    args = ap.parse_args()

    rows = list(csv.DictReader(open(args.csv)))
    by_poc = collections.defaultdict(list)
    for r in rows:
        by_poc[r["poc"]].append(r)
    print(f"{len(rows)} addresses across {len(by_poc)} PoC files")

    out_rows = []
    no_evidence_pocs = 0

    for i, (poc, addrs) in enumerate(sorted(by_poc.items()), 1):
        content = fetch_raw(poc) or ""
        if not content:
            no_evidence_pocs += 1

        # address -> constant name
        addr_name = {}
        for name, a in CONST_RE.findall(content) + ASSIGN_RE.findall(content):
            addr_name.setdefault(a.lower(), name)

        # address -> vm.label text (resolving symbol -> address where needed)
        name_addr = {n: a for a, n in addr_name.items()}
        addr_label = {}
        for target, text in VM_LABEL_RE.findall(content):
            a = target.lower() if target.startswith("0x") else name_addr.get(target)
            if a:
                addr_label.setdefault(a, text)

        for r in addrs:
            a = r["address"].lower()
            name, label = addr_name.get(a, ""), addr_label.get(a, "")
            out_rows.append({
                **r,
                "role": classify(name, label),
                "const_name": name,
                "vm_label": label,
            })

        if i % 15 == 0:
            print(f"  {i}/{len(by_poc)} PoCs")
        time.sleep(args.sleep)

    with open(args.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out_rows[0].keys()))
        w.writeheader()
        w.writerows(out_rows)

    roles = collections.Counter(r["role"] for r in out_rows)
    print(f"\nwrote {len(out_rows)} rows -> {args.out}")
    print("\nroles:")
    for role, n in roles.most_common():
        print(f"  {role:16s} {n:4d}")

    inc_with_attacker = {r["incident"] for r in out_rows if r["role"] == "attacker"}
    all_inc = {r["incident"] for r in out_rows}
    print(f"\nincidents with >=1 attacker contract: {len(inc_with_attacker)}/{len(all_inc)}")
    print(f"incidents with none (not scoreable): "
          f"{sorted(all_inc - inc_with_attacker)}")
    if no_evidence_pocs:
        print(f"\nPoCs that failed to fetch: {no_evidence_pocs}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
