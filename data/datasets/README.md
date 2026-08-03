# Datasets

Graph datasets are **not committed** — they run ~600 MB per split set, well past what
belongs in git. This file records exactly what each one contains and how to rebuild it, and
the small `*_stats.json` files next to the data are committed so composition can be verified
without downloading anything.

## Which dataset is authoritative

> ⚠️ **The copy in this repo under `bytecode_merged/` and `real_bytecode/` is a partial
> collection and must not be used to reproduce published metrics.**
>
> It was built from a `bytecode_cache.jsonl` of 6,584 entries and contains **6,204 graphs
> with only 207 exploits (3.3%)**. The training data behind every published checkpoint is
> the full 13,901-graph set (42.8% exploit), built from a 12,964-entry cache and not
> committed here — see "Rebuilding from scratch" below.
>
> Evaluating `bytecode_model.pt` against the partial copy yields F1 ≈ 0.51 and looks like the
> published metric failed to reproduce. Against the real training set it reproduces exactly
> (val F1 = 0.8778 vs stored 0.8778443). This cost real debugging time on 2026-07-20.

| Dataset | Graphs | Exploit | Positive rate | Use |
|---|---|---|---|---|
| `bytecode_merged/` (authoritative, not committed) | 13,901 | 5,954 | 42.8% | Training data for `bytecode_model.pt` |
| `bytecode_grouped/` (not committed) | 13,769 | 5,895 | 42.8% | **Leakage-controlled** — trains `bytecode_model_grouped.pt` |
| `bytecode_merged/`, `real_bytecode/` (this repo) | 6,204 | 207 | 3.3% | Partial collection — do not use |

## Leakage warning

`data/collectors/real_bytecode_collector.py::split_and_save()` splits with
`random.shuffle(graphs)`. DeFi exploit contracts are heavily templated, so a random split
puts near-identical bytecode from one incident on both sides of the boundary. Measured on the
13,901-graph set: **81.5% of val exploit records shared an incident with train** (78.3% for
test), 437 incidents spanned splits, and 75 addresses appeared verbatim in more than one
split.

> Recomputed 2026-08-02. The originally published figures — 87.9% / 85.7% / 179 / 76 — did
> not reproduce, though three other statistics from the same run did, exactly. Contamination
> was overstated; spanning incidents were understated 2.4×. See
> [RESULTS.md](../../docs/RESULTS.md). Reproduce with `make audit`.

**Any rebuild reintroduces this.** After regenerating, always re-split:

```bash
python scripts/build_group_split.py \
    --src data/datasets/bytecode_merged \
    --dst data/datasets/bytecode_grouped \
    --seed 42
```

That script deduplicates by address across networks (deterministic CREATE2 puts identical
bytecode at one address on several chains), keeps synthetic template exploits train-only,
groups real exploits by incident, and caps any single incident at 5% of an eval split. It
exits non-zero if any leakage invariant fails.

Metrics on the two splits, same architecture:

| Split | Test F1 | Precision | Recall |
|---|---|---|---|
| Random (leaky) | 0.855 | 0.924 | 0.795 |
| Incident-grouped | **0.710** | 0.797 | 0.639 |

The grouped row is the shipped checkpoint. Across 6 retrains (varying split and
training seed) the procedure gives **F1 = 0.724 ± 0.034**, 95% CI [0.697, 0.751] —
so 0.710 is a fair draw. Reproduce with `make seeds`.

## Rebuilding from scratch

Requires `ETHERSCAN_API_KEY`. Expect several hours, mostly rate-limited API calls.

```bash
# 1. Scrape DeFiHackLabs PoCs -> exploit_addresses.csv
PYTHONPATH=. python data/collectors/defihacklabs_scraper.py --resume

# 2. Fetch bytecode and build CFG graphs (cached in bytecode_cache.jsonl)
PYTHONPATH=. python data/collectors/real_bytecode_collector.py --merge-synthetic

# 3. Re-split to remove incident leakage (see warning above)
python scripts/build_group_split.py \
    --src data/datasets/bytecode_merged --dst data/datasets/bytecode_grouped --seed 42

# 4. Train
PYTHONPATH=. python -m models.gnn.bytecode_train \
    --data-dir data/datasets/bytecode_grouped \
    --checkpoint models/checkpoints/bytecode_model_grouped.pt
```

## Out-of-distribution evaluation set

`scripts/collect_ood_incidents.py` collects DeFiHackLabs PoCs published *after* the training
scrape, giving a temporal holdout no checkpoint has seen:

```bash
PYTHONPATH=. python scripts/collect_ood_incidents.py --since 2026-03
```

It deliberately does **not** update `.scraper_progress.json`, so the OOD set can never leak
into training.

Two things to know before using it:

1. **Score per incident, not per address.** The scraper labels every address a PoC
   references — victim vaults, tokens, routers — as `exploit`. One incident yielded 31
   addresses; there is no exploit with 31 attacker contracts. Per-address recall would count
   correct benign classifications of victim contracts as misses.
2. **Do not build a matching benign set from contracts deployed in the same window.** That
   contaminates the negative class with the adversarial deployments Stage 9 exists to detect.
   Report OOD detection rate and in-distribution precision as two separate numbers.
