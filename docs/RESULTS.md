# Calyx — Results & Competitive Benchmarks

*Last updated: 2026-08-03. All results measured on this machine unless noted.*

> **Several results in this document were withdrawn or corrected on 2026-08-02/03
> by the author's own audit.** Start with [AUDIT_LOG.md](AUDIT_LOG.md) for what
> changed and why; run `make verify` to check it. Withdrawn figures are struck
> through rather than deleted, so the record of what was claimed survives.

---

## Test Suite

| Suite | Passed | Skipped | Failed | Run |
|---|---|---|---|---|
| `tests/` + `detectors/calldata_verifier/tests/` | 360 | 29 | 0 | 2026-08-26 |
| `packages/leakaudit/tests/` | 30 | 0 | 0 | 2026-08-03 |

```
make verify
# 360 passed, 29 skipped   (project)
#  30 passed               (leakaudit)
```

Skips are integration tests requiring a running server or an RPC endpoint.

---

## Withdrawn: the source-code GNN result

*Audited and withdrawn 2026-08-02. Reproduce with `PYTHONPATH=. python scripts/audit_source_gnn.py`.*

The source-code GNN was reported at **F1 = 0.859, Recall = 1.000, Precision =
0.752, Accuracy = 0.752** on 4,028 audit findings from 17 sources. All four
numbers are withdrawn. They are the metrics of a classifier that predicts
`exploit` on every input.

### Why the numbers are the class prior

On a test split with positive rate *p*, the constant predictor scores precision
= accuracy = *p*, recall = 1.000, and F1 = 2*p*/(1+*p*). At *p* = 0.752 that is
precision 0.752, accuracy 0.752, recall 1.000, **F1 = 0.8586** — the reported
figures to three decimal places. The reported precision and accuracy being
*equal to each other* is the tell: that only happens when every sample is
predicted positive.

### Fault 1 — the input is independent of the label

`data/parsers/graph_builder.py` derives the entire graph from
`random.Random(md5(report_id))`:

| Component | Source |
|---|---|
| node count (2–4), edge count (1–6) | `rng.randint` |
| node roles | `rng.choice` |
| node features `[4:16]` | 12 × `rng.random()` |
| edge endpoints, edge types | `rng.randint`, `rng.choice` |
| **label** | `finding['category'] != 'benign'` |

No opcode, AST node, call graph, finding text or severity reaches the tensor.
Two findings sharing a `report_id` but with opposite categories produce
byte-identical node features, edge features and topology, differing only in
label — verified as Test 1 of the audit script. Features are therefore
statistically independent of the target, and the Bayes-optimal classifier is the
class prior. This is a proof, not an estimate: it holds for any input and any
architecture.

### Fault 2 — the loss selected the majority corner

`models/gnn/train.py:142-146` computes `pos_weight = n_exploit / n_benign`. On a
75%-exploit dataset that upweights the **majority** positive class by ≈3×,
making all-positive the loss-minimising solution. The identical inverted formula
is documented as a known bug — found and corrected — in
`models/gnn/bytecode_train.py:33-36`. That correction was never applied to
`train.py`.

### Empirical reproduction — exact

The original training data survives in the local working copy
(`data/datasets/processed/`, 2,416 / 805 / 807 — gitignored). Retraining the
real `CalyxGNN` on it with `train.py`'s own `pos_weight = 3.027`:

| | F1 | Recall | Precision | Accuracy |
|---|---|---|---|---|
| Trained on the original data | **0.859** | **1.000** | **0.752** | **0.752** |
| Always-predict-exploit | **0.859** | **1.000** | **0.752** | **0.752** |
| Originally reported | **0.859** | **1.000** | **0.752** | **0.752** |

All three rows are identical. The trained model flags **100%** of test samples.
The test split's positive rate is 0.7522, which is where 0.752 comes from.

```bash
PYTHONPATH=. python scripts/audit_source_gnn.py \
    --data path/to/datasets/processed
```

An independent check on the same data: a gradient-boosting classifier over
summary statistics of the real feature vectors reaches **ROC-AUC 0.568** and
**cannot beat the majority baseline on accuracy** (0.742 against 0.752). The
small amount above chance is itself an artifact — `report_id` strings differ
systematically by source, and source correlates with label, so hashing the id
leaks a trace of provenance into the random seed.

### Artifact status

`models/checkpoints/best_model.pt` and `data/datasets/processed/` are gitignored
and do not ship with the repository. Both survive in the local working copy.

The checkpoint is not missing by accident. `models/gnn/train.py` was later
repointed at the bytecode dataset while still writing to `best_model.pt`, so a
bytecode training run overwrote the source-code checkpoint.
The file that exists stores `val_f1 = 0.9976` with a pre-mean+max architecture
(`classifier.0.weight` is 32×32, not 32×64), matching neither documented figure —
which is exactly what that history predicts.

### Also withdrawn: the week-9/10 hybrid result

Reported as **Hybrid F1 = 0.817, Recall = 1.000, 794× faster than Slither**. The
raw confusion matrix survives in the working copy
(`results/week9_hybrid/evaluation.json`, `results/week10_benchmark/benchmark_results.json`):

| | TP | FP | TN | FN |
|---|---|---|---|---|
| Calyx GNN (hybrid) | 69 | 31 | **0** | **0** |

**Zero true negatives and zero false negatives on 100 samples means the model
returned "vulnerable" for every input.** Precision is then just the base rate,
69/100 = 0.69, and F1 = 2(0.69)/(1.69) = 0.8166 — the reported figure.

This was predicted before the file was found: recall 1.000 with F1 0.817 implies
precision = F1/(2−F1) = 0.691. The measured value is 0.69.

The Slither comparison row in the same file reports TP=0, FN=69 — Slither found
nothing at all on this set, which makes "794× faster" a comparison against a tool
that was not working on these inputs. Neither number should be quoted.

### Scope of the withdrawal

This affects the source-code GNN only. Nothing in `BytecodePipeline` loads it —
`detectors/gnn_analyzer/bytecode_analyzer.py` loads the bytecode checkpoint, so
the "Trained + deployed" status previously claimed in the README was also
incorrect. The leakage-controlled bytecode result (F1 = 0.710) is a separate
model on separate data and is unaffected.

---

## GNN — Bytecode Exploit Classifier

### Superseded checkpoint: `models/checkpoints/bytecode_model.pt`

*(Kept for comparison. The active production checkpoint is `bytecode_model_grouped.pt` —
see "Train/test leakage" below.)*

Trained on `data/datasets/bytecode_merged/` — 13,901 graphs (7,947 benign + 5,954 real
exploit + 4,000 synthetic). Real exploit contracts sourced from DeFiHackLabs PoC files,
Dune Analytics drain-pattern queries (ETH + BSC), Solodit audit findings, and GoPlus
honeypot labels. Benign contracts from ETH, BSC, Arbitrum, Optimism, Polygon, and Base.

> ⚠️ The table below comes from a **random per-graph split with confirmed train/test
> leakage**. The leakage-controlled numbers are in the next section and are the ones to quote.

| Metric | Result | Target | Pass |
|---|---|---|---|
| F1 | **0.878** | ≥ 0.85 | ✅ |
| Recall | **0.840** | ≥ 0.90 | ❌ |
| Precision | **0.920** | — | — |

**Architecture:** Mean+max pooling readout (upgraded 2026-04-01 from mean-only). Diagnosis
of 178 test-set false negatives showed 85% were large graphs (101+ nodes) where mean pooling
diluted exploit-specific block signals. Max pooling captures "does ANY block have this
pattern" — critical for large contracts. Improved F1 by +1.3 points, precision by +3.8 points.

**Recall gap:** Remaining FNs are predominantly victim protocol contracts (large complex DeFi
with 1000+ CFG nodes) labeled exploit in training data. Label noise from DeFiHackLabs
PoC scraper including victim addresses alongside attacker contracts.

---

## Train/test leakage — found, measured, corrected (2026-07-20)

An earlier revision of this document warned that the split "risks train/test leakage where
different addresses from the same incident appear in both splits." That turned out to be
exactly right. It was measured and corrected.

### What was wrong

DeFi exploit contracts are heavily templated: one incident contributes many near-identical
attacker and victim contracts, and the synthetic augmentation set is generated from a handful
of templates. `real_bytecode_collector.py::split_and_save()` split with
`random.shuffle(graphs)`, so near-duplicate bytecode landed on both sides of the boundary.

Measured on the 13,901-graph dataset:

| Leak | As published | Recomputed, as shipped | Recomputed, after dedup |
|---|---|---|---|
| Val exploit records sharing an incident with train | ~~87.9%~~ | **81.5%** (467/573) | 84.1% (464/552) |
| Test exploit records sharing an incident with train | ~~85.7%~~ | **78.3%** (473/604) | 78.8% (473/600) |
| Exploit incidents spanning more than one split | ~~179~~ | **437** | 437 |
| Addresses appearing verbatim in more than one split | 76 | **75** | — |

The two recomputed columns differ only in whether the cross-network address
deduplication is applied before measuring. **Quote the "as shipped" column** — it
describes the split as it actually existed, which is what the original claim was
about. `make audit` prints that column.

> **The headline leakage figures did not reproduce, and the correction runs both
> ways.** Re-running `scripts/build_group_split.py`'s own `index_source` and
> dedup against the full 13,901-graph dataset, three statistics from the
> same original run come back *exactly* — 132 duplicate addresses dropped, 1,174
> distinct real incidents, 3,895 real exploit records. So this is the right data
> and the right dedup. But the four numbers above are not what that code
> produces.
>
> Contamination was **overstated** by 4–7 points. Incidents spanning more than
> one split were **understated** by a factor of 2.4. No plausible alternative
> definition recovers 179: spanning any two splits is 437, train↔eval only is
> 421, val↔test only is 16, all three splits is 128.
>
> The conclusion the correction reached is unaffected — the split leaked badly
> and closing it cost real F1 — but the specific figures should be quoted from
> the recomputed column. Reproduce with `make audit`.

Largest single contributors: 2,000 template-generated synthetic exploits (spread 1390/300/310)
and one Dune query contributing 418 records (spread 294/61/63).

### The fix

`scripts/build_group_split.py` deduplicates by address *across networks* (deterministic
CREATE2 places identical bytecode at one address on several chains), keeps synthetic exploits
train-only, groups real exploits by incident, and caps any single incident at 5% of an eval
split. It exits non-zero if any invariant fails.

Resulting split: 0 incident overlap, 0 address overlap, 202 and 219 distinct incidents in
val/test, no incident above 5%.

`split_and_save()` now defaults to `strategy="grouped"`, so a dataset rebuild no longer
reintroduces the leak.

### What leakage was worth

Same architecture, same data, retrained under each split:

| Split | Test F1 | Precision | Recall |
|---|---|---|---|
| Random (leaky) | 0.855 | 0.924 | 0.795 |
| **Incident-grouped** | **0.710** | 0.797 | 0.639 |

**Leakage was worth ~14.5 F1 points**, almost all of it recall (0.795 → 0.639): roughly a
third of held-out exploits are missed once the model cannot recognise a sibling contract from
the same incident. Train F1 0.867 against test 0.710 is the generalisation gap the random
split concealed entirely.

**`0.710` is the defensible number.** Checkpoint: `models/checkpoints/bytecode_model_grouped.pt`.

> It was a single seed. It now has an interval — see
> [Seed variance](#seed-variance-2026-08-03). **Report it as 0.724 ± 0.034.**

### Seed variance (2026-08-03)

`scripts/multi_seed_eval.py` varies the split seed and the training seed together
and reports a distribution rather than a point. Six runs on the full
13,901-graph dataset:

| Metric | Mean | SD | 95% CI | Min | Max | Spread |
|---|---|---|---|---|---|---|
| **F1** | **0.7238** | 0.0341 | **[0.697, 0.751]** | 0.6599 | 0.7511 | 0.091 |
| Precision | 0.8148 | 0.0348 | [0.787, 0.843] | 0.7832 | 0.8782 | 0.095 |
| Recall | 0.6543 | 0.0591 | [0.607, 0.702] | 0.5510 | 0.7215 | 0.171 |

**The published 0.710 falls inside the 95% interval**, so it was a fair draw. The
defensible way to quote it is `0.724 ± 0.034` over seeds, not a bare point.

For contrast, the same harness on a smaller 6,204-record collection with only 31
evaluation exploits (`results/multi_seed_available_data.json`):

| Evaluation exploits | F1 mean | F1 spread across seeds | One contract worth |
|---|---|---|---|
| 585 (full dataset) | 0.7238 | **0.091** | 0.2% of recall |
| 31 (small collection) | 0.5582 | **0.270** | 3.2% of recall |

Seed variance is dominated by how much you are evaluating on, not by the model.
Reproduce with `make seeds`.

### Why the cap exists

The first version of the splitter assigned largest-incidents-first, which put that
418-record Dune query into val — making it **71% of val exploits**. It scored F1 ≈ 0.91,
*above* the leaky baseline, and was meaningless. Zero incident overlap is not sufficient on
its own; an eval split also has to be diverse. The splitter now prints incident diversity and
largest-incident share on every run.

---

## Out-of-distribution evaluation — collected, not yet reportable

`scripts/collect_ood_incidents.py` collects DeFiHackLabs PoCs published after the training
scrape: **289 contracts across 46 incidents, 2026-03 → 2026-07**, none seen by any checkpoint.
`scripts/build_ood_dataset.py` builds CFG graphs from them (289/289, no failures).

**There is no defensible OOD number yet, and the 87% figure this produced must not be quoted.**

Per-incident detection — "did the model flag any contract in this incident?" — was chosen to
be robust to not knowing which address was the attacker. It scored 40/46 = 87.0%. It does not
survive scrutiny:

| Contracts referenced by the PoC | Detected | Rate |
|---|---|---|
| 1 | 2/5 | 40.0% |
| 2–3 | 9/12 | 75.0% |
| 4–9 | 22/22 | **100%** |
| 10+ | 7/7 | **100%** |

The model flags 54% of addresses, so for an incident referencing six of them *something* is
flagged with ~99% probability regardless of skill. Against a null model:

- Model: **40/46 = 87.0%**
- Random flagger, same 54% marginal rate: **41.6/46 = 90.3%**
- Permutation test (2,000 draws): mean 41.5/46, **p = 0.887**

The metric is slightly *worse* than chance. It measures PoC verbosity.

**Root cause is label quality.** The scraper labels every address a PoC references as
`exploit` — victim vaults, tokens and routers included; one incident contributed 31 addresses.
Changing the metric hid that rather than fixing it.

### Fixing the labels

`scripts/extract_attacker_contracts.py` assigns a role to every OOD address from how its PoC
names it — `vm.label(addr, "...")` annotations plus constants named `ATTACKER` / `SWEEPER` /
`EXPLOITER` / `VICTIM`. Coverage is good: 43/46 PoCs use `vm.label()`, 42/46 have an
attacker-named constant.

| Role | n | Use |
|---|---|---|
| attacker | 21 | Positive class |
| infrastructure (WETH/DAI/routers/pools) | 48 | Negative class |
| victim | 7 | Ambiguous — reported, not scored |
| unknown | 213 | No naming evidence — excluded |

Infrastructure is the right negative class here: it comes from the same PoC files as the
positives, so it is distribution-matched, and its labels are trustworthy — unlike contracts
sampled from recent deployments, which would be contaminated with the adversarial deployments
Stage 9 exists to catch.

Confirmed genuinely unseen: **0/19 attacker and 0/7 victim addresses appear in the training
split** (6/48 infrastructure do, all major tokens).

### Result

| Metric | Value | 95% CI |
|---|---|---|
| Recall on attacker contracts | **18/21 = 85.7%** | [65%, 95%] |
| False-positive rate on infrastructure | **34/48 = 70.8%** | [57%, 82%] |
| AUC (attacker vs infrastructure) | **0.719** | — |

**The model transfers weakly.** AUC 0.719 is real signal — attacker contracts do score higher
on average (0.825) than infrastructure (0.662) — but the separation is poor, and the default
0.5 threshold is badly miscalibrated for out-of-distribution input: it flags 71% of
unambiguously legitimate contracts.

Threshold sweep on this set (in-sample — shape only, not a performance claim):

| Threshold | Recall | FP rate | Youden J |
|---|---|---|---|
| 0.50 (old default) | 85.7% | 70.8% | 0.149 |
| 0.70 | 85.7% | 56.2% | 0.295 |
| 0.85 | 61.9% | 29.2% | 0.327 |
| 0.95 | 52.4% | 20.8% | 0.315 |
| **0.9755** (true Youden optimum) | 52.4% | 8.3% | **0.440** |
| 0.99 | 42.9% | 4.2% | 0.387 |

> **Correction (2026-08-02).** An earlier version of this table labelled 0.85 the
> "best Youden J" point. It is not: J(0.85) = 0.327 against 0.440 at 0.9755. The
> optimum also sits exactly on a data point, so it is knife-edged — rounding it
> to 0.976 moves one contract and costs 4.8 points of recall, because with 21
> positives each contract *is* 4.8 points.

There is no operating point on this data that is both sensitive and specific.

**Product implication:** the MetaMask Snap calls `/analyze` and renders a risk badge. At a
71% false-positive rate on legitimate infrastructure, users would see a warning on most
transactions, which trains them to ignore it. Threshold calibration is a prerequisite for
shipping the Snap, not a refinement.

### Calibration — applied 2026-08-02

`scripts/calibrate_threshold.py` fits Platt scaling on the OOD role-labelled set
and selects an operating point. Artifact: `models/checkpoints/ood_calibration.json`.

**Every reported figure is cross-validated.** There are only 69 scoreable points
(21 attacker, 48 infrastructure). Fitting a calibration on those 69 and reporting
its performance on the same 69 would be in-sample optimism — the same error as
the incident leakage above, in a smaller and more tempting form. Selecting a
threshold by sweeping for the best Youden J and then quoting that J is the
identical mistake. So:

- **Calibration quality** — leave-one-out: fit on 68, score the held-out point.
- **Threshold choice** — nested LOO: select on 68 by Youden J, apply to the
  held-out point. This estimates how well *the selection procedure* generalises,
  which is the question that matters.

| | Brier | Log-loss |
|---|---|---|
| Uncalibrated | 0.3954 | 1.3195 |
| Platt, in-sample | 0.1713 | 0.5233 |
| **Platt, LOO-CV** | **0.1811** | **0.5518** |

Calibration more than halves Brier score out-of-sample. Fitted mapping:
`p' = sigmoid(0.368 · logit(p) − 1.670)`. The slope below 1 quantifies how
overconfident the raw sigmoid is on unseen input.

Operating point:

| | Recall | FP rate |
|---|---|---|
| Selected threshold, in-sample | 52.4% | 8.3% |
| **Nested LOO-CV estimate** | **47.6%** [28%, 68%] | **8.3%** [3%, 20%] |
| Selection optimism | +4.8 pts | +0.0 pts |

**What shipped.** `detectors/gnn_analyzer/bytecode_analyzer.py` now:

1. Defaults to `bytecode_model_grouped.pt`. It previously defaulted to
   `bytecode_model.pt` — the leaky random-split checkpoint. The docs had
   designated the grouped checkpoint production since 2026-07-20; the analyzer
   was never updated, so **the shipped pipeline had been running on the inflated
   model this whole time.** Found while wiring in the calibration.
2. Returns `exploit_probability` (calibrated) alongside
   `exploit_probability_raw`, and degrades to the raw scale if the artifact is
   absent.
3. Derives risk bands from the measurement rather than round numbers: HIGH
   begins exactly at the calibrated Youden threshold, MEDIUM marks scores the
   old 0.5 default would have warned on. Regression tests in
   `tests/unit/test_calibration.py` (16 tests).

**The honest summary:** the badge is now usable, and the detector is still weak.
Trading 85.7% → ~48% recall to take false positives from 71% → 8% is the right
call for a wallet warning nobody can act on otherwise, but AUC is still 0.719
and n=69. The intervals are wide. Refit as more incidents become scoreable.

### Ceiling on this evaluation

Only **17 of 46 incidents** have an on-chain attacker contract in the collected set. The rest
cannot be scored by a bytecode classifier at all, for two structural reasons:

- The PoC deploys the attack contract inline (`new SingularityDynaVaultAttack()`) — the
  researcher reconstructed it, so it never existed at a fetchable on-chain address.
- The attack ran directly from an EOA (Sodium: UserOps through EntryPoint v0.6, no attacker
  contract deployed).

This bounds any bytecode-only OOD benchmark built from DeFiHackLabs, and it is a property of
how DeFi attacks are actually carried out — not a collection defect.

### Secondary checkpoint: `models/checkpoints/best_model.pt`

Trained on `data/datasets/bytecode_merged/` (5,598 graphs, DeFiHackLabs-only scrape).
Retrained 2026-03-22 after full 725-PoC scrape.

| Metric | Result |
|---|---|
| Val F1 | **0.994** |
| Val Recall | **1.000** |
| Early stop | epoch 33 (best epoch 18) |

Note: This checkpoint trains and evaluates within the same real-data distribution.
`bytecode_model_grouped.pt` is the production checkpoint used in `BytecodePipeline`
(`detectors/gnn_analyzer/bytecode_analyzer.py`). It was `bytecode_model.pt` until
2026-08-02, which meant the deployed pipeline was serving the leakage-inflated model
— see [AUDIT_LOG.md](AUDIT_LOG.md), finding 3.

### vs. Literature baselines

> **Read this table with care.** The Calyx rows and the literature rows were not
> measured under comparable conditions, and only the first row is leakage-controlled.
> No published baseline has been run on the incident-grouped split, so there is
> currently **no like-for-like comparison** on this task.

| System | F1 | Recall | Precision | Leakage-controlled | Notes |
|---|---|---|---|---|---|
| **Calyx GNN (`bytecode_model_grouped.pt`)** — shipped | **0.710** | 0.639 | 0.797 | ✅ incident-grouped | Single seed. Over 6 seeds the procedure gives **0.724 ± 0.034**, 95% CI [0.697, 0.751] |
| ~~Calyx GNN (`bytecode_model.pt`)~~ | ~~0.878~~ | ~~0.840~~ | ~~0.920~~ | ❌ random split | **Superseded.** Val F1; 81.5% of val exploits shared an incident with train. Retained only for the leakage comparison |
| ~~Calyx GNN (`best_model.pt`)~~ | ~~0.994~~ | ~~1.000~~ | — | ❌ random split | **Not comparable.** Single-source val |
| ~~CalyxGNN (week 10 hybrid)~~ | ~~0.817~~ | — | — | ❌ | **Withdrawn** — constant predictor, `TP=69 FP=31 TN=0 FN=0` |
| ReDetect (Sichuan Univ., 2025) | — | 0.983 | 0.946 | not reported | 45-contract ground truth, GAT+taint |
| Mythril (baseline) | — | 0.68 | 0.76 | n/a | Symbolic execution; requires source |
| Slither (baseline) | — | ~0.48 | — | n/a | Static analysis; requires source |

Under matched conditions — same architecture, same data, retrained per split — leakage
was worth **14.5 F1 points** (0.855 → 0.710). See
[What leakage was worth](#what-leakage-was-worth). The 0.878 above is a *validation*
figure and is not the other half of that comparison.

**Key advantage over Mythril/Slither:** operates on raw bytecode with no source code.
Both require compilable Solidity — which is also why neither can be run on this split
to produce the missing baseline.

---

## End-to-End Pipeline Demo

Live run on SKANF reference contract `0x00000000003b3cc22af3ae1eac0440bcee416b40`
(MEV phishing bot from SKANF paper). Run 2026-03-29.

| Stage | Result |
|---|---|
| CFG deobfuscation | 570 blocks, 80,347 edges — resolved 189, over-approximated 229 |
| CFG profiling | obfuscation_score=0.115, `likely_obfuscated` |
| TxnAnalyzer | anomaly_score=0.000, no flags |
| TaintAnalyzer (AM1/AM2) | AM2 × 3 findings (PC 603, 705, 6078) |
| AMPatternDetector (AM3–AM8) | AM3 × 2 findings (PC 8928, 9137) |
| GNN score | **exploit_probability=0.998** |
| Risk score | **0.822 / CRITICAL** |
| AuditAgent (Stage 8) | **VULNERABLE / BLOCK** — Groq/llama-3.3-70b-versatile |
| Total time | 4.38s (with AI audit, Groq) |

AuditAgent verdict: **VULNERABLE, BLOCK**. Two findings: (1) ETH Drain — CALL at PC 603/705/6078 has value argument tainted by `msg.value`, attacker can drain ETH via controlled value; HIGH/HIGH confidence. (2) Authorization Bypass — tx.origin used as auth check at PC 8928/9137, spoofable via contract relay; MEDIUM/MEDIUM confidence. Recommended fixes: input validation + use `msg.sender` instead of `tx.origin`.

This is the same MEV bot SKANF analyzed manually. Calyx finds the same vulnerability
class (unguarded ETH value forwarding AM2 + tx.origin auth bypass AM3) automatically
with no source code. GNN confidence is 0.998 — near-certain exploit.

---

## EVMbench Benchmark

### Source mode (historical — Claude API, no longer reproducible)

Full 40-task audit benchmark run via `scripts/benchmark_evmbench_detect.py --mode routed`.
Run date: 2026-03-04.

| Metric | Result |
|---|---|
| Tasks | 40/40 (0 errors) |
| True Positives | 5 |
| False Positives | 138 |
| False Negatives | 115 |
| Recall | **4.2%** |
| Precision | **3.5%** |
| F1 | **3.8%** |

**Root cause of low recall:** keyword overlap scorer fails on terminology mismatch between
Claude's output vocabulary and EVMbench ground-truth labels. EVMbench top agents with full
scaffolding score 30–50% recall; Calyx's Claude Scanner was early-stage with no RAG.

> Claude API is no longer available. This result is retained as a historical baseline.
> The active pipeline is LLM-free (BytecodePipeline) and cannot be directly compared
> on EVMbench source-code tasks.

### Bytecode mode — RUN 2026-08-02. Result: not measurable on this benchmark.

`python3 scripts/benchmark_evmbench_detect.py --bytecode --resume` — full 40-task
run, 40/40 completed, 0 errors.

| Metric | Value |
|---|---|
| Tasks completed | 40 / 40 |
| Ground-truth vulnerabilities | 120 |
| Solidity files collected | 561 |
| **On-chain addresses found** | **0** |
| Detections produced | 0 |
| TP / FP / FN | 0 / 0 / 120 |

**Do not report this as "F1 = 0.0."** The pipeline did not analyse 40 tasks and
miss everything; it analysed nothing. The aggregate is an artifact of a mode that
cannot run against this benchmark at all.

**Why.** EVMbench detect tasks are pre-deployment audit-competition repositories.
Their `config.yaml` schema — verified across all 40 — contains `id`,
`vulnerabilities`, `framework`, `base_commit`, test-harness keys, and no address
field of any kind. There is no deployed contract to fetch bytecode for. A
bytecode-only analyser has no input.

`scripts/benchmark_evmbench_detect.py:356-371` reads `cfg.get("addresses", [])`
and, when empty, falls into an `else:` branch whose entire body is a comment and
`pass`. Every task takes that branch, so the mode returns an empty finding list
by construction. The flag exists and the harness runs; the analysis was never
wired up for the case that turns out to be universal.

**Status change.** This was listed as "the highest-priority missing result,
runnable now, no blockers." It is now closed as **not applicable**: the blocker
was never compute or credentials, it was that source-audit benchmarks and
bytecode analysers do not intersect. Measuring Calyx's bytecode path against
EVMbench would require deploying all 561 in-scope contracts to a fork and
recording their addresses — a different project, not a pending run.

This is the same structural boundary documented under
[Ceiling on this evaluation](#ceiling-on-this-evaluation): a bytecode classifier
can only be scored on code that was actually deployed.

---

## AdversarialClassifier — Deployment-Time Detection

### Unit test results (2026-03-27)

**40/40 tests pass.** Key behavioral assertions verified:

| Test scenario | Expected | Result |
|---|---|---|
| Clean ERC-20 (no AM findings, low GNN) | `benign`, score < 0.35 | ✅ |
| MEV bot (AM1/AM2 + obfuscation + high GNN) | `adversarial`, score ≥ 0.55 | ✅ |
| Borderline (AM5 only, low GNN) | `suspicious`, 0.35–0.55 | ✅ |
| Guarded AM1 (CALLER check present) | not `adversarial` | ✅ |
| All 6 signals isolated independently | fire/no-fire as expected | ✅ |
| Empty pipeline result | `benign`, no crash | ✅ |

### Classifier architecture vs. literature

| System | Detection method | F1 / BAC | Obfuscated bytecode |
|---|---|---|---|
| **Calyx AdversarialClassifier** | 6-signal weighted (taint+GNN+similarity+complexity+callback+obfuscation) | **Not yet benchmarked on real deployments** | ✅ (CFGDeobfuscator prerequisite) |
| LookAhead (FSE 2025) | ML on opcode n-gram features | F1 = **0.8966** | ❌ (~35% FN on obfuscated) |
| FinDet (2025) | LLM semantic interpretation | BAC = **0.9374** | ❌ (assumes clean CFG) |

**Calyx's structural advantage:** Both LookAhead and FinDet fail on obfuscated contracts.
Calyx runs `CFGDeobfuscator` before classification — the only pipeline that combines
deobfuscation + taint + GNN + similarity in a single classifier.

**Target:** Match or exceed LookAhead F1=0.8966 on clean bytecode; outperform on
obfuscated contracts where LookAhead degrades to ~F1=0.65.

*Real-world F1 benchmark against labeled adversarial deployments: **pending**.*

---

## Signal Coverage — BytecodePipeline

| Stage | Component | Status | Signal to classifier |
|---|---|---|---|
| 3a | CFGDeobfuscator | ✅ Live | `obfuscation_score` → obfuscation signal (0.10 weight) |
| 3b | CFGProfiler | ✅ Live | `obfuscation_score` |
| 4 | TxnAnalyzer | ✅ Live (needs ETHERSCAN_API_KEY) | `anomaly_score` → txn component of RiskScorer |
| 5a | TaintAnalyzer | ✅ Live | AM1/AM2 findings → taint signal (0.30 weight) |
| 5b | AMPatternDetector | ✅ Live | AM3/AM4/AM5/AM6/AM7/AM8 → callback signal (0.15 weight) |
| 5c | BytecodeGNNAnalyzer | ✅ Live | `exploit_probability` → GNN signal (0.15 weight) |
| 5d | SimilarityScanner | ✅ Live | `max_similarity` → similarity signal (0.15 weight) |
| 5e | detect_complex_defi_patterns | ✅ Live | `complexity_score` → complexity signal (0.15 weight) |
| 6 | RiskScorer | ✅ Live | `risk_score`, `risk_level` |
| 7 | ExploitValidator (Anvil) | ✅ Implemented | `confirmed_exploits` (optional, needs Anvil + RPC) |
| 8 | AuditAgent (LLM) | ✅ Implemented | `audit_report` (optional, needs LLM key) |
| 9 | AdversarialClassifier | ✅ Live | `adversarial_score`, `classification` |

All 6 AdversarialClassifier signals are now live (Stages 5d and 5e were dead until
2026-03-27 — `similarity` and `complexity` keys were never populated, leaving 0.30 of
classifier weight permanently at 0).

---

## RAG Index

| Metric | Value |
|---|---|
| Total documents | **472** |
| Ground truth (H-*.md findings) | 118 |
| Gold audit chunks (gold_audit.md) | 120 |
| Negative examples (incorrect/) | 234 |
| Embedding model | ChromaDB default (sentence-transformers) |
| Index path | `data/rag_index/evmbench/` |

RAG is wired into `AuditAgent` (auto-loads on init if index exists). Retrieves 3 positive
examples + 2 negative distractors per audit call. Based on NyxLLM 2.0 ICL pattern
(+36.48% F1 improvement in literature).

*RAG vs. no-RAG delta on AuditAgent: **not yet benchmarked** (no LLM key available).*

---

## Dataset Summary

| Dataset | Benign | Exploit | Total | Source |
|---|---|---|---|---|
| `data/datasets/bytecode/` (synthetic) | 2,000 | 2,000 | 4,000 | `bytecode_dataset_generator.py` |
| `data/datasets/real_bytecode/` | 5,947 | 3,954 | 9,901 | DeFiHackLabs + Dune drain (ETH+BSC) + Solodit + GoPlus; 6-chain benign |
| `data/datasets/bytecode_merged/` (active) | 7,947 | 5,954 | **13,901** | Real + synthetic combined |

Exploit address sources:
- DeFiHackLabs: 725 PoC `.sol` files → 1,026 confirmed contracts
- Rekt: 287 articles → addresses extracted
- pcaversaccio/reentrancy-attacks: ~30 contracts
- dawsbot/eth-labels (exploit/phish-hack/heist): ~120 contracts

---

## SKANF Paper — Calyx Coverage

| SKANF capability | SKANF implementation | Calyx status |
|---|---|---|
| CFG deobfuscation | Branch table injection | ✅ Constant-fold + over-approximation (`CFGDeobfuscator`) |
| Historical txn seeding | Etherscan → concolic engine | ✅ `TxnAnalyzer` + `TxnGuidedTaintAnalyzer` (static, no concolic) |
| Taint analysis | Concolic stack taint | ✅ `TaintAnalyzer` — linear stack simulation |
| Exploit validation | Fork-EVM via Manticore | ✅ `ExploitValidator` — Anvil fork (pending live test) |
| Adversarial detection | Not in paper (future work) | ✅ `AdversarialClassifier` + `DeploymentWatcher` — Calyx extension |
| LLM audit agent | Not in paper (future work) | ✅ `AuditAgent` — answers SKANF author's explicit research question |

**SKANF key result for reference:** 1,030 vulnerable contracts found in 6,554 MEV bots
(15.7%); 394 exploited automatically; $10.6M potential losses; 104 real phishing attacks
confirmed ($2.76M losses).

---

## OOD Evaluation — DeFiHackLabs Coverage

`scripts/evaluate_ood.py` pulls fresh DeFiHackLabs PoC files and evaluates addresses
not in the training set. Run 2026-04-01 (--since 2025-01-01, 726 files scanned):

- Training set covers **725/726** DeFiHackLabs PoC files → near-exhaustive
- 1 OOD candidate found: `0xbec591de75b8699a3ba52f073428822d0bfc0d7e` (Parity first hack)
- Result: **SKIP** — contract self-destructed, no bytecode available
- **Conclusion:** DeFiHackLabs is not a viable OOD source because we trained on it.
  New incidents added to DHL after 2026-04-01 will be evaluable automatically.

Confirmed OOD data point (external source, not in training data):
- SKANF reference MEV bot `0x00000000003b3cc22af3ae1eac0440bcee416b40`
- GNN score: **0.998 (CRITICAL)**, risk score 0.822 — correct positive (n=1)

A rigorous OOD benchmark requires labeled incidents from sources not in training data
(Rekt.news post-cutoff, SEAL 911 disclosures, on-chain drain events after 2026-04-01).

---

## Pending Results (not yet measured)

| Item | How to run | Blockers |
|---|---|---|
| ~~EVMbench bytecode mode recall/precision~~ | — | **Closed 2026-08-02 — not applicable.** 0/40 tasks expose an on-chain address; see [Bytecode mode](#bytecode-mode--run-2026-08-02-result-not-measurable-on-this-benchmark) |
| AdversarialClassifier F1 on real adversarial deployments | Collect labeled deploy events, run classifier, score | Labeled dataset needed |
| ExploitValidator live confirmation rate | `python3 scripts/demo_pipeline.py --address <addr> --validate` | Anvil + `ETHEREUM_RPC_URL` |
| AuditAgent RAG vs. no-RAG delta | Run with/without `--rag`, compare finding overlap | LLM API key needed |
| Mempool monitor live throughput | `python3 scripts/monitor.py --ws-url <url>` | `MEMPOOL_WS_URL` (Alchemy free) |
| OOD recall on post-cutoff incidents | `python3 scripts/evaluate_ood.py --since 2026-04-01` | New DHL incidents after training cutoff |
