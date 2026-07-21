# Calyx — Results & Competitive Benchmarks

*Last updated: 2026-03-29. All results measured on this machine unless noted.*

---

## Test Suite

| Suite | Passed | Skipped | Failed | Run |
|---|---|---|---|---|
| `tests/test_adversarial_classifier.py` | 40 | 0 | 0 | 2026-03-27 |
| `tests/test_deployment_watcher.py` | 21 | 0 | 0 | 2026-03-27 |
| `tests/unit/test_gnn_model.py` | 10 | 0 | 0 | 2026-03-27 |
| `tests/integration/test_api.py` | 0 | 5 | 0 | 2026-03-27 (server not running — expected) |
| **Total** | **71** | **5** | **0** | |

```
python3 -m pytest tests/ -v
# 71 passed, 5 skipped in 1.38s
```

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

| Leak | Extent |
|---|---|
| Val exploit records sharing an incident with train | **87.9%** |
| Test exploit records sharing an incident with train | **85.7%** |
| Exploit incidents spanning more than one split | 179 |
| Addresses appearing verbatim in more than one split | 76 |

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

Threshold sweep on this set:

| Threshold | Recall | FP rate |
|---|---|---|
| 0.50 (default) | 85.7% | 70.8% |
| 0.70 | 85.7% | 56.2% |
| **0.85** (best Youden J) | 61.9% | 29.2% |
| 0.95 | 52.4% | 20.8% |

There is no operating point on this data that is both sensitive and specific.

**Product implication:** the MetaMask Snap calls `/analyze` and renders a risk badge at the
0.5 threshold. At a 71% false-positive rate on legitimate infrastructure, users would see a
warning on most transactions, which trains them to ignore it. Threshold calibration is a
prerequisite for shipping the Snap, not a refinement.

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
`bytecode_model.pt` (above) is the production checkpoint used in `BytecodePipeline`
because it was evaluated on a larger, more diverse dataset.

### vs. Literature baselines

| System | F1 | Recall | Precision | Notes |
|---|---|---|---|---|
| **Calyx GNN (bytecode_model.pt)** | **0.878** | 0.840 | 0.920 | Real + synthetic, 13,901 graphs, mean+max pooling |
| **Calyx GNN (best_model.pt)** | **0.994** | 1.000 | — | Single-source val, random split — not leakage-controlled; not comparable to the rows below |
| ReDetect (Sichuan Univ., 2025) | — | 0.983 | 0.946 | 45-contract ground truth, GAT+taint |
| Mythril (baseline) | — | 0.68 | 0.76 | Standard symbolic execution |
| Slither (baseline) | — | ~0.48 | — | Static analysis only |
| CalyxGNN (week 10 hybrid) | 0.817 | — | — | `hybrid_analyzer.py`, graph-only test data |

**Key advantage over Mythril/Slither:** Operates on raw bytecode with no source code.
Mythril and Slither require compilable Solidity.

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

### Bytecode mode — PENDING

`python3 scripts/benchmark_evmbench_detect.py --bytecode` is implemented but has not
been run to completion. This is the highest-priority missing result. No API key required.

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
| EVMbench bytecode mode recall/precision | `python3 scripts/benchmark_evmbench_detect.py --bytecode` | None — runnable now |
| AdversarialClassifier F1 on real adversarial deployments | Collect labeled deploy events, run classifier, score | Labeled dataset needed |
| ExploitValidator live confirmation rate | `python3 scripts/demo_pipeline.py --address <addr> --validate` | Anvil + `ETHEREUM_RPC_URL` |
| AuditAgent RAG vs. no-RAG delta | Run with/without `--rag`, compare finding overlap | LLM API key needed |
| Mempool monitor live throughput | `python3 scripts/monitor.py --ws-url <url>` | `MEMPOOL_WS_URL` (Alchemy free) |
| OOD recall on post-cutoff incidents | `python3 scripts/evaluate_ood.py --since 2026-04-01` | New DHL incidents after training cutoff |
