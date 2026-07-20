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

### Active checkpoint: `models/checkpoints/bytecode_model.pt`

Trained on `data/datasets/bytecode_merged/` — 13,901 graphs (7,947 benign + 5,954 real
exploit + 4,000 synthetic). Real exploit contracts sourced from DeFiHackLabs PoC files,
Dune Analytics drain-pattern queries (ETH + BSC), Solodit audit findings, and GoPlus
honeypot labels. Benign contracts from ETH, BSC, Arbitrum, Optimism, Polygon, and Base.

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

> ⚠️ **Evaluation caveat:** F1=0.878 is an **in-distribution validation metric** — the test
> set is a held-out split of the same sources used for training (DeFiHackLabs, Dune, Solodit).
> This risks train/test leakage where different addresses from the same incident appear in
> both splits. No out-of-distribution benchmark against fresh post-cutoff exploits has been
> run yet. The SKANF paper uses fork-EVM exploitation as ground truth — we have one confirmed
> OOD result (MEV bot `0x000000000...` scored CRITICAL, verified). A rigorous evaluation
> against labeled 2026 incidents not present in training data is pending.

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
