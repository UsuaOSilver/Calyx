# Calyx — System Architecture

**Last updated: 2026-03-27 (v0.5.3)**

> **Note:** Claude Scanner (Anthropic API) is **not implemented** — no API credits available.
> Both source-code and bytecode paths use fully LLM-free detection.
> Stage 8 (AuditAgent) uses free-tier Gemini/Groq. Stage 9 (AdversarialClassifier) is LLM-free.

---

## Overview

Calyx is a smart contract security analysis system that combines three complementary
detection layers into a unified pipeline and implements a full SKANF-style bytecode
analysis path for closed-source contracts
(Gap 1: CFG deobfuscation, Gap 2: static taint analysis, Gap 3: fork-EVM exploit validation).
All detection is LLM-free — no external API keys required for analysis.

---

## Pipeline Diagram

```
INPUT
  ├── Contract address  (source unavailable)
  └── Solidity source   (source available)
         │
         ├─────────────────────────────────────────────────┐
         │                                                 │
   SOURCE PATH                                    BYTECODE PATH (SKANF-style)
         │                                                 │
         ▼                                                 ▼
┌──────────────────────┐                    ┌──────────────────────────┐
│  Calldata Verifier   │                    │  Etherscan V2 API        │
│  verifier.py         │                    │  etherscan_client.py     │
│  · ABI decode        │                    │  → raw bytecode hex      │
│  · UI vs calldata    │                    └────────────┬─────────────┘
│  · Bybit-style phish │                                 │
└─────────┬────────────┘                    ┌────────────▼─────────────┐
          │                                 │  CFG Profiler            │
          ▼                                 │  cfg_profiler.py         │
┌──────────────────────┐                    │  · indirect jump count   │
│  GNN Analyzer        │                    │  · obfuscation_score     │
│  gnn_analyzer/       │                    └────────────┬─────────────┘
│  CalyxGNN 3-layer    │                                 │
│  GCN, 8,737 params   │                    ┌────────────▼─────────────┐
│  best_model.pt       │                    │  Decompiler              │
│  WITHDRAWN 2026-08-02│                    │  decompiler.py           │
│  → gnn_score [0,1]   │                    │  · panoramix pseudocode  │
└─────────┬────────────┘                    │  · disassembly fallback  │
          │                                 └────────────┬─────────────┘
          ▼                                              │
┌──────────────────────┐                    ┌────────────▼─────────────┐
│  Slither Analyzer    │                    │  Txn Analyzer            │
│  slither_analyzer.py │                    │  txn_analyzer.py         │
│  · GNN HIGH → runs   │                    │  · AM1–AM5 anomaly flags │
│  · Validates signal  │                    │  · anomaly_score [0,1]   │
└─────────┬────────────┘                    └────────────┬─────────────┘
          │                                              │
          │                                 ┌────────────▼─────────────┐
          │                                 │  AM Pattern Det.         │
          │                                 │  AMPatternDetector       │
          │                                 │  · AM3 tx.origin guard   │
          │                                 │  · AM4 approve+xferFrom  │
          │                                 │  · AM5 callback no check │
          │                                 │  (AM1/AM2 → TaintAnalyzer│
          │                                 │   No API required)       │
          │                                 └────────────┬─────────────┘
          │                                              │
          │                                 ┌────────────▼─────────────┐
          │                                 │  Bytecode GNN            │
          │                                 │  BytecodeGNNAnalyzer     │
          │                                 │  · CFG graphs from       │
          │                                 │    basic blocks          │
          │                                 │  bytecode_model_grouped  │
          │                                 │    F1=0.710, R=0.639     │
          │                                 │    (13,901 real+synth)   │
          │                                 │  → gnn_score [0,1]       │
          │                                 └────────────┬─────────────┘
          │                                              │
          ▼                                              ▼
┌─────────────────────────────────────────────────────────────────────┐
│  CFG Deobfuscator (Stage 3a — Gap 1)                               │
│  cfg_deobfuscator.py                                                │
│  · constant-fold JUMP targets from block's push/arithmetic chain   │
│  · over-approximate indirect jumps → connect to all JUMPDESTs      │
│  → complete CFG (resolved + approximated edges, no missing paths)  │
└─────────────────────────────────────────────────────┬───────────────┘
                                                      │
          ▼                                           ▼
┌─────────────────────────────────────────────────────────────────────┐
│  Taint Analyzer (Stage 5a — Gap 2)                                 │
│  taint_analyzer.py                                                  │
│  · linear stack simulation: tags calldata/value/origin/caller      │
│  · taint propagates through arithmetic, bitwise, MLOAD/SLOAD       │
│  · parallel stack_val tracks raw PUSH constants for ERC-20 check   │
│  · CALL with tainted 'to' → AM1  |  tainted 'value' → AM2         │
│  · CALLER+EQ+JUMPI guard suppresses AM1                            │
│  · AM1 annotated: erc20_sensitive + sensitive_token_addr           │
│  → AM1/AM2 findings with taint_source + SKANF sensitivity fields   │
└─────────────────────────────────────────────────────┬───────────────┘
                                                      │
          ▼                                           ▼
┌─────────────────────────────────────────────────────────────────────┐
│  Risk Scorer (Stage 6)                                              │
│  risk_scorer/scorer.py                                              │
│                                                                     │
│  risk_score = 0.30 × gnn_score                                     │
│             + 0.55 × findings_sub  (taint + pattern findings)      │
│             + 0.15 × txn_anomaly_score                             │
│                                                                     │
│  findings_sub = min(1.0, Σ (severity_weight + confirmed_bonus))    │
│    HIGH=0.25  MEDIUM=0.10  LOW=0.03  confirmed_bonus=+0.10        │
│                                                                     │
│  → risk_score [0.0, 1.0]                                           │
│  → risk_level  CRITICAL/HIGH/MEDIUM/LOW                            │
└─────────────────────────────────────────────────────┬───────────────┘
                                                      │
                           ┌──────────────────────────▼───────────────┐
                           │  Exploit Validator (Stage 7 — Gap 3)     │
                           │  exploit_validator.py                     │
                           │  · optional: gated by ETHEREUM_RPC_URL   │
                           │  · Anvil forks mainnet at latest block    │
                           │  · erc20_sensitive AM1 → full ERC-20 call│
                           │    (SKANF aeg.py: sel+dest+amount)        │
                           │  · generic AM1 → attacker addr word       │
                           │  · `cast send` → measure ETH delta        │
                           │  → confirmed + eth_drained_wei            │
                           │  → failure_reason when not confirmed      │
                           │  → re-score with confirmed_bonus +0.10    │
                           └──────────────────────┬───────────────────┘
                                                  │
                           ┌──────────────────────▼───────────────────┐
                           │  AdversarialClassifier (Stage 9)          │
                           │  deployment_watcher/classifier.py         │
                           │  · taint signal      0.30 weight          │
                           │  · callback signal   0.15 weight          │
                           │  · similarity signal 0.15 weight          │
                           │  · complexity signal 0.15 weight          │
                           │  · gnn signal        0.15 weight          │
                           │  · obfuscation signal 0.10 weight         │
                           │  Threshold: ≥0.55 adversarial             │
                           │            ≥0.35 suspicious               │
                           │  Basis: LookAhead FSE 2025 (F1=0.8966)   │
                           │         SoK: 56% attacks non-atomic,      │
                           │         avg rescue window = 1h ±4.1h      │
                           │  → adversarial_score, classification      │
                           │  → rescue_window_advisory, evidence       │
                           └──────────────────────────────────────────┘
```

---

## Component Status

### Built and Real

> Every path in this table resolves in this repository, and every metric is either
> reproducible via `make verify` or explicitly marked withdrawn. Until 2026-08-26 five
> rows named files that had never been committed here — including a `PRODUCTION` row
> claiming "8/8 tests pass" for an absent file, and `scripts/monitor.py` imported one of
> them, so it raised `ModuleNotFoundError` on a fresh clone. The code has been committed
> and the claims checked.

| Component | File | Status | Key Metric |
|---|---|---|---|
| Calldata Verifier | `detectors/calldata_verifier/verifier.py` | PRODUCTION | 8/8 tests pass (`make test`) |
| GNN Model | `models/gnn/model.py` | REAL | F1=0.710, Recall=0.639 (leakage-controlled split) |
| GNN Analyzer | `detectors/gnn_analyzer/analyzer.py` | REAL | Generic `CalyxGNN` wrapper. Defaults to `bytecode_model_grouped.pt`; the source-code configuration it was written for is **withdrawn** |
| Slither Wrapper | `analysis/static/slither_analyzer.py` | REAL | Runs Slither; requires source. **No metric** — the hybrid figure it fed is withdrawn |
| Hybrid Analyzer | `analysis/hybrid_analyzer.py` | REAL | Code runs; its ~~F1=0.817~~ is **withdrawn** — constant predictor, `TP=69 FP=31 TN=0 FN=0` |
| Etherscan Client | `integrations/etherscan_client.py` | REAL | V2 API, 5 networks |
| CFG Profiler | `detectors/bytecode_analyzer/cfg_profiler.py` | REAL | Tested on MEV bot |
| AM Pattern Detector | `detectors/bytecode_analyzer/cfg_profiler.AMPatternDetector` | REAL | AM3–AM8 (AM7: permissionless SSTORE; AM8: SLOAD→DELEGATECALL pattern; SoK arXiv:2208.13035) |
| Txn Analyzer | `detectors/bytecode_analyzer/txn_analyzer.py` | REAL | AM1–AM5 flags |
| Decompiler | `detectors/bytecode_analyzer/decompiler.py` | REAL | 15s timeout, fallback |
| Bytecode Graph Builder | `models/gnn/bytecode_graph_builder.py` | REAL | CFG graphs from bytecode |
| Bytecode GNN Analyzer | `detectors/gnn_analyzer/bytecode_analyzer.py` | REAL | bytecode_model_grouped.pt (was bytecode_model.pt — the leaky checkpoint — until 2026-08-02) |
| Bytecode GNN (trained) | `models/checkpoints/bytecode_model_grouped.pt` | REAL | F1=0.710 (0.724 ± 0.034 over 6 seeds), Recall=0.639, Precision=0.797 on 13,901 graphs, incident-grouped split |
| CFG Deobfuscator | `detectors/bytecode_analyzer/cfg_deobfuscator.py` | REAL | Gap 1: constant-fold + over-approx |
| Taint Analyzer | `detectors/bytecode_analyzer/taint_analyzer.py` | REAL | Gap 2: AM1/AM2 + AM6 oracle taint (RETURNDATACOPY→SSTORE) + AM8 storage-derived DELEGATECALL |
| SKANF Sensitive Constants | `detectors/bytecode_analyzer/skanf_sensitive.py` | REAL | 50 ETH+BSC DeFi addrs, 3 ERC-20 selectors |
| Exploit Validator | `detectors/bytecode_analyzer/exploit_validator.py` | REAL | Gap 3: Anvil fork-EVM; ERC-20 calldata |
| AI Audit Agent | `analysis/audit_agent.py` | REAL | Stage 8: LLM audit (Anthropic/Gemini/Groq/OpenAI); RAG auto-loads EVMbench index (472 docs, NyxLLM 2.0 ICL pattern) |
| Txn-Guided Taint | `analysis/txn_guided_taint.py` | REAL | Hot selectors, AM1/AM2 evidence txns |
| Context Builder | `analysis/context_builder.py` | REAL | LLM-ready markdown + JSON + TAC-style CFG summary (T1, arXiv:2506.19624) |
| Similarity Scanner | `detectors/bytecode_analyzer/similarity_scanner.py` | REAL | n-gram Jaccard vs. exploit corpus; AM1/AM4/AM5/AM6/AM8 families (SoK arXiv:2208.13035) |
| EVM Decompiler Client | `integrations/evm_decompiler_client.py` | REAL | Optional Dedaub/Panoramix REST client; graceful no-key fallback (arXiv:2506.19624) |
| CFG Function Split | `cfg_profiler.CFGProfiler.split_by_selector` | REAL | Per-function entry points by 4-byte selector (T2, arXiv:2506.19624) |
| Demo CLI | `scripts/demo_pipeline.py` | REAL | `--address/--bytecode/--validate/--quiet` |
| Bytecode Pipeline | `analysis/bytecode_pipeline.py` | REAL | LLM-free, Stages 3a–8 (10 stages including 5d similarity + 5e complexity, both live as of 2026-03-27) |
| AdversarialClassifier | `detectors/deployment_watcher/classifier.py` | REAL | Stage 9: 6-signal weighted; 40/40 unit tests pass; basis: LookAhead FSE 2025 |
| Deployment Watcher | `detectors/deployment_watcher/watcher.py` | REAL | Etherscan block poll, CREATE/CREATE2 detection; 21/21 unit tests pass |
| Deployment Pipeline | `analysis/deployment_pipeline.py` | REAL | Stage 9 orchestrator: watch → BytecodePipeline → classify → alert |
| RAG Retriever | `detectors/claude_scanner/rag.py` | REAL | EVMbench index: 472 docs (118 ground_truth + 120 gold_audit + 234 negatives); auto-wired to AuditAgent |
| Risk Scorer | `detectors/risk_scorer/scorer.py` | REAL | 3-signal weighted + confirmed bonus |
| FastAPI Server | `api/server.py` | PRODUCTION | `/analyze` returns `adversarial_classification` + `adversarial_score` for Snap |
| MetaMask Snap | `calyx-snap/packages/snap/src/index.tsx` | PRODUCTION | `onTransaction` hook → POST `/analyze` → risk badge (🚨 CRITICAL/✅ SAFE) inside wallet |

### Not Available / Out of Scope

| Component | File | Reason |
|---|---|---|
| Claude Scanner | `detectors/claude_scanner/scanner.py` | **No API credits** — not implemented |
| Prompt Templates | `detectors/claude_scanner/prompts.py` | Superseded by LLM-free detection |
| Multi-Agent | `detectors/claude_scanner/multi_agent.py` | Out of scope |
| Mempool Monitor | `detectors/mempool_monitor/` | Built (MempoolListener + ContractAnalysisCache); requires MEMPOOL_WS_URL to run live |
| EigenLayer / Privy / Gnosis / Dune | `integrations/*/` | Out of scope |

---

## Scanning Modes

### Source-Code

| Method | API | Use when |
|---|---|---|
| GNN Analyzer → Slither | **None** | Default — detect anomalous contracts, validate with static analysis |

> Claude Scanner source-code scan methods (`scan_evmbench_style`, `scan_evmbench_routed`, `scan_contract`) are **not available** — no Anthropic API credits.

### Bytecode (closed-source, SKANF-style)

| Method | API | Use when |
|---|---|---|
| `BytecodePipeline.analyze_bytecode()` | **None** | Default — fully LLM-free: AM detector + bytecode GNN |
| `BytecodePipeline.analyze_address()` | Etherscan only | Contract address input — fetches bytecode then runs pipeline |

Benchmark flag: `python scripts/benchmark_evmbench_detect.py --bytecode` — runs `BytecodePipeline` on selected tasks (no API required).

---

## GNN Details

**CalyxGNN** — 3-layer Graph Convolutional Network

> **The source-code configuration below is withdrawn (2026-08-02).** Its reported
> F1=0.859 / Recall=1.000 was the always-predict-exploit baseline: the graphs
> `data/parsers/graph_builder.py` produces are seeded entirely by `report_id` and
> carry no information about the finding. "75% exploit-labeled → model maximizes
> recall" was the wrong reading — the model did not maximise recall, it predicted
> the positive class unconditionally. Full audit:
> [RESULTS.md](RESULTS.md#withdrawn-the-source-code-gnn-result). Reproduce:
> `PYTHONPATH=. python scripts/audit_source_gnn.py`.

- 8,737 parameters; checkpoint: `models/checkpoints/best_model.pt` — **does not exist** in this repo or its history
- Dataset: 4,028 samples from 17 sources (2,416 train / 805 val / 807 test) — `data/datasets/processed/` likewise absent

**Active checkpoint: `bytecode_model_grouped.pt`** — production model used in `BytecodePipeline`

Trained under a leakage-controlled incident-grouped split (`scripts/build_group_split.py`).

| Metric | Value | Over 6 seeds | Target | |
|---|---|---|---|---|
| F1 | **0.710** | 0.724 ± 0.034, CI [0.697, 0.751] | ≥ 0.85 | ❌ |
| Recall | **0.639** | 0.654 ± 0.059 | ≥ 0.90 | ❌ |
| Precision | **0.797** | 0.815 ± 0.035 | — | — |

The left column is this checkpoint; the seed column is the training procedure.
0.710 falls inside the interval. See [RESULTS.md](RESULTS.md#seed-variance-2026-08-03).

> **Prior checkpoint `bytecode_model.pt` scored F1=0.878 / Recall=0.840 / Precision=0.920 on
> a random split — inflated.** 81.5% of its val exploit records shared an incident with train (recomputed 2026-08-02; the
> originally published 87.9% did not reproduce — see RESULTS.md).
> Closing that leak cost ~14.5 F1 points, almost all recall. Full measurement in
> [RESULTS.md](RESULTS.md). The capstone targets above were set against the leaky numbers and
> have not been re-baselined.

> Retrained 2026-04-01 on `data/datasets/bytecode_merged/` — 13,901 graphs:
> - 4,000 synthetic (EVMBuilder, 9 vuln categories)
> - 7,947 real benign (ETH + BSC + Arbitrum + Optimism + Polygon + Base)
> - 5,954 real exploit (DeFiHackLabs PoCs + Dune drain + Solodit + BSC drain via public RPC)
> pos_weight = 1.335 (n_benign / n_exploit); architecture: mean+max pooling readout (upgraded from mean-only)

**Secondary checkpoint: `best_model.pt`** — **not shipped in this repo; figures unverified.**

> This file is described inconsistently across the docs: as the source-code GNN
> (4,028 samples, F1=0.859) in one place and as a DeFiHackLabs-only bytecode checkpoint
> (5,598 graphs, Val F1 0.994) in another. The checkpoint that exists in the development
> working copy stores `val_f1 = 0.9976`, matching neither. It is also trained on a random
> split, so it carries the same leakage as the figures above.
>
> Do not quote 0.994. Use `bytecode_model_grouped.pt` (F1=0.710).
> Not used in production — `bytecode_model.pt` is the active checkpoint.

---

## Calyx vs Full SKANF

| Capability | Full SKANF (IC3/Yale) | Calyx (v0.5.0) |
|---|---|---|
| Bytecode fetch | ✅ | ✅ Etherscan V2 |
| CFG deobfuscation | ✅ branch table injection | ✅ constant-fold + over-approx (CFGDeobfuscator) |
| Decompilation | ❌ raw bytecode | ✅ panoramix + disassembly fallback |
| Historical txn seeding | ✅ seeds concolic engine | ✅ TxnAnalyzer anomaly flags + TxnGuidedTaintAnalyzer |
| Taint / sensitivity check | ✅ SMT solver (Yices2 via Greed) | ✅ linear stack simulation (TaintAnalyzer) |
| ERC-20 sensitivity filter | ✅ 50 addrs + 3 selectors | ✅ skanf_sensitive.py (exact same constants) |
| Concolic execution | ✅ custom EVM + Manticore | ❌ out of scope (6+ months) |
| Exploit generation | ✅ fork-EVM (ethpwn) | ✅ Anvil fork-EVM (ExploitValidator, Gap 3) |
| Exploit calldata | ✅ full ERC-20 call (aeg.py) | ✅ matches aeg.py: sel+dest+amount via erc20_calldata() |
| Structured failure log | ❌ (author confirmed: "we do not include this part") | ✅ 7 machine-readable `failure_reason` codes — Calyx-only extension |
| LLM auditing | ❌ | ✅ Stage 8: `AuditAgent` — Anthropic/Gemini/Groq/OpenAI; RAG augmentation (NyxLLM 2.0 ICL pattern); author-endorsed direction |
| Pre-attack deployment detection | ❌ (explicit future direction) | ✅ Stage 9: `AdversarialClassifier` + `DeploymentWatcher`; LookAhead-style 6-signal weighted classifier; only tool combining deobfuscation + taint + GNN + similarity |

Live result (2026-04-13, re-run): MEV bot `0x00000000003b3cc22af3ae1eac0440bcee416b40`
- 5 findings: AM2 × 3 HIGH (PC 603, 705, 6078), AM3 × 2 MEDIUM (PC 8928, 9137)
- AM1 suppressed by caller_guarded=True (CALLER+EQ+JUMPI guard detected)
- AM2/AM3 detected by TaintAnalyzer + AMPatternDetector; GNN 0.998; Risk CRITICAL/0.822
- Original live scan used Claude API — now fully reproduced LLM-free via BytecodePipeline

---

## Benchmark Results

### EVMbench Source-Code Scan (2026-03-04, historical — Claude API, now deprecated)

`python scripts/benchmark_evmbench_detect.py --mode routed` — 40/40 tasks, 0 errors

| Metric | Value |
|---|---|
| Recall | **4.2%** |
| Precision | 3.5% |
| F1 | 3.8% |
| TP / FP / FN | 5 / 138 / 115 |
| Total GT vulns | 120 across 40 tasks |

> This run used the Claude API (no longer available). Retained as a historical baseline.
> Current analysis path uses AMPatternDetector + BytecodeGNN (LLM-free, `--bytecode` flag).

### GNN vs Slither (2026-02-13) — unverified, see caveat

| Metric | Value |
|---|---|
| Speed advantage | 794× faster than Slither |
| Throughput | ~100,000 contracts/minute |
| Hybrid F1 | 0.817 ⚠️ |
| Hybrid Recall | 1.000 ⚠️ |

> ⚠️ **WITHDRAWN 2026-08-02 — confirmed constant predictor.**
> `hybrid_analyzer.py` and its raw saved results were located and inspected.
> The confusion matrix is `TP=69, FP=31, TN=0, FN=0` on 100 samples: zero true
> negatives and zero false negatives means the model returned "vulnerable" for
> every input. Precision is then the base rate, 69/100 = 0.69, and F1 =
> 2(0.69)/(1.69) = 0.8166 — the reported number.
>
> The same file records Slither at `TP=0, FN=69` — it detected nothing on this
> set, so "794× faster than Slither" compares against a tool that was not
> working on these inputs. Do not quote any row of this table.
> Full account: [RESULTS.md](RESULTS.md#also-withdrawn-the-week-910-hybrid-result).

---

## Research Basis

Full summaries: `docs/research/RESEARCH_SYNTHESIS_SKANF.md`

| Paper / Source | Adopted in |
|---|---|
| SKANF (IC3/Yale, arXiv:2504.13398, 2025) | `cfg_deobfuscator.py`, `taint_analyzer.py`, `exploit_validator.py`, `skanf_sensitive.py` (exact address/selector constants from Docker image), `txn_analyzer.py`, `AMPatternDetector` |
| MAD (CMU/Mysten, 2025) | `decompiler.py` panoramix + reflection fallback |
| ReDetect (Sichuan, 2025) | GNN→Slither validation loop (`hybrid_analyzer.py`) |
| LLMSmartSec (IEEE, 2024) | CFG annotation approach (informing bytecode graph design) |
| NyxLLM 2.0 (Ruhr, 2025) | ICL retrieval concept (informing `BytecodeGraphBuilder` feature design) |
| RAG-LLM (SF State, 2024) | Vector retrieval concept (background) |
| TAC+LLM decompilation (arXiv:2506.19624, 2025) | Future direction: SKANF deobfuscation → TAC → fine-tuned LLM → human-readable Solidity. Author endorsed combining with Calyx's CFG deobfuscation (Discord 2026-03-18). |
| SoK DeFi Attacks (Liyi Zhou et al., IEEE S&P 2023, arXiv:2208.13035) | `similarity_scanner.py` (n-gram Jaccard, 80% threshold); AM6/AM7/AM8 taxonomy extensions; 56% non-atomic attack finding motivates Stage 9 |
| LookAhead (FSE 2025) | `AdversarialClassifier` signal weights and thresholds (F1=0.8966 baseline; Calyx adds deobfuscation advantage) |
| FinDet (2025, arXiv:2509.18934) | BAC=0.9374 stretch target for `AdversarialClassifier` |
| SKANF author Discord Q&A (Sen Yang, Mar 2026) | Failure-reason codes confirmed as Calyx-only innovation; AI agent direction explicitly endorsed; Alchemy confirmed as archive RPC. |

---

## Author-Endorsed Future Directions

From Sen Yang (SKANF author) Discord Q&A, March 2026:

**1. Extend SKANF to other analysis tools**
> "Can we also apply the idea of SKANF into other existing analysis tools? For example, Mythril and another famous Rust-based EVM-aided smart contract [tool]."
- Candidate tools: Mythril, Manticore, Slither (bytecode mode)
- Calyx bridge: `CFGDeobfuscator` output could be fed directly into Mythril's CFG input

**2. SKANF + AI agents**
> "It would be especially interesting to see whether such extensions help AI agents solve problems that they were previously unable to solve."
- Calyx Stage 8 (`AuditAgent`) is the direct answer: SKANF pipeline packages obfuscated-contract analysis as LLM-ready context
- Validated by Dedaub (2026-03-11): AI-powered decompilation still fails on obfuscated contracts — SKANF deobfuscation remains necessary pre-processing

**3. TAC intermediate representation for LLM training**
> "For obfuscated contract code, can we provide source code, or at least a human-readable representation, that models can learn from? SKANF can provide better control-flow information, but making that information readable still needs more exploration."
- Paper: arXiv:2506.19624 — bytecode → TAC → fine-tuned LLaMA 3.2 → Solidity
- Extension: apply Calyx's `CFGDeobfuscator` (Gap 1) before the TAC lifting step

**4. Beyond MEV bots**
> "In our paper, we use MEV bots as one example, but it would be interesting to see whether the same approach can be applied to other targets as well."
- Near-term: DeFi protocols, bridge contracts, factory-deployed proxies

---

## External Attack Datasets

| Dataset | Source | Size | Use for Calyx |
|---|---|---|---|
| SKANF MEV bot corpus | Google Drive artifact (private repos) | 6,554 MEV bots, 1,030 vulnerable | Ground truth for bytecode pipeline tuning |
| Clara | [clarahacks.com](https://clarahacks.com) | 300+ incidents (as of Mar 2026) | **Inaccessible — 404 as of 2026-04-15.** Originally planned for OOD evaluation. |
| Rekt | rekt.news | 281 historical exploits | Used in CalyxGNN training dataset |
| DeFi Attacks SoK | arXiv:2208.13035 (Liyi Zhou, IEEE S&P) | Systematic taxonomy | Classification framework background |
