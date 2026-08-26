# Calyx

**AI-Powered Real-Time Blockchain Security System**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![PyTorch](https://img.shields.io/badge/PyTorch-2.0+-orange.svg)](https://pytorch.org/)

> Preventing blockchain exploits at two critical layers: smart contract vulnerabilities and UI manipulation detection.

> ### 📋 Read this first: [docs/AUDIT_LOG.md](docs/AUDIT_LOG.md)
>
> I audited this project's own reported numbers. Seven findings, six of them
> problems with claims made here: two results withdrawn (both turned out to be
> always-predict-positive baselines), one deployment bug where the pipeline was
> running a leakage-inflated checkpoint, a correction to the leakage figures from
> the *previous* audit, and an architecture doc that listed five components which
> had never been committed — one of them marked `PRODUCTION`.
>
> Withdrawn numbers are struck through below rather than deleted. Every finding
> is reproducible: `make verify`.

---

## Overview

Calyx is a dual-layer blockchain security system combining Graph Neural Networks (GNN), heuristic opcode analysis, and static analysis to detect vulnerabilities before exploits execute. All detection is LLM-free with no API keys required for analysis.

### The Problem
- **$3.24B lost** to smart contract vulnerabilities (2018–2022)
- **February 2025:** Bybit hack ($1.5B) via UI manipulation as wallet showed "transfer" but calldata said "approve unlimited"
- Traditional tools (Slither, Mythril) analyze deployed code only; none detect UI-layer attacks

### The Solution: Dual-Layer Defense

**Layer 1: Smart Contract Code Analysis**
- ~~Source-code GNN: 3-layer GCN trained on 4,028 audit findings from 17 sources (F1=0.859, Recall=1.000)~~ — **withdrawn 2026-08-02.** The reported figure was the always-predict-exploit baseline, not a measurement of detection. See [Withdrawn: the source-code GNN](docs/RESULTS.md#withdrawn-the-source-code-gnn-result). This component is not part of the pipeline.
- Bytecode GNN: CFG-based GNN for closed-source contracts, trained on 13,901 real+synthetic graphs. Shipped checkpoint scores **F1=0.710, Recall=0.639** under a leakage-controlled incident-grouped split; across 6 retrains the procedure gives **F1 = 0.724 ± 0.034**, 95% CI [0.697, 0.751]. The older F1=0.878 came from a random split with 81.5% incident overlap — see [RESULTS.md](docs/RESULTS.md)
- AM Pattern Detector: heuristic opcode-sequence scanner for AM3–AM8 asset-management vulnerabilities (no API); AM1/AM2 detected by TaintAnalyzer
- Slither static analysis (90+ detectors) as a validation stage
- AdversarialClassifier: 6-signal pre-attack deployment triage (Stage 9, LookAhead-style)

**Layer 2: UI Manipulation Detection** — unique to Calyx
- Calldata verifier compares what the wallet UI shows vs. raw transaction calldata
- Detects Bybit-style attacks in real time, before the user signs

---

## Implemented Components

| Component | Description | Status |
|-----------|-------------|--------|
| **Calldata Verifier** | UI manipulation detection (ABI decoding + comparison) | Production-ready |
| **GNN Analyzer (source)** | ~~3-layer GCN trained on 4,028 audit graphs, F1=0.859, Recall=1.000~~ | **Withdrawn** — metric was the class prior; not in the pipeline |
| **GNN Analyzer (bytecode)** | 3-layer GCN trained on 13,901 real+synthetic graphs; checkpoint F1=0.710, R=0.639 (leakage-controlled); 0.724 ± 0.034 over 6 seeds | Trained + deployed |
| **AM Pattern Detector** | Heuristic opcode scanner for AM3–AM8 vulns (SoK DeFi Attacks), no API | Production-ready |
| **Taint Analyzer** | Data-flow taint analysis: AM1/AM2 (SKANF Gap 2) + AM6 oracle taint + AM8 delegatecall | Production-ready |
| **Similarity Scanner** | Opcode n-gram Jaccard similarity vs. exploit corpus (SoK arXiv:2208.13035) | Production-ready |
| **EVM Decompiler Client** | Optional REST client for Dedaub/Panoramix decompilation (graceful no-key fallback) | Production-ready |
| **Bytecode Pipeline** | SKANF-style 10-stage closed-source analysis (Gaps 1–3, Stages 5d/5e, AI audit) | Production-ready |
| **AdversarialClassifier** | Stage 9: 6-signal pre-attack triage (LookAhead-style); 40/40 unit tests pass | Production-ready |
| **Deployment Pipeline** | Watches new deployments → BytecodePipeline → classify → alert (optional LLM audit) | Production-ready |
| **AI Audit Agent** | Stage 8: LLM security report via Anthropic/Gemini/Groq/OpenAI + RAG augmentation | Production-ready |
| **Context Builder** | TAC-style CFG summary + structured JSON/markdown context for LLM (arXiv:2506.19624) | Production-ready |
| **MetaMask Snap** | Transaction-insight hook: intercepts pre-sign, calls `/analyze`, shows risk badge in wallet | Production-ready |
| **Slither Analyzer** | Static analysis wrapper, 90+ detectors | Production-ready |
| **FastAPI Server** | REST API with detection endpoints; returns `adversarial_classification` for Snap | Production-ready |
| **Etherscan Client** | Multi-network bytecode + source fetching | Production-ready |

---

## Architecture

```
Incoming Transaction / Contract Address
        │
        ├── SOURCE PATH ──────────────────────────────────────────┐
        │                                                         │
        ▼                                                         ▼ BYTECODE PATH (SKANF-Lite)
┌───────────────────┐    ┌──────────────────────┐   ┌────────────────────────────┐
│ Calldata Verifier │    │  GNN Analyzer (source)│   │  Etherscan → CFG Profiler  │
│ (UI vs calldata)  │    │  WITHDRAWN — see below│   │  → Decompiler → TxnAnalyzer│
└────────┬──────────┘    └──────────┬───────────┘   └─────────────┬──────────────┘
         │                          │                              │
         │               ┌──────────▼───────────┐   ┌─────────────▼──────────────┐
         │               │   Slither Analyzer    │   │  AM Pattern Detector       │
         │               │  (static analysis)    │   │  AM3–AM8 (no API)          │
         │               └──────────┬───────────┘   └─────────────┬──────────────┘
         │                          │                              │
         │                          │               ┌─────────────▼──────────────┐
         │                          │               │  Bytecode GNN              │
         │                          │               │  F1=0.710, R=0.639         │
         │                          │               │  (13,901 real+synth)       │
         │                          │               └─────────────┬──────────────┘
         │                          │                              │
         └──────────────┬───────────┘──────────────────────────────┘
                        ▼
               Risk Scorer (3-signal weighted)
               CRITICAL / HIGH / MEDIUM / LOW
                        │
                        ▼
          AdversarialClassifier (Stage 9)
          6-signal: taint+callback+similarity
          +complexity+gnn+obfuscation
          → adversarial / suspicious / benign
          Basis: LookAhead FSE 2025 (F1=0.8966)
```

---

## GNN Architecture

### Model: CalyxGNN (3-Layer Graph Convolutional Network)

```
Input:  Transaction graph (addresses as nodes, calls/transfers as edges)
        Node features: 16-dim behavioral features
        Edge features: 8-dim (function type, value, gas, callback flags)

Layer 1: GraphConvLayer(16 → 64)   — local neighborhood aggregation
Layer 2: GraphConvLayer(64 → 64)   — 2-hop pattern learning
Layer 3: GraphConvLayer(64 → 32)   — compressed graph embedding

Readout: Global mean pooling       — graph-level representation
Classifier: MLP (32 → 32 → 1)     — binary exploit probability

Output: exploit_probability ∈ [0,1]
        risk_level: HIGH (≥0.8) | MEDIUM (0.5–0.8) | LOW (<0.5)
```

**Parameters:** 8,737 trainable
**Inference time:** <100ms on CPU

### Node Features (16-dim)

```python
[is_contract, is_verified, log10(balance_eth), log10(tx_count),
 age_days/3650, has_fallback, call_depth/10, is_new_addr,
 high_value, many_callers, *6 reserved dims]
```

No explicit attacker/victim role labels — GNN infers suspicion from behavioral patterns only.

### Edge Features (8-dim)

```python
[function_type/13, log10(value_eth), log10(gas_used), call_depth/10,
 is_internal, reverted, is_callback, large_value]
```

### Training Configuration

```
Optimizer:   Adam (lr=0.001)
Loss:        BCEWithLogitsLoss
Batch size:  32
Epochs:      50 (early stopping, patience=10)
Dropout:     0.3
```

### Performance — WITHDRAWN 2026-08-02

| Metric | Previously reported | Status |
|--------|--------|----------------|
| Test F1 | ~~0.859~~ | Withdrawn — equals the always-predict-exploit baseline |
| Test Recall | ~~1.000~~ | Withdrawn — the model predicted `exploit` on every input |
| Test Accuracy | ~~0.752~~ | Withdrawn — equals the test-set exploit base rate |
| Test Precision | ~~0.752~~ | Withdrawn — equals the test-set exploit base rate |

**These four numbers are the metrics of a constant classifier**, reproducible in
closed form from the class balance alone: on a test split with a 0.752 positive
rate, predicting `exploit` everywhere yields precision = accuracy = 0.752,
recall = 1.000, and F1 = 2(0.752)/(1.752) = 0.8586.

The earlier note attributing `Recall=1.0` to class imbalance was half right —
the imbalance is the cause, but the consequence is that the metric measures
nothing else. Two independent faults combine:

1. **The input carries no information about the label.**
   `data/parsers/graph_builder.py` builds every graph from
   `random.Random(md5(report_id))` — node count, edge count, roles, edge
   endpoints and all 12 trailing float features are random draws seeded by the
   report ID. The label is computed separately from `category`. Two findings
   sharing a `report_id` but with opposite labels produce byte-identical
   tensors. Features are statistically independent of the target, so no
   architecture can exceed the class prior.

2. **The loss pushed the model into the majority corner.**
   `models/gnn/train.py:142-146` computes `pos_weight = n_exploit / n_benign`.
   On a 75%-exploit set that upweights the *majority* positive class ≈3×. The
   same inverted formula is recorded as a known bug, found and fixed, in
   `models/gnn/bytecode_train.py:33-36`; `train.py` was never updated.

Reproduce both findings:

```bash
PYTHONPATH=. python scripts/audit_source_gnn.py
```

The audit proves fault 1 statically (no training required) and then trains the
real `CalyxGNN`, which collapses to flagging 100% of test samples. Retrained on
the original data — which survives in the local working copy — it reproduces the
claim exactly: **F1 0.859, Recall 1.000, Precision 0.752, Accuracy 0.752**,
identical to the always-predict-exploit baseline on the same split.

The feature schemas documented immediately above (`age_days`, `has_fallback`,
`function_type`, …) describe an intended design that `graph_builder.py` does not
implement. The checkpoint and training data are gitignored and do not ship with the
repository, but both survive in the local working copy, where the original run
has been replayed exactly. The checkpoint itself was overwritten: `train.py` was
later repointed at the bytecode dataset while still saving to `best_model.pt`.

Nothing in `BytecodePipeline` loads this model. The active, leakage-controlled
bytecode checkpoint is unaffected; see [RESULTS.md](docs/RESULTS.md).

---

## Dataset

**4,028 samples** from 17 sources (60/20/20 train/val/test split):

| Source | Count | Type |
|--------|-------|------|
| Code4rena | 1,000 | Audit competition findings |
| Synthetic benign | 1,000 | Normal transaction patterns |
| Sherlock | 595 | Audit findings |
| Pashov Audit Group | 277 | Audit findings |
| Rekt | 281 | Historical exploits |
| Certora | 147 | Formal verification findings |
| Trail of Bits | 100 | Audit findings |
| Synthetic audits | 200 | Generated patterns |
| Others (8 firms) | 428 | Various |
| **Total** | **4,028** | |

**Graph format:** Each finding is converted to a transaction graph via `data/parsers/graph_builder.py`. Graphs use deterministic topology seeded by `report_id` (2–4 nodes, 1–6 edges).

**Label:** `1` (exploit) if `category != 'benign'`, else `0`.

---

## API Reference

Server runs on `http://localhost:8000`.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | Health check |
| `/api/v1/analyze` | POST | Calldata UI verification |
| `/api/v1/analyze/bybit-demo` | POST | Bybit attack demo |
| `/api/v1/analyze/contract` | POST | GNN + Slither analysis |
| `/api/v1/stats` | GET | System statistics |

---

## Quick Start

### Prerequisites

```
Python 3.10+
Node.js 18+
PyTorch 2.0+
```

### Installation

```bash
git clone https://github.com/UsuaOSilver/Calyx.git
cd Calyx

python -m venv venv
source venv/bin/activate

make install          # requirements.txt + the leakaudit package (editable)

# Equivalent, if you prefer pip directly:
#   pip install -r requirements.txt
#   pip install -e packages/leakaudit

cp .env.example .env
# Add ETHERSCAN_API_KEY to .env (required for bytecode fetch; analysis itself needs no API key)
```

### Regenerate Dataset & Run Training

```bash
# Generate processed splits from raw data
python data/parsers/graph_builder.py

# Train GNN (optional — checkpoint already included)
python -m models.gnn.train

# Verify splits
python -m models.gnn.dataset
```

### Run the System

```bash
# Start API server
python -m api.server

# Start dashboard
cd dashboard && npm start
```

### Run Tests

```bash
# All tests (71 pass, 5 skipped — integration tests skip without live server)
python3 -m pytest tests/ -v

# Individual suites
python3 -m pytest tests/unit/test_gnn_model.py -v              # 10 tests
python3 -m pytest tests/test_adversarial_classifier.py -v      # 40 tests
python3 -m pytest tests/test_deployment_watcher.py -v          # 21 tests
python3 -m pytest tests/integration/test_api.py -v             # 5 tests (needs server)
```

### Benchmark Results

See [`docs/RESULTS.md`](docs/RESULTS.md) for:
- GNN metrics vs. Mythril / Slither / ReDetect baselines
- AdversarialClassifier vs. LookAhead (F1=0.8966) and FinDet (BAC=0.9374)
- Live demo pipeline run on SKANF reference MEV bot (1.98s, 5 findings)
- EVMbench source-mode historical baseline (R=4.2%, Claude API)

---

## Project Structure

```
calyx/
├── analysis/
│   ├── bytecode_pipeline.py        # Stages 3a–8: full SKANF-style orchestrator (LLM-free)
│   ├── deployment_pipeline.py      # Stage 9: watch → BytecodePipeline → classify → alert
│   ├── audit_agent.py              # Stage 8: LLM audit (Anthropic/Gemini/Groq/OpenAI) + RAG
│   ├── context_builder.py          # P2: LLM-ready markdown/JSON context (TAC-style CFG)
│   ├── txn_guided_taint.py         # P1: historical txn correlation with taint findings
│   ├── hybrid_analyzer.py          # Source-code path: GNN + Slither (F1=0.817)
│   └── static/
│       └── slither_analyzer.py     # Slither wrapper, 90+ detectors
│
├── data/
│   ├── collectors/
│   │   ├── benign_collector.py     # 7-pass DeFiLlama + token lists → ~5,882 benign addresses
│   │   ├── exploit_collector.py    # reentrancy-attacks + eth-labels → ~1,695 exploit addresses
│   │   ├── real_bytecode_collector.py  # Etherscan bytecode fetch + CFG build + merge
│   │   └── defihacklabs_scraper.py # GitHub 725 PoCs → exploit_addresses.csv
│   ├── datasets/
│   │   ├── bytecode/               # 4,000 synthetic (2,000 exploit / 2,000 benign)
│   │   ├── real_bytecode/          # 9,901 real on-chain graphs
│   │   └── bytecode_merged/        # 13,901 merged (active training set)
│   └── parsers/
│       ├── graph_builder.py        # Audit findings → source-code GNN graphs
│       └── bytecode_dataset_generator.py  # Synthetic EVM bytecode (EVMBuilder)
│
├── detectors/
│   ├── bytecode_analyzer/          # CFGDeobfuscator, TaintAnalyzer, AMPatternDetector, etc.
│   ├── calldata_verifier/          # UI manipulation detection
│   ├── deployment_watcher/         # AdversarialClassifier (Stage 9) + DeploymentWatcher
│   ├── gnn_analyzer/               # GNN inference wrappers (source + bytecode)
│   ├── mempool_monitor/            # MempoolListener + ContractAnalysisCache
│   ├── risk_scorer/                # 3-signal weighted risk scorer
│   └── claude_scanner/             # RAG retriever (472 docs); scanner reference only
│
├── models/
│   └── gnn/
│       ├── model.py                # CalyxGNN architecture (8,737 params)
│       ├── train.py / evaluate.py / dataset.py  # Source-code GNN training
│       ├── bytecode_train.py       # Bytecode GNN training (pos_weight auto-computed)
│       ├── bytecode_graph_builder.py  # Bytecode → CFG graphs (16-dim features)
│       └── checkpoints/
│           ├── bytecode_model_grouped.pt  # Production: F1=0.710 (leakage-controlled split)
│           └── bytecode_model.pt          # Prior: F1=0.878 on a random split (leaky, kept for comparison)
│
├── api/
│   └── server.py                   # FastAPI server; returns adversarial_classification for Snap
│
├── calyx-snap/
│   └── packages/
│       ├── snap/src/index.tsx       # MetaMask Snap: onTransaction hook → POST /analyze → risk badge
│       └── site/                   # Gatsby companion site for snap installation
│
├── integrations/
│   ├── etherscan_client.py         # Multi-network bytecode + source fetching (V2 API)
│   └── evm_decompiler_client.py    # Optional Dedaub/Panoramix REST client
│
├── scripts/
│   ├── demo_pipeline.py            # End-to-end CLI demo (--address/--bytecode/--validate)
│   ├── watch_deployments.py        # Pre-attack deployment monitoring CLI
│   ├── monitor.py                  # Mempool monitor CLI
│   ├── benchmark_evmbench_detect.py  # EVMbench recall/precision/F1 benchmark
│   └── build_rag_index.py          # Build EVMbench RAG index (472 docs)
│
├── tests/
│   ├── unit/test_gnn_model.py      # CalyxGNN architecture tests (10 tests)
│   ├── integration/test_api.py     # API endpoint tests (5 tests, skipped without server)
│   ├── test_adversarial_classifier.py  # Stage 9 classifier (40 tests)
│   └── test_deployment_watcher.py  # DeploymentWatcher (21 tests)
│
├── docs/
│   ├── ARCHITECTURE.md             # This file
│   ├── RESULTS.md                  # Benchmark results + competitive comparison
│   ├── PROGRESS.md                 # Development log by week
│   └── research/                   # Paper summaries and synthesis
│
├── evmbench/                       # EVMbench frontier-evals integration
├── requirements.txt
└── CHANGELOG.md
```

---

## Research Basis

Key papers informing the architecture (21 reviewed):

1. **SKANF** (IC3/Yale, arXiv:2504.13398, 2025) — Core methodology: CFG deobfuscation, taint analysis, fork-EVM validation on closed-source MEV bots. Author (Sen Yang) confirmed Calyx's structured failure log and AI agent integration are novel extensions not present in the SKANF artifact.
2. **TAC+LLM decompilation** (arXiv:2506.19624) — bytecode → TAC → fine-tuned Llama → Solidity. Sen Yang endorsed combining with SKANF deobfuscation for obfuscated contracts.
3. **ReDetect** — Hybrid LLM+GNN baseline (94% precision)
4. **LLM-SmartAudit** — Multi-agent conversation system
5. **NyxLLM 2.0** — ICL + adversarial prompting (+22% F1)
6. **RAG-LLM** — Vector store retrieval (62.7% guided detection)
7. **DeFi Attacks SoK** (Liyi Zhou, IEEE S&P, arXiv:2208.13035) — systematic DeFi attack taxonomy; basis for AM6–AM8 detector extensions and `similarity_scanner.py` fingerprint taxonomy.
8. **Smart-LLaMA, SymGPT, CKG-LLM, LightCross, TRACE, SmartLLMSentry, DeCoAgent** — Additional techniques

Key finding: the SKANF-style bytecode pipeline catches vulnerabilities in closed-source contracts that every other tool produces zero output on.

> The former claim here — "Hybrid GNN + Static achieves strong recall (1.000)" —
> is **withdrawn**. The saved confusion matrix is `TP=69, FP=31, TN=0, FN=0`: the
> model returned "vulnerable" for all 100 samples, so recall is 1.000 by
> construction and precision is just the base rate. See
> [RESULTS.md](docs/RESULTS.md#also-withdrawn-the-week-910-hybrid-result).

---

## MetaMask Snap

The `calyx-snap/` directory contains a MetaMask Snap that brings Calyx analysis into the wallet UI before the user signs a transaction.

### How it works

1. MetaMask fires `onTransaction` for every outgoing transaction
2. The snap extracts `transaction.to` and POSTs to `http://127.0.0.1:8000/analyze`
3. It reads `risk_level`, `adversarial_classification`, and `am_types_found` from the response
4. A risk badge is rendered inside MetaMask's confirmation screen:
   - **CRITICAL or adversarial** → 🚨 red panel, vulnerability list, "REJECT" recommendation, copyable address
   - **Otherwise** → ✅ green panel, risk level, no severe threats detected

### API dependency

The snap requires the Calyx API server running locally (`uvicorn api.server:app --port 8000`). The `/analyze` endpoint returns two snap-specific fields:
- `adversarial_classification` — `adversarial` / `suspicious` / `benign` (from Stage 9)
- `adversarial_score` — float [0,1]

### Install (development)

```bash
cd calyx-snap
yarn install
yarn start          # builds snap + serves Gatsby companion site at http://localhost:8000
```

Then in MetaMask Flask: connect to `http://localhost:8000` and install the snap.

---

## License

MIT — see [LICENSE](LICENSE).

