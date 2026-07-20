## Week 15 Cont. — March 19, 2026 (Mempool Monitor Plan)

### Mempool Monitor — Architecture Decision + Build Plan

**Decision:** Pursue mempool monitor as a post-MVP addition.
Not a multi-agent event-bus — that was an early Week 1–2 concept superseded by the
BytecodePipeline architecture. The monitor is a runtime hook that connects existing
detectors to the live blockchain, turning a forensic tool into a real-time system.

**Research justification:** Covers the gap between SKANF (deployed contract analysis)
and the Bybit defense (pre-signature UI verification). The monitor is what triggers both
from live mempool data, justifying the "unique to Calyx" real-time claim in the README.

#### Architecture

```
WebSocket (newPendingTransactions)
    │
    ▼
[Triage] — SENSITIVE_ADDRESSES_ETH (skanf_sensitive.py, 50 DeFi targets)
           + tx.input != "0x" (contract call)
           + tx.value >= MEMPOOL_MIN_VALUE_ETH (configurable)
    │
    ├── Always → CalldataVerifier.verify()       fast ~50ms, no API
    │
    └── Per-contract (cached) → BytecodePipeline.analyze_address()
                                ~5s, once per unique contract, LRU cache TTL 1h
    │
    ▼
Alerter (colored terminal, matches demo_pipeline.py style)
```

**Triage modes:**
- **Focused (default):** Only txs targeting SKANF's 50 DeFi addresses. Near-zero noise.
- **Broad (`--all-contracts`):** Any contract call over value threshold. Cache-only pipeline.

#### Build Plan

**Commit A — `detectors/mempool_monitor/listener.py`** (~150 lines)
```
[x] MempoolListener class (async websockets)                    ← 2026-03-19
[x] eth_subscribe("newPendingTransactions") → eth_getTransactionByHash
[x] Triage: SENSITIVE_ADDRESSES_ETH + has calldata + min value filter
[x] Calls on_tx(tx_dict) callback for each interesting transaction
[x] websockets>=12.0 already in requirements.txt
```

**Commit B — `detectors/mempool_monitor/contract_cache.py`** (~80 lines)
```
[x] ContractAnalysisCache: LRU OrderedDict with TTL (no external dep) ← 2026-03-19
[x] Cache miss → schedule BytecodePipeline in ThreadPoolExecutor
[x] Per-address asyncio.Lock: concurrent requests coalesce
[x] __init__.py exports MempoolListener + ContractAnalysisCache
```

**Commit C — `scripts/monitor.py` + env additions** (~200 lines)
```
[x] CLI: --ws-url, --min-eth, --audit, --no-pipeline, --all-contracts ← 2026-03-19
[x] Colored alert output (same _c/red/orange/green helpers as demo_pipeline.py)
[x] Fast path: CalldataVerifier on every triaged tx
[x] Deep path: ContractAnalysisCache + BytecodePipeline (per-contract, cached)
[x] MEMPOOL_WS_URL, MEMPOOL_MIN_VALUE_ETH, MEMPOOL_PIPELINE added to .env.example
[ ] Update README.md Quick Start section with monitor command
```

#### Existing pieces reused (no rewrite)

| File | Role |
|------|------|
| `skanf_sensitive.SENSITIVE_ADDRESSES_ETH` | Triage filter |
| `detectors/calldata_verifier/verifier.py` | Fast per-tx UI check |
| `analysis/bytecode_pipeline.py` | Deep per-contract analysis |
| `detectors/risk_scorer/scorer.py` | Unified risk scoring |

#### Scope

~1 day of implementation. Planned post-MVP.
Only new dependency: `websockets`. Requires `MEMPOOL_WS_URL` (Alchemy free tier works).
