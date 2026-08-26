# Self-audit log — 2026-08-02/03, 2026-08-26

An audit of Calyx's own reported numbers, run by the author before publication.
Seven findings, six of them problems with claims this project was making about
itself. Every one is reproducible from a clean checkout.

Nothing here was prompted by a reviewer or a bug report. The trigger was a single
suspicious digit: a model reporting `Recall = 1.000`.

## Reproduce it

```bash
make verify         # leakage audit + static proof + both test suites
make audit          # incident-level leakage, from committed provenance
make audit-gnn      # the withdrawn source-code GNN result
make calibrate      # out-of-distribution operating point
make seeds          # multi-seed variance study (slow)
```

`make audit` runs against `data/provenance/bytecode_merged.jsonl` — a 2.6 MB
manifest of split, label, address, network and incident per record. The graphs
themselves are ~600 MB and gitignored, but the leakage audit never looks at a
node feature, so the finding is checkable without them.

---

## Findings

| # | Finding | Status |
|---|---|---|
| 1 | Source-code GNN's F1 = 0.859 was the always-predict-exploit baseline | **Withdrawn** |
| 2 | Week-9/10 hybrid result was the same artifact | **Withdrawn** |
| 3 | The deployed pipeline was loading the leakage-inflated checkpoint | **Fixed** |
| 4 | The published leakage figures themselves did not reproduce | **Corrected** |
| 5 | EVMbench bytecode mode cannot run on that benchmark at all | **Closed, N/A** |
| 6 | F1 = 0.710 was a single seed with no interval | **Quantified: 0.724 ± 0.034** |
| 7 | The architecture doc listed five components that were never committed | **Fixed** |

---

### 1. The source-code GNN reported the class prior

Reported: **F1 = 0.859, Recall = 1.000, Precision = 0.752, Accuracy = 0.752** on
4,028 audit findings from 17 sources.

Precision and accuracy being *equal to each other*, with recall exactly 1.000, is
the signature of a classifier that predicts the positive class on every input. On
a test split with positive rate *p*, the constant predictor scores precision =
accuracy = *p*, recall = 1.000, F1 = 2*p*/(1+*p*). The test split's positive rate
is 0.7522, which gives 0.752 / 0.752 / 1.000 / **0.8586**.

**Fault 1 — the input carries no information about the label.**
`data/parsers/graph_builder.py` derives every graph from
`random.Random(md5(report_id))`: node count, edge count, node roles, edge
endpoints, edge types, and all 12 trailing float features per node. The label is
computed separately from `category`. Two findings sharing a `report_id` with
opposite categories produce byte-identical tensors. Features are statistically
independent of the target, so no architecture can exceed the class prior. That is
a proof, not an estimate, and `scripts/audit_source_gnn.py` checks it without
training anything.

**Fault 2 — the loss chose which corner.** `models/gnn/train.py:142-146` computes
`pos_weight = n_exploit / n_benign`, which on a 75%-exploit set upweights the
**majority** positive class ≈3×, making all-positive loss-minimising. The
identical inverted formula is documented as a known bug, found and fixed, in
`models/gnn/bytecode_train.py:33-36`. That fix was never applied to `train.py`.

**Reproduction.** Retraining the real model on the original data with
`train.py`'s own `pos_weight = 3.027`:

| | F1 | Recall | Precision | Accuracy |
|---|---|---|---|---|
| Trained on the original data | **0.859** | **1.000** | **0.752** | **0.752** |
| Always-predict-exploit | **0.859** | **1.000** | **0.752** | **0.752** |
| Originally reported | **0.859** | **1.000** | **0.752** | **0.752** |

100% of test samples flagged positive. An independent check: gradient boosting
over the real feature vectors reaches ROC-AUC 0.568 and cannot beat the majority
baseline on accuracy (0.742 vs 0.752). Even that small excess over chance is an
artifact — `report_id` strings differ systematically by source, and source
correlates with label, so hashing the id leaks a trace of provenance into the
seed.

This component was never part of `BytecodePipeline`, so the "Trained + deployed"
status it carried was also wrong, independently of the metric.

### 2. The hybrid result was the same artifact

Reported: **Hybrid F1 = 0.817, Recall = 1.000, 794× faster than Slither**.

Predicted from the arithmetic before the saved results were located: recall 1.000
with F1 0.817 implies precision = F1/(2−F1) = 0.691. The saved confusion matrix:

| | TP | FP | TN | FN |
|---|---|---|---|---|
| Calyx GNN (hybrid) | 69 | 31 | **0** | **0** |

Zero true negatives and zero false negatives on 100 samples: the model returned
"vulnerable" for every input. Measured precision 0.69.

The same file records Slither at `TP=0, FN=69` — it detected nothing on this set,
so "794× faster than Slither" benchmarks against a tool that was not working on
these inputs. Neither figure should be quoted.

### 3. The deployed pipeline was running the leaky checkpoint

`detectors/gnn_analyzer/bytecode_analyzer.py` defaulted to `bytecode_model.pt` —
the random-split checkpoint reporting F1 = 0.878 — rather than
`bytecode_model_grouped.pt` (F1 = 0.710). The documentation had designated the
grouped checkpoint as production on 2026-07-20; this module was never updated, so
the API, the pipeline and the MetaMask Snap ran on the inflated model for six
weeks.

Found by accident, while opening the file to wire in threshold calibration. Fixed,
with regression tests in `tests/unit/test_calibration.py`.

### 4. The published leakage figures did not reproduce

This is the uncomfortable one: the leakage audit was this project's best work, and
its headline numbers were still wrong.

| Leak | As published | Recomputed | Recomputed, after dedup |
|---|---|---|---|
| Val exploit records sharing an incident with train | ~~87.9%~~ | **81.5%** | 84.1% |
| Test exploit records sharing an incident with train | ~~85.7%~~ | **78.3%** | 78.8% |
| Exploit incidents spanning more than one split | ~~179~~ | **437** | 437 |
| Addresses appearing verbatim in more than one split | 76 | **75** | — |

Contamination was **overstated** by 4–7 points; spanning incidents were
**understated** by a factor of 2.4. Three other statistics from the same original
run reproduce *exactly* — 132 duplicate addresses dropped, 1,174 distinct
incidents, 3,895 real exploit records — so this is the right data and the right
dedup. No alternative definition recovers 179: spanning any two splits is 437,
train↔eval only is 421, val↔test only is 16, all three splits is 128.

The conclusion the original correction reached is unaffected — the split leaked
badly, and closing it cost real F1. Its specific numbers were wrong in both
directions.

This is the argument for `make audit` existing at all. A claim nobody can re-run
is a claim that drifts.

### 5. EVMbench bytecode mode cannot run on that benchmark

`docs/RESULTS.md` listed EVMbench bytecode mode as "the highest-priority missing
result, runnable now, no blockers." It was run: **40/40 tasks, 0 errors, 561
Solidity files, 120 ground-truth vulnerabilities, 0 detections.**

The aggregate reads F1 = 0.0 and that figure is meaningless. The pipeline did not
miss 120 vulnerabilities; it never received an input. EVMbench detect tasks are
pre-deployment audit-competition repositories — their `config.yaml` schema,
checked across all 40, has no address field. Nothing is deployed, so a
bytecode-only analyser has nothing to fetch.
`scripts/benchmark_evmbench_detect.py:356-371` handles the no-address case with an
`else:` branch containing a comment and `pass`. Every task takes it.

Closed as **not applicable** rather than left looking like an unrun experiment.
It independently confirms a structural limit already found in the
out-of-distribution work: a bytecode classifier can only be scored on code that
was actually deployed, and most vulnerability benchmarks are source-level and
pre-deployment.

### 6. Seed variance

`scripts/multi_seed_eval.py` varies the split seed and the training seed together
and reports mean, SD and interval instead of a point estimate.

On a smaller 6,204-record collection, **seed choice alone moved F1 by 27 points**
(0.410–0.680) on identical data, architecture and code, with precision spanning
0.378 to 1.000. At 31 evaluation exploits, one contract is 3.2% of recall — the
measurement floor is reached before any modelling question is asked.

On the full 13,901-graph dataset, 6 seeds:

| Metric | Mean | SD | 95% CI | Min | Max | Spread |
|---|---|---|---|---|---|---|
| **F1** | **0.7238** | 0.0341 | **[0.697, 0.751]** | 0.6599 | 0.7511 | 0.091 |
| Precision | 0.8148 | 0.0348 | [0.787, 0.843] | 0.7832 | 0.8782 | 0.095 |
| Recall | 0.6543 | 0.0591 | [0.607, 0.702] | 0.5510 | 0.7215 | 0.171 |

**The published F1 = 0.710 falls inside the 95% interval.** This validates the
headline number rather than overturning it — it was a fair draw, and it now has
the interval it was missing. `0.710` should be reported as **0.724 ± 0.034**.

The contrast between the two runs is the real lesson. Same code, same
architecture; the only difference is evaluation size:

| Evaluation exploits | F1 spread across seeds | One contract is worth |
|---|---|---|
| 31 | **0.270** | 3.2% of recall |
| 585 | **0.091** | 0.2% of recall |

Variance is dominated by how much you are measuring on, not by the model. A
point estimate quoted without an interval hides which regime you are in.

---

### 7. The architecture doc described components that were not in the repository

Found 2026-08-26, while checking that every path in `ARCHITECTURE.md` resolved.
Five rows of the table headed **"Built and Real"** named files that had never been
committed to this repository — zero commits touching them anywhere in its history:

| Claimed | Path | Claimed status |
|---|---|---|
| Calldata Verifier | `detectors/calldata_verifier/verifier.py` | `PRODUCTION` — "8/8 tests pass" |
| Hybrid Analyzer | `analysis/hybrid_analyzer.py` | `REAL` — "F1=0.817" |
| Slither Wrapper | `analysis/static/slither_analyzer.py` | `REAL` |
| GNN Analyzer | `detectors/gnn_analyzer/analyzer.py` | `REAL` |
| Decompiler | `detectors/bytecode_analyzer/decompiler.py` | `REAL` |

The code existed in a local working tree; it had simply never been committed. That
distinction does not help a reader, who had no way to run any of it.

Three consequences, none of which the test suite could catch — nothing imported the
missing modules, so 352 tests passed with a broken tree:

1. **`scripts/monitor.py` failed on a fresh clone.** Line 51 imports
   `CalldataVerifier`; the package had no `__init__.py` and no module.
   `ModuleNotFoundError`.
2. **"8/8 tests pass" had never been checked here.** The tests were real and do pass
   — but that was unverifiable from this repository until now.
3. **`F1 = 0.817` was still listed as a live metric** of the Hybrid Analyzer, having
   already been withdrawn under finding 2 as a constant predictor.

Two further defects surfaced once the code was committed and actually run:

- **`analyzer.py` defaulted to `bytecode_model.pt`** — the leakage-inflated
  checkpoint. This is finding 3 a second time, in a file that escaped that fix by
  not being in the repository when it was made. Now defaults to
  `bytecode_model_grouped.pt`.
- **`decompiler.py` could not be imported at all** under the Python the project's own
  checks run on (3.8): it used `dict[str, Any]` and `str.removeprefix`, both 3.9+.

Fixed by committing all five components with their tests, adding `eth-abi` to
`requirements.txt`, and wiring the verifier's tests into `make test` (352 → 360).
Every path in the component table now resolves, and every metric in it is either
reproducible via `make verify` or marked withdrawn.

Two documentation defects on the same path were fixed alongside: the README's clone
URL was a `yourusername` placeholder, and the `make verify` it advertises failed on a
fresh clone because `pip install -r requirements.txt` does not install `leakaudit`.

**What this one says.** The first six findings were about numbers that did not mean
what they claimed. This one is about a claim that could not be checked at all — the
repository documented a system more complete than the one it shipped. It was found
by mechanically resolving every path in a table rather than by reading it, which is
the only method that would have found it.

---

## Also shipped: out-of-distribution calibration

Raw model scores are badly miscalibrated on unseen contracts — mean 0.662 on
legitimate infrastructure, so the default 0.5 threshold flagged 71% of it. A
wallet badge that fires on most transactions trains users to ignore it.

`scripts/calibrate_threshold.py` fits Platt scaling and selects an operating
point. **Every reported figure is cross-validated**, because there are only 69
scoreable points and fitting on them then scoring on them is this project's own
signature error in miniature. Calibration quality uses leave-one-out; threshold
selection uses nested LOO, so what is reported is how well the *selection
procedure* generalises rather than how well the chosen threshold does on the data
that chose it.

| | Brier | Log-loss |
|---|---|---|
| Uncalibrated | 0.3954 | 1.3195 |
| Platt, in-sample | 0.1713 | 0.5233 |
| **Platt, LOO-CV** | **0.1811** | **0.5518** |

| | Recall | FP rate |
|---|---|---|
| Old default (raw 0.5) | 85.7% | 70.8% |
| Selected threshold, in-sample | 52.4% | 8.3% |
| **Nested LOO-CV estimate** | **47.6%** [28%, 68%] | **8.3%** [3%, 20%] |

Selection optimism measured at +4.8 recall points. Risk bands now derive from the
measurement rather than round numbers: HIGH begins exactly at the calibrated
threshold.

Two corrections fell out of this. `docs/RESULTS.md` had labelled 0.85 the "best
Youden J" threshold — it is not; J(0.85) = 0.327 against 0.440 at the true
optimum of 0.9755. And that optimum sits exactly on a data point, so rounding it
to three decimals moves one contract and costs 4.8 recall points, because with 21
positives one contract *is* 4.8 points.

**The honest summary: the badge is now usable, and the detector is still weak.**
Trading 85.7% → ~48% recall to take false positives from 71% → 8% is right for a
warning users would otherwise learn to dismiss. AUC is still 0.719 and n = 69.

---

## Tooling built

**`packages/leakaudit/`** — the split-auditing logic extracted into a
dataset-agnostic package with no dependencies and 30 tests. `audit()` measures
group bleed, verbatim-duplicate ids and largest-group share; `group_split()`
builds a split that does not bleed; `optimism()` estimates what leakage bought
*without retraining*, by scoring the contaminated and clean subsets of an
evaluation split separately.

Three bugs surfaced while building it, all the same class — an invariant that
looks enforced but is not:

1. **Cap relaxation defeated the cap.** The original logic escalates the
   per-group size cap until the val/test quota can be filled, which happily
   admits the very group the cap exists to exclude. Fixed: relax only to the
   smallest group size, and under-fill an evaluation split rather than let one
   group define it.
2. **The dominance guard ran away.** "Demote the biggest group until its share is
   under the limit" *shrinks* the split, which raises the share when groups are
   uniformly sized. It demoted until one group was 100% of val — producing
   exactly the failure it was written to prevent. Fixed: demote only genuine
   outliers, and report `dominance_invariant_held: False` when a split is too
   thin for the requested share to be achievable.
3. **A verification step failed correct work.** The `split` subcommand re-audited
   its own output without the `stratify` setting, grading a clean split against
   benign source buckets and reporting 92% contamination. A check that fails
   correct work is worse than no check, because it teaches you to ignore it.

That last category is what the original 71%-of-val incident was too: an eval
split with zero group overlap that was still meaningless because one incident was
most of it.

---

## Still open

- **Academic artifacts carry withdrawn numbers.** The research poster reports
  F1 = 0.878, which is a *correction* (→ 0.710; the method was sound, the split
  was not). The midterm report and timeline report F1 = 0.859, which is a
  *withdrawal* — nothing was measured. These are different statements and should
  not be delivered as one.
- **Out-of-distribution evaluation is small.** 21 attacker contracts, 48
  infrastructure, CI [65%, 95%]. Only 17 of 46 collected incidents have an
  on-chain attacker contract at all; the rest were deployed inline by the PoC or
  run from an EOA. That bounds any bytecode-only benchmark built this way.
- **A second `leakaudit` case study** on a public music-information-retrieval
  benchmark, where artist-level leakage has been documented since 2007. Auditing
  a published split needs only metadata; quantifying the optimism needs a
  retrain.
