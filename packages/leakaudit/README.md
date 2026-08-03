# leakaudit

Find group-level leakage in an ML dataset split, measure what it cost you, and
build a split that does not leak.

```bash
pip install leakaudit
```

## The problem

Records in a dataset are usually not independent. Several descend from the same
underlying thing — the same security incident, the same artist, the same patient,
the same document, the same simulation run. Split at random and siblings land on
both sides of the boundary, so the held-out score partly measures recognition of
something already seen.

The effect is not small. In the project this came out of, a bytecode
vulnerability classifier, 87.9% of validation exploit records shared an incident
with training. Correcting the split cost **14.5 F1 points**, almost all of it
recall. In music information retrieval, artist-level leakage has been documented
since 2007; proper filtering has been reported to drop genre-classification
accuracy by around 17 points and to reorder which methods look best.

`scikit-learn` ships `GroupKFold`, which assumes you already know the groups and
have decided to use them. The hard parts in practice are noticing that groups
exist, discovering them in metadata that was never designed for it, proving the
split you were handed is contaminated, and quantifying what the contamination
bought — before committing to an expensive retrain.

## Three things

```python
from leakaudit import audit, group_split, optimism, load
```

### 1. `audit` — is the split I have contaminated?

```python
records = load("data/my_dataset/")          # dir of train/val/test.jsonl, or one file
report = audit(records, group="metadata.incident", id="metadata.address")

print(report.summary())
assert report.clean                          # raises if anything bleeds
```

```
records            : 6204
groups             : 118  (5997 records ungrouped)
splits             : test=932, train=4342, val=930
val contamination  : 20/930 = 2.2% share a group with train
test contamination : 13/932 = 1.4% share a group with train
groups spanning >1 split : 4
ids in >1 split          : 2
val largest group  : 42.9% ('reentrancy-attack')
VERDICT            : LEAKING
```

That last line before the verdict matters as much as the contamination figures.
**Zero group overlap is necessary but not sufficient.** An eval split can be
perfectly clean and still be worthless if one group is most of it — you are then
measuring that group. In the originating project, a first attempt at a corrected
split put a single 418-record incident into validation, making it 71% of the
eval exploits. It scored F1 ≈ 0.91, *above* the leaky baseline, and meant
nothing.

### 2. `group_split` — build one that does not leak

```python
plan = group_split(
    records,
    group="metadata.incident",
    id="metadata.address",     # deduplicate; an id must not appear twice
    stratify="label",          # only the positive class has real provenance
    max_group_frac=0.05,       # no group may exceed 5% of an eval split
    seed=42,
)
buckets = plan.apply(records)  # {"train": [...], "val": [...], "test": [...]}
```

`plan.stats` reports what it did, including `dominance_invariant_held`. When an
eval split is too thin for the requested share to be achievable, the split is
still group-clean and the shortfall is reported rather than papered over.

### 3. `optimism` — what did the leakage buy, without retraining?

Retraining under a corrected split is the gold standard and it is expensive —
and impossible if the dataset that produced the original number is gone. There
is a cheaper lower bound: partition the eval set into records whose group
appeared in training and records whose group did not, then score each side.

```python
report = optimism(records, group="incident", y_true="label", y_pred="pred")
print(report.summary())
```

Output shape (figures below are illustrative, not a measurement):

```
split: test   metric: f1
  reported (all eval)  : ...
  contaminated subset  : ...
  clean subset         : ...
  optimism lower bound : ...
```

`report.reliable` is False when the clean subset has fewer than 30 records, which
is common — a split is contaminated precisely because most of its groups appear
in training, so what is left over is often thin. Treat that case as a flag to
retrain, not as a measurement.

The clean subset is a valid held-out sample, so its score is an unbiased estimate
of performance on unseen groups — normally the number you meant to report. The
gap is a **lower bound** on total optimism, not all of it: a model trained with
leakage present may also have learned differently, and that part is invisible
here. Use this to decide whether the retrain is worth it, and to have a
defensible figure meanwhile.

## Command line

```bash
leakaudit audit data/ --group metadata.incident --id metadata.address --stratify label
leakaudit split data/ --out clean/ --group metadata.incident --id metadata.address
leakaudit optimism preds.jsonl --group incident --y-true label --y-pred pred
```

`audit` exits non-zero when the split leaks, so it drops into CI as-is:

```yaml
- run: leakaudit audit data/ --group metadata.incident --id metadata.address
```

## Details that matter

**Dotted paths.** `group="metadata.incident"` walks nested structures, because
provenance is usually buried in a metadata blob rather than promoted to a
column. A literal key named `"a.b"` still wins over the nested walk.

**`stratify`.** Sometimes only one class carries real provenance. In the Calyx
dataset the exploit records group by security incident, but the benign records'
`incident` field is a source bucket — `"CoinGecko token list"` — shared by
thousands of unrelated contracts. Grouping on it reports 93% contamination that
means nothing and forces whole sources into one split for no benefit. Passing
`stratify="label"` restricts group logic to records where the field is truthy.

**Ungrouped records.** Records with no group value are counted and reported, but
never pooled into one implicit shared group. Absence of provenance is not
evidence of independence, and it is not evidence of leakage either. In
`group_split` they default to train, since ungrouped records are usually
synthetic augmentation and scoring against them inflates the metric.

**Identity vs. group.** The same item appearing verbatim in two splits is a
stricter failure than group bleed and is reported separately. It is also easy to
create accidentally: deterministic CREATE2 places identical contract bytecode at
the same address on several chains, so a per-network record layout will put the
same code in train and test unless you deduplicate across networks.

## Status

v0.1.0, early. The API above is what exists and is tested (30 tests). It has been
used on one real dataset in anger; a second case study on a public music
benchmark is in progress.

## License

MIT
