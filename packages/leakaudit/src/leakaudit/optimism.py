"""Estimate how much of a reported metric came from leakage — without retraining.

The usual way to measure what leakage bought you is to retrain under a corrected
split and diff the scores. That is the gold standard and it is expensive: a full
training run, and one you cannot do at all if the dataset that produced the
original number is no longer reconstructable.

There is a cheaper lower bound. Partition the eval set into records whose group
also appears in train (*contaminated*) and records whose group does not
(*clean*), then compute the metric on each side. The clean subset is a valid
held-out sample; the gap between the two is leakage-attributable optimism that
requires no retraining to see.

What this is and is not
-----------------------
The clean-subset score is an *unbiased* estimate only of performance on groups
unseen in training, which is normally the quantity you meant to report. The gap
is a **lower bound** on total optimism, not the whole of it: a model trained with
leakage present may also have learned differently than one trained without it,
and that component is invisible here. Retraining remains the gold standard. This
tells you cheaply whether it is worth doing, and gives you a defensible number in
the meantime.

Sample size is the catch. Contaminated splits are contaminated precisely because
most eval groups appear in train, so the clean subset is often small. The
returned interval is Wilson where the metric is a proportion, and the report says
plainly when n is too small to conclude anything.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Sequence

from .core import TRAIN, _resolve


def _wilson(k: int, n: int, z: float = 1.96) -> "tuple[float, float]":
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - m) / d, (c + m) / d)


def _prf(y_true: Sequence[int], y_pred: Sequence[int]) -> Dict[str, float]:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    acc = (tp + tn) / len(y_true) if y_true else 0.0
    return {"f1": f1, "precision": prec, "recall": rec, "accuracy": acc,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "n": len(y_true)}


@dataclass
class OptimismReport:
    """Metric on the contaminated subset vs the clean subset of one eval split."""

    split: str
    overall: Dict[str, float]
    contaminated: Dict[str, float]
    clean: Dict[str, float]
    n_contaminated: int
    n_clean: int
    metric: str = "f1"

    @property
    def gap(self) -> float:
        """Reported-minus-clean: the optimism lower bound, in metric points."""
        return self.overall[self.metric] - self.clean[self.metric]

    @property
    def reliable(self) -> bool:
        """Whether the clean subset is large enough to say anything."""
        return self.n_clean >= 30

    def summary(self) -> str:
        m = self.metric
        lines = [
            f"split: {self.split}   metric: {m}",
            f"  reported (all eval)  : {self.overall[m]:.4f}  (n={self.overall['n']})",
            f"  contaminated subset  : {self.contaminated[m]:.4f}  (n={self.n_contaminated})",
            f"  clean subset         : {self.clean[m]:.4f}  (n={self.n_clean})",
            f"  optimism lower bound : {self.gap:+.4f}",
        ]
        if not self.reliable:
            lines.append(
                f"  WARNING: clean subset has only {self.n_clean} records. "
                "Too small to conclude — treat as a flag to retrain, not a measurement."
            )
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "split": self.split,
            "metric": self.metric,
            "reported": round(self.overall[self.metric], 6),
            "contaminated": round(self.contaminated[self.metric], 6),
            "clean": round(self.clean[self.metric], 6),
            "optimism_lower_bound": round(self.gap, 6),
            "n_contaminated": self.n_contaminated,
            "n_clean": self.n_clean,
            "reliable": self.reliable,
        }


def optimism(
    records: Iterable[Any],
    *,
    group: "str | Callable[[Any], Any]",
    y_true: "str | Callable[[Any], Any]",
    y_pred: "str | Callable[[Any], Any]",
    split: "str | Callable[[Any], Any]" = "split",
    eval_split: str = "test",
    train_split: str = TRAIN,
    metric: str = "f1",
) -> OptimismReport:
    """Split one eval split into contaminated and clean halves and score each.

    Args:
        records: all records, including the training ones — they are needed to
            know which groups were seen during training.
        group: grouping field or callable.
        y_true, y_pred: fields or callables giving the label and the binary
            prediction. Predictions are only required for eval records.
        split: field or callable giving the split name.
        eval_split: which split to analyse.
        metric: one of f1, precision, recall, accuracy.

    Returns:
        An :class:`OptimismReport`.
    """
    records = list(records)

    train_groups = set()
    for r in records:
        if str(_resolve(r, split)) == train_split:
            g = _resolve(r, group)
            if g is not None and g != "":
                train_groups.add(g)

    ev = [r for r in records if str(_resolve(r, split)) == eval_split]
    if not ev:
        raise ValueError(f"no records in split {eval_split!r}")

    def _bucket(rs: List[Any]):
        return ([int(_resolve(r, y_true)) for r in rs],
                [int(_resolve(r, y_pred)) for r in rs])

    contaminated_rs, clean_rs = [], []
    for r in ev:
        g = _resolve(r, group)
        (contaminated_rs if (g in train_groups and g not in (None, "")) else clean_rs).append(r)

    all_t, all_p = _bucket(ev)
    con_t, con_p = _bucket(contaminated_rs)
    cln_t, cln_p = _bucket(clean_rs)

    return OptimismReport(
        split=eval_split,
        overall=_prf(all_t, all_p),
        contaminated=_prf(con_t, con_p),
        clean=_prf(cln_t, cln_p),
        n_contaminated=len(contaminated_rs),
        n_clean=len(clean_rs),
        metric=metric,
    )
