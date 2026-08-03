"""Group-leakage auditing for dataset splits.

The failure this detects
------------------------
A dataset is split into train/eval. Records are not independent — several of them
descend from the same underlying *group* (the same security incident, the same
artist, the same patient, the same document, the same simulation run). A random
per-record split scatters siblings across the boundary, so the eval score partly
measures recognition of something already seen rather than generalisation.

The library is deliberately domain-agnostic. You supply records and say which
field is the group; nothing here knows what an incident or an artist is.
"""

from __future__ import annotations

import collections
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

TRAIN = "train"

#: Splits treated as held-out. Anything not in here and not `train` is ignored.
DEFAULT_EVAL_SPLITS = ("val", "validation", "dev", "test")


def _get(record: Any, key: str) -> Any:
    """Read `key` from a mapping or an attribute-style object.

    Dotted keys walk nested structures (``metadata.incident``). Provenance is
    usually buried in a metadata blob rather than promoted to a top-level
    column, so this is the common case rather than a convenience.

    A literal key matching the whole dotted string wins over the nested walk, so
    datasets that really do have a key named ``"a.b"`` still work.
    """
    if isinstance(record, collections.abc.Mapping):
        if key in record:
            return record[key]
    elif hasattr(record, key):
        return getattr(record, key)

    if "." not in key:
        return None

    cur = record
    for part in key.split("."):
        if cur is None:
            return None
        if isinstance(cur, collections.abc.Mapping):
            cur = cur.get(part)
        else:
            cur = getattr(cur, part, None)
    return cur


def _resolve(record: Any, spec: "str | Callable[[Any], Any] | None") -> Any:
    """A field spec is either a key name (possibly dotted), a callable, or None."""
    if spec is None:
        return None
    if callable(spec):
        return spec(record)
    return _get(record, spec)


@dataclass
class GroupBleed:
    """One group that appears in more than one split."""

    group: Any
    splits: Dict[str, int]

    @property
    def total(self) -> int:
        return sum(self.splits.values())

    def __repr__(self) -> str:  # pragma: no cover - display only
        parts = ", ".join(f"{s}={n}" for s, n in sorted(self.splits.items()))
        return f"GroupBleed({self.group!r}: {parts})"


@dataclass
class AuditReport:
    """What the audit found. `clean` is the only thing most callers check."""

    n_records: int
    n_groups: int
    split_sizes: Dict[str, int]
    eval_splits: Sequence[str]

    #: eval records whose group also occurs in train, per split
    contaminated: Dict[str, int] = field(default_factory=dict)
    #: eval records eligible for group logic, per split. This is the denominator
    #: for contamination: when `stratify` excludes a class from grouping, those
    #: records cannot be contaminated and must not dilute the rate.
    eval_totals: Dict[str, int] = field(default_factory=dict)
    #: every eval record, grouped or not, per split
    eval_all: Dict[str, int] = field(default_factory=dict)
    #: groups appearing in more than one split
    bleeding_groups: List[GroupBleed] = field(default_factory=list)
    #: ids occurring verbatim in more than one split
    duplicate_ids: Dict[Any, List[str]] = field(default_factory=dict)
    #: largest single group as a fraction of each eval split
    largest_group_share: Dict[str, float] = field(default_factory=dict)
    largest_group: Dict[str, Any] = field(default_factory=dict)
    #: records with no group value
    n_ungrouped: int = 0

    @property
    def clean(self) -> bool:
        """True when no eval record shares a group with train and no id repeats."""
        return not any(self.contaminated.values()) and not self.duplicate_ids

    def leak_rate(self, split: Optional[str] = None) -> float:
        """Fraction of eval records sharing a group with train."""
        if split is not None:
            total = self.eval_totals.get(split, 0)
            return self.contaminated.get(split, 0) / total if total else 0.0
        total = sum(self.eval_totals.values())
        return sum(self.contaminated.values()) / total if total else 0.0

    def summary(self) -> str:
        lines = [
            f"records            : {self.n_records}",
            f"groups             : {self.n_groups}"
            + (f"  ({self.n_ungrouped} records ungrouped)" if self.n_ungrouped else ""),
            "splits             : "
            + ", ".join(f"{k}={v}" for k, v in sorted(self.split_sizes.items())),
        ]
        for s in self.eval_splits:
            if s not in self.eval_totals:
                continue
            n, tot = self.contaminated.get(s, 0), self.eval_totals[s]
            pct = 100 * n / tot if tot else 0.0
            whole = self.eval_all.get(s, tot)
            extra = f"  (of {whole} records in {s})" if whole != tot else ""
            lines.append(
                f"{s+' contamination':<19}: {n}/{tot} grouped records = {pct:.1f}%"
                f" share a group with train{extra}")
        lines.append(f"groups spanning >1 split : {len(self.bleeding_groups)}")
        lines.append(f"ids in >1 split          : {len(self.duplicate_ids)}")
        for s in self.eval_splits:
            if s in self.largest_group_share:
                lines.append(
                    f"{s+' largest group':<19}: {100*self.largest_group_share[s]:.1f}% "
                    f"({self.largest_group.get(s)!r})"
                )
        lines.append(f"VERDICT            : {'clean' if self.clean else 'LEAKING'}")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "n_records": self.n_records,
            "n_groups": self.n_groups,
            "n_ungrouped": self.n_ungrouped,
            "split_sizes": self.split_sizes,
            "contaminated": self.contaminated,
            "eval_groupable": self.eval_totals,
            "eval_all": self.eval_all,
            "leak_rate": round(self.leak_rate(), 6),
            "leak_rate_by_split": {s: round(self.leak_rate(s), 6) for s in self.eval_totals},
            "groups_spanning_splits": len(self.bleeding_groups),
            "duplicate_ids": len(self.duplicate_ids),
            "largest_group_share": {k: round(v, 6) for k, v in self.largest_group_share.items()},
            "clean": self.clean,
        }


def audit(
    records: Iterable[Any],
    *,
    group: "str | Callable[[Any], Any]",
    split: "str | Callable[[Any], Any]" = "split",
    id: "str | Callable[[Any], Any] | None" = None,
    stratify: "str | Callable[[Any], Any] | None" = None,
    eval_splits: Sequence[str] = DEFAULT_EVAL_SPLITS,
    train_split: str = TRAIN,
) -> AuditReport:
    """Measure group-level bleed between the training split and the eval splits.

    Args:
        records: any iterable of mappings or objects.
        group: field name or callable giving the grouping key. Records whose
            group is None or "" are counted as ungrouped and never treated as
            sharing a group with anything — absence of provenance is not
            evidence of independence, but it is also not evidence of leakage,
            so they are reported separately rather than silently pooled.
        split: field name or callable giving the split name.
        id: optional field name or callable giving a record identity, used to
            catch the same item appearing verbatim in two splits. This is a
            stricter and more embarrassing failure than group bleed, and it is
            worth reporting separately. Applies to every record regardless of
            `stratify` — a duplicate is a duplicate.
        stratify: optional field or callable; when given, only records where it
            is truthy participate in group logic. Use it when one class carries
            real provenance and the other does not. In the Calyx dataset the
            exploit records group by security incident, while the benign
            records' `incident` field is a *source bucket* ("CoinGecko token
            list") shared by thousands of unrelated contracts. Grouping on that
            would report 93% contamination that means nothing, and would force
            whole sources into one split for no leakage benefit.
        eval_splits: split names to treat as held-out.
        train_split: the split whose contents must not reappear.

    Returns:
        An :class:`AuditReport`.
    """
    records = list(records)

    by_split: Dict[str, int] = collections.Counter()
    group_splits: Dict[Any, collections.Counter] = collections.defaultdict(collections.Counter)
    id_splits: Dict[Any, set] = collections.defaultdict(set)
    eval_group_counts: Dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    n_ungrouped = 0

    for r in records:
        s = _resolve(r, split)
        if s is None:
            continue
        s = str(s)
        by_split[s] += 1

        g = _resolve(r, group) if (stratify is None or _resolve(r, stratify)) else None
        if g is None or g == "":
            n_ungrouped += 1
        else:
            group_splits[g][s] += 1
            if s in eval_splits:
                eval_group_counts[s][g] += 1

        if id is not None:
            i = _resolve(r, id)
            if i is not None and i != "":
                id_splits[i].add(s)

    train_groups = {g for g, c in group_splits.items() if c.get(train_split)}

    contaminated: Dict[str, int] = {}
    eval_totals: Dict[str, int] = {}
    eval_all: Dict[str, int] = {}
    for s in eval_splits:
        if s not in by_split:
            continue
        eval_all[s] = by_split[s]
        # Denominator is the groupable population, not everything in the split.
        eval_totals[s] = sum(eval_group_counts[s].values())
        contaminated[s] = sum(n for g, n in eval_group_counts[s].items() if g in train_groups)

    bleeding = [
        GroupBleed(group=g, splits=dict(c))
        for g, c in group_splits.items()
        if len(c) > 1
    ]
    bleeding.sort(key=lambda b: -b.total)

    duplicate_ids = {i: sorted(ss) for i, ss in id_splits.items() if len(ss) > 1}

    largest_share: Dict[str, float] = {}
    largest_group: Dict[str, Any] = {}
    for s, counter in eval_group_counts.items():
        if not counter:
            continue
        g, n = counter.most_common(1)[0]
        total_grouped = sum(counter.values())
        largest_share[s] = n / total_grouped if total_grouped else 0.0
        largest_group[s] = g

    return AuditReport(
        n_records=len(records),
        n_groups=len(group_splits),
        split_sizes=dict(by_split),
        eval_splits=tuple(s for s in eval_splits if s in by_split),
        contaminated=contaminated,
        eval_totals=eval_totals,
        bleeding_groups=bleeding,
        duplicate_ids=duplicate_ids,
        largest_group_share=largest_share,
        largest_group=largest_group,
        n_ungrouped=n_ungrouped,
        eval_all=eval_all,
    )
