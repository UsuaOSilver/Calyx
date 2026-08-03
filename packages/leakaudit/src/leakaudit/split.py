"""Build a split that keeps every group on one side of the boundary.

Zero group overlap is necessary but not sufficient. An eval split can be free of
bleed and still be worthless if one group dominates it — the score then measures
that single group. This module enforces both: no group spans splits, and no group
exceeds a configurable share of any eval split.
"""

from __future__ import annotations

import collections
import random
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from .core import _resolve


@dataclass
class SplitPlan:
    """Assignment of each record index to a split, plus how it was decided."""

    assignment: List[str]
    stats: Dict[str, Any] = field(default_factory=dict)

    def counts(self) -> Dict[str, int]:
        return dict(collections.Counter(self.assignment))

    def apply(self, records: Sequence[Any]) -> Dict[str, List[Any]]:
        out: Dict[str, List[Any]] = collections.defaultdict(list)
        for rec, s in zip(records, self.assignment):
            out[s].append(rec)
        return dict(out)


def group_split(
    records: Iterable[Any],
    *,
    group: "str | Callable[[Any], Any]",
    id: "str | Callable[[Any], Any] | None" = None,
    stratify: "str | Callable[[Any], Any] | None" = None,
    val_frac: float = 0.15,
    test_frac: float = 0.15,
    max_group_frac: float = 0.05,
    ungrouped_to_train: bool = True,
    seed: int = 42,
) -> SplitPlan:
    """Assign records to train/val/test so that no group spans two splits.

    Args:
        group: field or callable giving the grouping key.
        id: optional identity field. Records sharing an id are deduplicated —
            the first occurrence wins and later ones are dropped, because the
            same item present twice will otherwise land in two splits.
        stratify: optional field whose value decides which records are
            group-constrained. When given, only records where this value is
            truthy are grouped; the rest are split independently by id. The
            typical use is a binary label where the positive class has genuine
            provenance groups and the negative class does not.
        val_frac, test_frac: target share of the grouped population.
        max_group_frac: no single group may exceed this share of an eval split.
            Groups larger than the resulting cap are forced into train.
        ungrouped_to_train: send records with no group value to train. These are
            usually augmentation or synthetic data, and scoring against them
            inflates the metric.
        seed: RNG seed for group ordering.

    Returns:
        A :class:`SplitPlan`.
    """
    records = list(records)
    rng = random.Random(seed)
    n = len(records)

    assignment: List[Optional[str]] = [None] * n
    dropped_dupe = 0

    # ── deduplicate by id ────────────────────────────────────────────────────
    alive = []
    if id is not None:
        seen = set()
        for i, r in enumerate(records):
            key = _resolve(r, id)
            if key is not None and key != "":
                if key in seen:
                    dropped_dupe += 1
                    assignment[i] = "dropped"
                    continue
                seen.add(key)
            alive.append(i)
    else:
        alive = list(range(n))

    # ── partition into grouped vs independent ────────────────────────────────
    grouped_idx, independent_idx, ungrouped_idx = [], [], []
    for i in alive:
        r = records[i]
        if stratify is not None and not _resolve(r, stratify):
            independent_idx.append(i)
            continue
        g = _resolve(r, group)
        if g is None or g == "":
            (ungrouped_idx if ungrouped_to_train else independent_idx).append(i)
        else:
            grouped_idx.append(i)

    for i in ungrouped_idx:
        assignment[i] = "train"

    by_group: Dict[Any, List[int]] = collections.defaultdict(list)
    for i in grouped_idx:
        by_group[_resolve(records[i], group)].append(i)

    n_grouped = len(grouped_idx)
    want = {"val": val_frac * n_grouped, "test": test_frac * n_grouped}

    # ── diversity cap ────────────────────────────────────────────────────────
    # A group bigger than this cannot go to an eval split without dominating it.
    cap = max(1, int(min(want.values()) * max_group_frac)) if n_grouped else 1

    # On small datasets the strict cap can exclude every group, which would
    # leave eval empty. Relax it to the smallest group size — just enough that
    # something is eligible, and no further.
    #
    # Deliberately NOT relaxed to meet the val/test quota. Escalating the cap
    # until the quota is satisfiable is how a dominant group gets admitted, and
    # a half-size eval split is a far smaller problem than an eval split that is
    # mostly one group. Under-fill instead.
    strict_cap = cap
    sizes = sorted({len(v) for v in by_group.values()})
    if sizes and cap < sizes[0]:
        cap = sizes[0]
    cap_relaxed = cap > strict_cap

    forced_to_train, poolable = [], []
    for g, idxs in by_group.items():
        (forced_to_train if len(idxs) > cap else poolable).append(g)

    # ── fill eval splits from the remaining groups ───────────────────────────
    rng.shuffle(poolable)
    got = {"val": 0, "test": 0}
    group_assignment: Dict[Any, str] = {g: "train" for g in forced_to_train}
    for g in poolable:
        deficit = {s: want[s] - got[s] for s in ("val", "test")}
        target = max(deficit, key=lambda k: deficit[k])
        if deficit[target] > 0:
            group_assignment[g] = target
            got[target] += len(by_group[g])
        else:
            group_assignment[g] = "train"

    # ── enforce the invariant the cap exists for ─────────────────────────────
    # Relaxing the cap above can admit a group that then dominates the split it
    # landed in, which is the exact failure the cap was meant to prevent — an
    # eval split with zero group overlap can still be worthless if one group is
    # most of it. Check the outcome rather than trusting the heuristic, and
    # demote offenders to train until no group exceeds its share. Under-filling
    # an eval split is a much smaller problem than an eval split that measures
    # one group, so this is allowed to shrink eval.
    # Demote only when it actually helps. Removing a group shrinks the split, so
    # if every group is the same size, demoting *raises* the largest-group share
    # and the loop runs away until one group is 100% of the split — the opposite
    # of the goal. Only demote a genuine outlier, i.e. when doing so strictly
    # lowers the resulting share.
    def _share(members: List[Any]) -> float:
        total = sum(len(by_group[g]) for g in members)
        if not total:
            return 0.0
        return max(len(by_group[g]) for g in members) / total

    demoted_for_dominance = 0
    for s in ("val", "test"):
        while True:
            members = [g for g, a in group_assignment.items() if a == s]
            if len(members) <= 1 or _share(members) <= max_group_frac:
                break
            biggest = max(members, key=lambda g: len(by_group[g]))
            remaining = [g for g in members if g != biggest]
            if _share(remaining) >= _share(members):
                # Not an outlier — the split is simply too small for this
                # invariant to be achievable. Stop and report honestly.
                break
            group_assignment[biggest] = "train"
            demoted_for_dominance += 1

    for g, idxs in by_group.items():
        for i in idxs:
            assignment[i] = group_assignment[g]

    eval_group_share = {}
    for s in ("val", "test"):
        members = [g for g, a in group_assignment.items() if a == s]
        total = sum(len(by_group[g]) for g in members)
        eval_group_share[s] = (
            max((len(by_group[g]) for g in members), default=0) / total if total else 0.0
        )

    # ── independent records split by position ────────────────────────────────
    rng.shuffle(independent_idx)
    n_val = int(len(independent_idx) * val_frac)
    n_test = int(len(independent_idx) * test_frac)
    for pos, i in enumerate(independent_idx):
        assignment[i] = "val" if pos < n_val else "test" if pos < n_val + n_test else "train"

    final = [a if a is not None else "train" for a in assignment]

    stats = {
        "input_records": n,
        "dropped_duplicate_id": dropped_dupe,
        "grouped_records": n_grouped,
        "distinct_groups": len(by_group),
        "independent_records": len(independent_idx),
        "ungrouped_to_train": len(ungrouped_idx),
        "max_group_records_in_eval": cap,
        "groups_forced_to_train_by_cap": len(forced_to_train),
        "cap_relaxed_for_small_dataset": cap_relaxed,
        "groups_demoted_for_dominance": demoted_for_dominance,
        "largest_group_share_in_eval": {k: round(v, 4) for k, v in eval_group_share.items()},
        # False when an eval split is too small for the requested share to be
        # achievable at all. The split is still group-clean; it is just thin
        # enough that one group carries more weight than you asked for.
        "dominance_invariant_held": all(
            v <= max_group_frac + 1e-9 for v in eval_group_share.values() if v
        ),
        "seed": seed,
    }
    return SplitPlan(assignment=final, stats=stats)
