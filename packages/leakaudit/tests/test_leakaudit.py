"""Tests for leakaudit.

The fixtures are deliberately tiny and hand-checkable: if a test fails you should
be able to work out the right answer on paper.
"""

import json

import pytest

from leakaudit import audit, group_split, load_split_dir, optimism
from leakaudit.core import _get


# ── fixtures ──────────────────────────────────────────────────────────────────

def rec(gid, group, split, label=1, addr=None):
    return {"graph_id": gid, "incident": group, "split": split,
            "label": label, "address": addr or gid}


LEAKY = [
    rec("a1", "hack-A", "train"),
    rec("a2", "hack-A", "test"),      # same incident as a1 -> contaminated
    rec("b1", "hack-B", "train"),
    rec("b2", "hack-B", "val"),       # contaminated
    rec("c1", "hack-C", "test"),      # clean: C never in train
    rec("d1", "hack-D", "train"),
]

CLEAN = [
    rec("a1", "hack-A", "train"),
    rec("a2", "hack-A", "train"),
    rec("c1", "hack-C", "test"),
    rec("d1", "hack-D", "val"),
]


# ── field access ──────────────────────────────────────────────────────────────

def test_dotted_path_reaches_nested_field():
    r = {"metadata": {"incident": "hack-A"}}
    assert _get(r, "metadata.incident") == "hack-A"


def test_dotted_path_returns_none_when_absent():
    assert _get({"metadata": {}}, "metadata.incident") is None
    assert _get({}, "a.b.c") is None


def test_literal_key_beats_dotted_walk():
    """A dataset with a real key named 'a.b' must still work."""
    assert _get({"a.b": "literal", "a": {"b": "nested"}}, "a.b") == "literal"


def test_callable_field_spec():
    r = audit(LEAKY, group=lambda x: x["incident"], id="address")
    assert r.contaminated["test"] == 1


# ── audit ─────────────────────────────────────────────────────────────────────

def test_audit_detects_contamination():
    r = audit(LEAKY, group="incident", id="address")
    assert r.contaminated == {"val": 1, "test": 1}
    assert r.clean is False


def test_audit_passes_a_clean_split():
    r = audit(CLEAN, group="incident", id="address")
    assert r.clean is True
    assert sum(r.contaminated.values()) == 0


def test_leak_rate_overall_and_per_split():
    r = audit(LEAKY, group="incident", id="address")
    assert r.leak_rate("test") == pytest.approx(0.5)   # 1 of 2 test records
    assert r.leak_rate("val") == pytest.approx(1.0)
    assert r.leak_rate() == pytest.approx(2 / 3)       # 2 of 3 eval records


def test_bleeding_groups_are_listed_largest_first():
    recs = LEAKY + [rec("a3", "hack-A", "test")]
    r = audit(recs, group="incident", id="address")
    assert r.bleeding_groups[0].group == "hack-A"
    assert r.bleeding_groups[0].total == 3


def test_duplicate_id_across_splits_is_caught():
    recs = [rec("x", "g1", "train", addr="0xdup"), rec("y", "g2", "test", addr="0xdup")]
    r = audit(recs, group="incident", id="address")
    assert "0xdup" in r.duplicate_ids
    assert r.clean is False


def test_duplicate_id_within_one_split_is_not_flagged():
    recs = [rec("x", "g1", "train", addr="0xd"), rec("y", "g1", "train", addr="0xd")]
    assert audit(recs, group="incident", id="address").duplicate_ids == {}


def test_ungrouped_records_counted_not_pooled():
    """Records with no group must not be treated as one big shared group."""
    recs = [rec("s1", None, "train"), rec("s2", None, "test"), rec("c", "g", "test")]
    r = audit(recs, group="incident")
    assert r.n_ungrouped == 2
    assert r.contaminated["test"] == 0


def test_largest_group_share_is_reported():
    recs = [rec("t", "g0", "train")] + [rec(f"e{i}", "big", "test") for i in range(9)] \
        + [rec("e9", "small", "test")]
    r = audit(recs, group="incident")
    assert r.largest_group["test"] == "big"
    assert r.largest_group_share["test"] == pytest.approx(0.9)


def test_report_serializes():
    d = audit(LEAKY, group="incident", id="address").to_dict()
    assert d["clean"] is False
    json.dumps(d)


# ── group_split ───────────────────────────────────────────────────────────────

def many(n_groups=40, per_group=3):
    return [rec(f"g{g}_r{i}", f"grp-{g}", "train", addr=f"0x{g}_{i}")
            for g in range(n_groups) for i in range(per_group)]


def test_group_split_produces_a_clean_split():
    recs = many()
    plan = group_split(recs, group="incident", id="address", seed=1)
    for r, s in zip(recs, plan.assignment):
        r["split"] = s
    assert audit(recs, group="incident", id="address").clean


def test_group_split_is_deterministic_for_a_seed():
    recs = many()
    a = group_split(recs, group="incident", id="address", seed=7).assignment
    b = group_split(recs, group="incident", id="address", seed=7).assignment
    assert a == b


def test_different_seeds_give_different_assignments():
    recs = many()
    a = group_split(recs, group="incident", id="address", seed=1).assignment
    b = group_split(recs, group="incident", id="address", seed=2).assignment
    assert a != b


def test_diversity_cap_forces_dominant_groups_to_train():
    """A group too big for an eval split must not be allowed to define it."""
    recs = many(n_groups=30, per_group=2) + [
        rec(f"huge{i}", "dominant", "train", addr=f"0xh{i}") for i in range(200)
    ]
    plan = group_split(recs, group="incident", id="address", seed=3)
    placed = {s for r, s in zip(recs, plan.assignment) if r["incident"] == "dominant"}
    assert placed == {"train"}
    # Either mechanism may catch it: the up-front cap, or the post-hoc dominance
    # guard after the cap was relaxed for a small dataset. Both are recorded.
    assert (plan.stats["groups_forced_to_train_by_cap"]
            + plan.stats["groups_demoted_for_dominance"]) >= 1


def test_no_group_dominates_an_eval_split():
    """With enough small groups, the share invariant is met outright."""
    recs = many(n_groups=400, per_group=2) + [
        rec(f"huge{i}", "dominant", "train", addr=f"0xh{i}") for i in range(300)
    ]
    plan = group_split(recs, group="incident", id="address",
                       max_group_frac=0.05, seed=3)
    assert plan.stats["dominance_invariant_held"] is True
    for split, share in plan.stats["largest_group_share_in_eval"].items():
        assert share <= 0.05 + 1e-9, f"{split} is {share:.1%} one group"


def test_unachievable_share_is_reported_not_papered_over():
    """When eval is too thin for the requested share, say so rather than thrash.

    Demoting groups shrinks the split and raises the largest-group share, so a
    naive guard loops until one group is 100% of eval. The split stays clean and
    the shortfall is reported instead.
    """
    recs = many(n_groups=30, per_group=2)
    plan = group_split(recs, group="incident", id="address",
                       max_group_frac=0.05, seed=3)
    assert plan.stats["dominance_invariant_held"] is False
    for share in plan.stats["largest_group_share_in_eval"].values():
        assert share < 0.5, "guard ran away and collapsed the split"
    for r, s in zip(recs, plan.assignment):
        r["split"] = s
    assert audit(recs, group="incident", id="address").clean


def test_ungrouped_records_go_to_train():
    recs = many(20, 2) + [rec(f"syn{i}", None, "train", addr=f"0xs{i}") for i in range(10)]
    plan = group_split(recs, group="incident", id="address", seed=5)
    for r, s in zip(recs, plan.assignment):
        if r["incident"] is None:
            assert s == "train"


def test_duplicate_ids_are_dropped_not_split():
    recs = many(20, 2)
    recs.append(dict(recs[0]))  # exact duplicate id
    plan = group_split(recs, group="incident", id="address", seed=5)
    assert plan.stats["dropped_duplicate_id"] == 1
    assert plan.assignment[-1] == "dropped"


def test_stratify_leaves_negatives_ungrouped():
    """Only the positive class carries provenance; negatives split independently."""
    pos = [rec(f"p{g}_{i}", f"inc-{g}", "train", label=1, addr=f"0xp{g}_{i}")
           for g in range(20) for i in range(2)]
    neg = [rec(f"n{i}", "source-bucket", "train", label=0, addr=f"0xn{i}")
           for i in range(60)]
    plan = group_split(pos + neg, group="incident", stratify="label",
                       id="address", seed=11)
    neg_splits = {s for r, s in zip(pos + neg, plan.assignment) if r["label"] == 0}
    # The shared "source-bucket" value must not have pinned all negatives to one split.
    assert len(neg_splits) > 1


def test_split_counts_are_roughly_the_requested_fractions():
    recs = many(n_groups=100, per_group=2)
    plan = group_split(recs, group="incident", id="address",
                       val_frac=0.2, test_frac=0.2, seed=4)
    counts = plan.counts()
    total = sum(counts.values())
    assert 0.1 < counts["val"] / total < 0.3
    assert 0.1 < counts["test"] / total < 0.3


# ── optimism ──────────────────────────────────────────────────────────────────

def pred(gid, group, split, y, p):
    return {"graph_id": gid, "incident": group, "split": split, "label": y, "pred": p}


def test_optimism_separates_contaminated_from_clean():
    recs = [
        pred("t1", "A", "train", 1, 1),
        pred("t2", "B", "train", 1, 1),
        # contaminated: groups A and B were in train, model gets them right
        pred("e1", "A", "test", 1, 1),
        pred("e2", "B", "test", 1, 1),
        # clean: unseen groups, model gets them wrong
        pred("e3", "C", "test", 1, 0),
        pred("e4", "D", "test", 1, 0),
    ]
    r = optimism(recs, group="incident", y_true="label", y_pred="pred")
    assert r.n_contaminated == 2
    assert r.n_clean == 2
    assert r.contaminated["recall"] == pytest.approx(1.0)
    assert r.clean["recall"] == pytest.approx(0.0)
    assert r.gap > 0


def test_optimism_gap_is_zero_when_there_is_no_leakage():
    recs = [
        pred("t1", "A", "train", 1, 1),
        pred("e1", "C", "test", 1, 1),
        pred("e2", "D", "test", 0, 0),
    ]
    r = optimism(recs, group="incident", y_true="label", y_pred="pred")
    assert r.n_contaminated == 0
    assert r.gap == pytest.approx(0.0)


def test_optimism_flags_small_clean_subsets_as_unreliable():
    recs = [pred("t", "A", "train", 1, 1), pred("e", "C", "test", 1, 1)]
    r = optimism(recs, group="incident", y_true="label", y_pred="pred")
    assert r.reliable is False
    assert "Too small" in r.summary()


def test_optimism_raises_on_empty_eval_split():
    recs = [pred("t", "A", "train", 1, 1)]
    with pytest.raises(ValueError):
        optimism(recs, group="incident", y_true="label", y_pred="pred")


# ── io ────────────────────────────────────────────────────────────────────────

def test_load_split_dir_tags_records_with_their_file(tmp_path):
    for name, rows in (("train", [{"a": 1}]), ("test", [{"a": 2}, {"a": 3}])):
        (tmp_path / f"{name}.jsonl").write_text(
            "\n".join(json.dumps(r) for r in rows) + "\n"
        )
    recs = load_split_dir(str(tmp_path))
    assert {r["split"] for r in recs} == {"train", "test"}
    assert len(recs) == 3


def test_load_split_dir_errors_when_nothing_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_split_dir(str(tmp_path))


# ── end to end ────────────────────────────────────────────────────────────────

def test_audit_then_split_then_audit_is_clean(tmp_path):
    recs = many(n_groups=60, per_group=4)
    for i, r in enumerate(recs):
        r["split"] = ["train", "val", "test"][i % 3]   # deliberately leaky

    before = audit(recs, group="incident", id="address")
    assert not before.clean

    plan = group_split(recs, group="incident", id="address", seed=99)
    kept = [(r, s) for r, s in zip(recs, plan.assignment) if s != "dropped"]
    for r, s in kept:
        r["split"] = s

    after = audit([r for r, _ in kept], group="incident", id="address")
    assert after.clean
    assert after.leak_rate() == 0.0
