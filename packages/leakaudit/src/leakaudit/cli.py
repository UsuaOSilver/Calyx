"""Command line entry point.

    leakaudit audit  data/  --group metadata.incident --id metadata.address
    leakaudit split  data/  --out clean/ --group metadata.incident
    leakaudit optimism preds.jsonl --group incident --y-true label --y-pred pred

`audit` exits non-zero when the split leaks, so it drops into CI unchanged.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List

from .core import audit
from .io import load, load_split_dir
from .optimism import optimism
from .split import group_split


def _cmd_audit(args) -> int:
    records = load(args.path)
    report = audit(
        records,
        group=args.group,
        split=args.split_key,
        id=args.id,
        stratify=args.stratify,
        eval_splits=tuple(args.eval_splits),
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.summary())
        if report.bleeding_groups and args.show:
            print(f"\ntop {args.show} bleeding groups:")
            for b in report.bleeding_groups[: args.show]:
                parts = ", ".join(f"{s}={n}" for s, n in sorted(b.splits.items()))
                print(f"  {b.total:5d}  {str(b.group)[:56]:<56} {parts}")
    return 0 if report.clean else 1


def _cmd_split(args) -> int:
    records = load(args.path)
    plan = group_split(
        records,
        group=args.group,
        id=args.id,
        stratify=args.stratify,
        val_frac=args.val_frac,
        test_frac=args.test_frac,
        max_group_frac=args.max_group_frac,
        seed=args.seed,
    )
    for k, v in plan.stats.items():
        print(f"  {k}: {v}")

    buckets = plan.apply(records)
    os.makedirs(args.out, exist_ok=True)
    for name in ("train", "val", "test"):
        rows = buckets.get(name, [])
        with open(os.path.join(args.out, f"{name}.jsonl"), "w") as fh:
            for r in rows:
                r.pop(args.split_key, None)
                fh.write(json.dumps(r) + "\n")
        print(f"  wrote {name}: {len(rows)}")

    # Verify the invariant on what was actually written, not on the plan.
    written = load_split_dir(args.out, split_key=args.split_key)
    report = audit(written, group=args.group, split=args.split_key, id=args.id,
                   stratify=args.stratify)
    print()
    print(report.summary())
    with open(os.path.join(args.out, "split_stats.json"), "w") as fh:
        json.dump({**plan.stats, "audit": report.to_dict()}, fh, indent=2)
    return 0 if report.clean else 1


def _cmd_optimism(args) -> int:
    records = load(args.path)
    rep = optimism(
        records,
        group=args.group,
        y_true=args.y_true,
        y_pred=args.y_pred,
        split=args.split_key,
        eval_split=args.eval_split,
        metric=args.metric,
    )
    print(json.dumps(rep.to_dict(), indent=2) if args.json else rep.summary())
    return 0


def main(argv: "List[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(prog="leakaudit", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("path", help="split directory, or a single jsonl/csv file")
        p.add_argument("--group", required=True, help="grouping field (dotted paths ok)")
        p.add_argument("--split-key", default="split", help="field naming the split")

    a = sub.add_parser("audit", help="measure group bleed in an existing split")
    common(a)
    a.add_argument("--id", default=None, help="identity field, to catch verbatim duplicates")
    a.add_argument("--stratify", default=None,
                   help="only apply group logic where this field is truthy")
    a.add_argument("--eval-splits", nargs="+", default=["val", "test"])
    a.add_argument("--show", type=int, default=10, help="list the N largest bleeding groups")
    a.add_argument("--json", action="store_true")
    a.set_defaults(func=_cmd_audit)

    s = sub.add_parser("split", help="build a group-aware split")
    common(s)
    s.add_argument("--out", required=True)
    s.add_argument("--id", default=None)
    s.add_argument("--stratify", default=None,
                   help="only group records where this field is truthy")
    s.add_argument("--val-frac", type=float, default=0.15)
    s.add_argument("--test-frac", type=float, default=0.15)
    s.add_argument("--max-group-frac", type=float, default=0.05)
    s.add_argument("--seed", type=int, default=42)
    s.set_defaults(func=_cmd_split)

    o = sub.add_parser("optimism", help="estimate leakage optimism without retraining")
    common(o)
    o.add_argument("--y-true", required=True)
    o.add_argument("--y-pred", required=True)
    o.add_argument("--eval-split", default="test")
    o.add_argument("--metric", default="f1",
                   choices=["f1", "precision", "recall", "accuracy"])
    o.add_argument("--json", action="store_true")
    o.set_defaults(func=_cmd_optimism)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
