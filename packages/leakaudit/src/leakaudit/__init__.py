"""leakaudit — find group-level leakage in dataset splits, and fix it.

Records in a dataset are often not independent: several descend from the same
underlying event, artist, patient or subject. A random per-record split scatters
those siblings across train and eval, so the reported score partly measures
recognition rather than generalisation.

Three things, none of which need to know your domain:

    audit()        measure the bleed in a split you already have
    group_split()  build one that does not bleed, with a diversity cap
    optimism()     estimate what the bleed bought you, without retraining

Quick start::

    from leakaudit import audit, load

    records = load("data/my_dataset/")
    report = audit(records, group="metadata.incident", id="metadata.address")
    print(report.summary())
    assert report.clean

Dotted paths work for nested fields, which is where provenance usually lives.
"""

from .core import DEFAULT_EVAL_SPLITS, AuditReport, GroupBleed, audit
from .io import dotted, load, load_file, load_split_dir
from .optimism import OptimismReport, optimism
from .split import SplitPlan, group_split

__version__ = "0.1.0"

__all__ = [
    "audit",
    "AuditReport",
    "GroupBleed",
    "DEFAULT_EVAL_SPLITS",
    "group_split",
    "SplitPlan",
    "optimism",
    "OptimismReport",
    "load",
    "load_split_dir",
    "load_file",
    "dotted",
    "__version__",
]
