#!/usr/bin/env python3
"""
scripts/audit_source_gnn.py

Audit the source-code GNN figures advertised in README.md:

    3-layer GCN trained on 4,028 audit findings from 17 sources
    F1 = 0.859, Recall = 1.000, Accuracy = 0.752, Precision = 0.752

Why this audit exists
---------------------
Recall of exactly 1.000 is the signature of a classifier that predicts the
positive class on every input. When the reported precision and accuracy are also
equal to each other (0.752 = 0.752), that is not a coincidence — those are the
metrics of a constant predictor on a test set whose positive base rate is 0.752.

This script checks the hypothesis two independent ways.

Test 1 — static (deterministic, no training)
    Does the graph handed to the model depend on anything about the finding
    other than its `report_id`?

    data/parsers/graph_builder.py builds every graph from
    `random.Random(md5(report_id))`: node count, edge count, node roles, edge
    endpoints, edge types, and all 12 trailing float features per node. The
    label is computed separately as `category != 'benign'`.

    If two findings that share a report_id but differ in category, source and
    severity produce byte-identical node/edge tensors, then the model's input is
    statistically independent of its label, and no classifier of any
    architecture can exceed the class-prior baseline. This is a proof, not an
    estimate.

Test 2 — empirical (trains the real model)
    Reconstruct a dataset at the documented composition (4,028 samples, 17
    sources, ~75% exploit-labelled), build graphs with the real GraphBuilder,
    train the real CalyxGNN with the real training loop, and compare the result
    against the always-predict-exploit baseline.

Where the original artifacts live
---------------------------------
Datasets and checkpoints are gitignored, so neither the training data
(`data/datasets/processed/`) nor the checkpoint ships with the repository. Both
survive in the local working copy, and the original run has been replayed
exactly:

    train n=2416, benign=600, exploit=1816, pos_weight=3.027

    trained on real data   F1 0.8586  R 1.0000  P 0.7522  A 0.7522
    always-predict-1       F1 0.8586  R 1.0000  P 0.7522  A 0.7522
    originally reported    F1 0.8590  R 1.0000  P 0.7520  A 0.7520

100% of test samples flagged positive. Pass `--data <dir>` to reproduce it.

The checkpoint is not missing by accident: `models/gnn/train.py` was later
repointed at the bytecode dataset while still writing to `best_model.pt`, so the
source-code checkpoint was overwritten by a bytecode training run. That is why the file that exists stores `val_f1 = 0.9976` and has a
pre-mean+max architecture matching neither documented figure.

Test 1 needs none of this: the invariance holds for any input whatsoever.

Usage:
    PYTHONPATH=. python scripts/audit_source_gnn.py
    PYTHONPATH=. python scripts/audit_source_gnn.py --skip-training
    PYTHONPATH=. python scripts/audit_source_gnn.py --data path/to/datasets/processed
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

import torch
import torch.nn as nn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from data.parsers.graph_builder import GraphBuilder  # noqa: E402
from models.gnn.model import CalyxGNN  # noqa: E402

# Composition documented in README.md:164-177 and ARCHITECTURE.md:231.
N_SAMPLES = 4028
EXPLOIT_RATE = 0.752
SOURCES = [
    "code4rena", "sherlock", "pashov", "rekt", "certora", "trail_of_bits",
    "spearbit", "openzeppelin", "consensys", "quantstamp", "halborn",
    "peckshield", "slowmist", "immunefi", "solodit", "synthetic_audit",
    "synthetic_benign",
]
CATEGORIES = [
    "reentrancy", "access_control", "oracle_manipulation", "integer_overflow",
    "flash_loan", "logic_error", "unchecked_call", "front_running",
]


def banner(text: str) -> None:
    print()
    print("=" * 70)
    print(text)
    print("=" * 70)


# ── Test 1: is the graph independent of everything except report_id? ──────────

def test_input_label_independence() -> bool:
    """Two findings, same report_id, different category/source/severity.

    If the built graphs are identical apart from the label, the model's input
    carries zero information about the target.
    """
    banner("TEST 1 — static: does the graph encode anything about the finding?")

    gb = GraphBuilder()

    a = {
        "report_id": "AUDIT-0001",
        "category": "reentrancy",
        "source": "code4rena",
        "severity": "high",
    }
    b = {
        "report_id": "AUDIT-0001",   # same id
        "category": "benign",        # opposite label
        "source": "synthetic_benign",
        "severity": "none",
    }

    ga, gb_ = gb.build_graph(a), gb.build_graph(b)

    node_feats_a = [n["features"] for n in ga["nodes"]]
    node_feats_b = [n["features"] for n in gb_["nodes"]]
    edge_feats_a = [e["features"] for e in ga["edges"]]
    edge_feats_b = [e["features"] for e in gb_["edges"]]

    same_nodes = node_feats_a == node_feats_b
    same_edges = edge_feats_a == edge_feats_b
    same_topology = ga["edge_index"] == gb_["edge_index"]
    labels_differ = ga["label"] != gb_["label"]

    print(f"  finding A: category={a['category']:<20} source={a['source']:<18} label={ga['label']}")
    print(f"  finding B: category={b['category']:<20} source={b['source']:<18} label={gb_['label']}")
    print()
    print(f"  identical node features : {same_nodes}")
    print(f"  identical edge features : {same_edges}")
    print(f"  identical edge topology : {same_topology}")
    print(f"  labels differ           : {labels_differ}")

    independent = same_nodes and same_edges and same_topology and labels_differ

    print()
    if independent:
        print("  RESULT: the graph is a deterministic function of report_id alone.")
        print("  Category, source and severity change the label but not one bit of")
        print("  the input. Features are statistically independent of the target,")
        print("  so the Bayes-optimal classifier is the class prior — predict the")
        print("  majority class on every sample.")
    else:
        print("  RESULT: inputs differ — the graph does encode finding content.")

    return independent


def describe_feature_construction() -> None:
    """Show what the 16 node features actually contain."""
    banner("TEST 1b — what is in a node feature vector?")

    gb = GraphBuilder()
    g = gb.build_graph({
        "report_id": "AUDIT-0042",
        "category": "flash_loan",
        "source": "sherlock",
        "severity": "critical",
    })

    feats = g["nodes"][0]["features"]
    print(f"  node[0] features (dim={len(feats)}):")
    print(f"    [0:4]  one-hot role  = {[round(v, 3) for v in feats[:4]]}")
    print(f"    [4:16] trailing      = {[round(v, 3) for v in feats[4:]]}")
    print()
    print("  The role one-hot is chosen by rng.choice(...) — a random draw seeded")
    print("  by report_id, not a property of the code. The 12 trailing values are")
    print("  rng.random() calls. No opcode, AST node, call graph, finding text or")
    print("  severity reaches the tensor.")


# ── Test 2: train the real model and compare to the constant baseline ─────────

def synth_findings(n: int, exploit_rate: float, seed: int = 0) -> list[dict]:
    rng = random.Random(seed)
    out = []
    for i in range(n):
        is_exploit = rng.random() < exploit_rate
        out.append({
            "report_id": f"AUDIT-{i:05d}",
            "category": rng.choice(CATEGORIES) if is_exploit else "benign",
            "source": rng.choice(SOURCES),
            "severity": rng.choice(["low", "medium", "high", "critical"]) if is_exploit else "none",
        })
    return out


def metrics(preds: torch.Tensor, labels: torch.Tensor) -> dict:
    tp = ((preds == 1) & (labels == 1)).sum().item()
    tn = ((preds == 0) & (labels == 0)).sum().item()
    fp = ((preds == 1) & (labels == 0)).sum().item()
    fn = ((preds == 0) & (labels == 1)).sum().item()
    acc = (tp + tn) / max(tp + tn + fp + fn, 1)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-9)
    return {"accuracy": acc, "precision": prec, "recall": rec, "f1": f1}


def collate(graphs: list[dict]):
    nodes, edges, batch, labels = [], [], [], []
    offset = 0
    for gi, g in enumerate(graphs):
        nf = torch.tensor([n["features"] for n in g["nodes"]], dtype=torch.float32)
        n = nf.size(0)
        ei = g["edge_index"]
        et = (torch.tensor(ei, dtype=torch.long).t().contiguous() + offset
              if ei else torch.zeros((2, 0), dtype=torch.long))
        nodes.append(nf)
        edges.append(et)
        batch.append(torch.full((n,), gi, dtype=torch.long))
        labels.append(g["label"])
        offset += n
    return (
        torch.cat(nodes),
        torch.cat(edges, dim=1) if edges else torch.zeros((2, 0), dtype=torch.long),
        torch.cat(batch),
        torch.tensor(labels, dtype=torch.float32),
    )


def _load_real(data_dir: Path):
    """Load the original processed split, if it is available."""
    out = {}
    for split in ("train", "test"):
        p = data_dir / f"{split}.jsonl"
        if not p.exists():
            raise FileNotFoundError(p)
        with open(p) as fh:
            out[split] = [json.loads(l) for l in fh if l.strip()]
    return out["train"], out["test"]


def test_training_reaches_only_the_prior(epochs: int = 30, data_dir: "Path | None" = None) -> dict:
    if data_dir is not None:
        banner("TEST 2 — empirical: train the real CalyxGNN on the ORIGINAL dataset")
        train_g, test_g = _load_real(data_dir)
        print(f"  data: {data_dir}")
    else:
        banner("TEST 2 — empirical: train the real CalyxGNN on real GraphBuilder output")
        gb = GraphBuilder()
        findings = synth_findings(N_SAMPLES, EXPLOIT_RATE, seed=0)
        graphs = [gb.build_graph(f) for f in findings]
        rng0 = random.Random(42)
        rng0.shuffle(graphs)
        n_train = int(0.6 * len(graphs))
        n_val = int(0.2 * len(graphs))
        train_g = graphs[:n_train]
        test_g = graphs[n_train + n_val:]

    rng = random.Random(42)

    n_ex = sum(g["label"] for g in test_g)
    base_rate = n_ex / len(test_g)
    print(f"  train={len(train_g)}  test={len(test_g)}  test exploit base rate={base_rate:.4f}")

    device = "cpu"
    model = CalyxGNN(node_feature_dim=16, hidden_dim=64, dropout=0.3).to(device)
    opt = torch.optim.Adam(model.parameters(), lr=1e-3)

    # Reproduce models/gnn/train.py:142-146 exactly, including its inverted
    # weighting. That file computes
    #     weight_benign  = total / (2 * n_benign)
    #     weight_exploit = total / (2 * n_exploit)
    #     pos_weight     = weight_benign / weight_exploit   ==   n_exploit / n_benign
    # On an exploit-majority set this UPWEIGHTS the majority positive class,
    # which is backwards. models/gnn/bytecode_train.py:33-36 records this same
    # formula being identified as broken and fixed there; train.py was never
    # updated. Combined with label-independent features it drives the model
    # straight to the always-predict-exploit corner.
    n_benign = sum(1 for g in train_g if g["label"] == 0)
    n_exploit = sum(1 for g in train_g if g["label"] == 1)
    total = n_benign + n_exploit
    weight_benign = total / (2 * n_benign)
    weight_exploit = total / (2 * n_exploit)
    pos_weight = torch.tensor([weight_benign / weight_exploit])
    crit = nn.BCEWithLogitsLoss(pos_weight=pos_weight)

    batch_size = 32
    print(f"  training {epochs} epochs on CPU (pos_weight={pos_weight.item():.3f})...")
    for ep in range(epochs):
        model.train()
        rng.shuffle(train_g)
        for i in range(0, len(train_g), batch_size):
            chunk = train_g[i:i + batch_size]
            nf, ei, b, y = collate(chunk)
            opt.zero_grad()
            logits = model(nf, ei, b)
            loss = crit(logits, y)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()

    model.eval()
    with torch.no_grad():
        all_logits, all_labels = [], []
        for i in range(0, len(test_g), batch_size):
            chunk = test_g[i:i + batch_size]
            nf, ei, b, y = collate(chunk)
            all_logits.append(model(nf, ei, b))
            all_labels.append(y)
        logits = torch.cat(all_logits)
        labels = torch.cat(all_labels)
        preds = (torch.sigmoid(logits) >= 0.5).float()

    trained = metrics(preds, labels)
    constant = metrics(torch.ones_like(labels), labels)
    frac_positive = preds.mean().item()

    print()
    print(f"  {'':<22}{'F1':>8}{'Recall':>10}{'Precision':>12}{'Accuracy':>11}")
    print(f"  {'trained model':<22}{trained['f1']:>8.3f}{trained['recall']:>10.3f}"
          f"{trained['precision']:>12.3f}{trained['accuracy']:>11.3f}")
    print(f"  {'always-predict-1':<22}{constant['f1']:>8.3f}{constant['recall']:>10.3f}"
          f"{constant['precision']:>12.3f}{constant['accuracy']:>11.3f}")
    print(f"  {'README claim':<22}{0.859:>8.3f}{1.000:>10.3f}{0.752:>12.3f}{0.752:>11.3f}")
    print()
    print(f"  fraction of test samples the trained model flags as exploit: {frac_positive:.3f}")
    if frac_positive > 0.99:
        print("  -> the model has collapsed to the constant predictor, reproducing")
        print("     the reported Recall=1.000 exactly.")

    return {"trained": trained, "constant": constant, "frac_positive": frac_positive}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-training", action="store_true",
                    help="run only the static independence proof")
    ap.add_argument("--epochs", type=int, default=30)
    ap.add_argument("--data", default=None,
                    help="original processed split dir; reproduces the historical run exactly")
    args = ap.parse_args()

    independent = test_input_label_independence()
    describe_feature_construction()

    result = None
    if not args.skip_training:
        result = test_training_reaches_only_the_prior(
            epochs=args.epochs,
            data_dir=Path(args.data) if args.data else None,
        )

    banner("VERDICT")
    if independent:
        print("  The source-code GNN's input graphs are generated from a hash of the")
        print("  report_id. They contain no information about the finding they are")
        print("  supposed to represent. The reported F1=0.859 / Recall=1.000 /")
        print("  Precision=0.752 / Accuracy=0.752 is the always-predict-exploit")
        print("  baseline on a test split with a 0.752 positive rate, to three")
        print("  decimal places.")
        print()
        print("  The figure does not measure vulnerability detection. It measures the")
        print("  class balance of the dataset.")
        if result:
            gap = result["trained"]["f1"] - result["constant"]["f1"]
            print()
            print(f"  Empirical check: trained F1 minus constant-baseline F1 = {gap:+.4f}.")
            print("  Training cannot beat the prior on label-independent features; it can")
            print("  only match it (by collapsing) or fall below it (by thrashing).")
        print()
        print("  Action: the claim must be withdrawn from README.md and ARCHITECTURE.md,")
        print("  not merely caveated.")
        return 0

    print("  Independence did not hold — re-examine before acting on this audit.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
