#!/usr/bin/env python3
"""
scripts/calibrate_threshold.py

Calibrate the bytecode GNN's output probability for out-of-distribution input,
and pick a shipping threshold honestly.

The problem
-----------
`scripts/eval_ood.py` measures the grouped checkpoint on genuinely unseen
DeFiHackLabs incidents and finds, at the default 0.5 threshold:

    recall on attacker contracts     85.7%   (18/21)
    false positives on infrastructure 70.8%   (34/48)

Mean score on legitimate infrastructure is 0.662. The model is not merely
imprecise out of distribution, it is *miscalibrated*: the number it emits is not
a probability of anything on this input, so 0.5 is not a meaningful cut point.
The MetaMask Snap renders a risk badge off a blend that includes this raw score,
so users would see a warning on most ordinary transactions.

The trap this script avoids
---------------------------
There are only 69 scoreable points (21 attacker, 48 infrastructure). Fitting a
calibration on those 69 and then reporting how well it does on those same 69 is
in-sample optimism — the same error as the leakage that this project exists to
document, in a smaller and more tempting form. Selecting a threshold by sweeping
for the best Youden J and then quoting that J is the identical mistake.

So every number this script *reports* is leave-one-out cross-validated:

  * Calibration quality — for each point, fit Platt scaling on the other 68 and
    score the held-out one. Brier and log-loss are then out-of-sample.
  * Threshold choice — nested LOO. For each held-out point, select the threshold
    by Youden J on the other 68, then apply it to the held-out point. This
    estimates "how well does *the procedure* of picking a threshold this way
    generalise", which is the question that matters, rather than "how well does
    this particular threshold do on the data that chose it".

The in-sample figures are printed alongside, explicitly labelled, so the size of
the optimism is visible rather than hidden.

Platt scaling (a 2-parameter logistic on the logit) is used rather than isotonic
regression: at n=69 isotonic would interpolate the noise.

Usage:
    PYTHONPATH=. python scripts/calibrate_threshold.py
    PYTHONPATH=. python scripts/calibrate_threshold.py --write-artifact
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from models.gnn.model import CalyxGNN  # noqa: E402

DEFAULT_CKPT = ROOT / "models" / "checkpoints" / "bytecode_model_grouped.pt"
DEFAULT_DATA = ROOT / "data" / "datasets" / "ood" / "ood.jsonl"
DEFAULT_ROLES = ROOT / "data" / "collectors" / "ood_roles.csv"
ARTIFACT = ROOT / "models" / "checkpoints" / "ood_calibration.json"

POSITIVE_ROLES = {"attacker", "attacker_eoa"}
NEGATIVE_ROLES = {"infrastructure"}

EPS = 1e-6


# ── scoring ───────────────────────────────────────────────────────────────────

def load_model(ckpt_path: Path) -> CalyxGNN:
    ck = torch.load(ckpt_path, map_location="cpu", weights_only=False)
    cfg = ck.get("config", {"hidden_dim": 64, "dropout": 0.3})
    sd = ck["model_state_dict"]
    in_dim = next(v.shape[1] for v in sd.values() if v.ndim == 2)
    model = CalyxGNN(node_feature_dim=in_dim, hidden_dim=cfg["hidden_dim"], dropout=cfg["dropout"])
    model.load_state_dict(sd)
    model.eval()
    return model


def score_graph(model: CalyxGNN, g: dict) -> float:
    nodes = g.get("nodes") or []
    if not nodes:
        return 0.0
    x = torch.tensor([n["features"] for n in nodes], dtype=torch.float32)
    ei = g.get("edge_index") or []
    edge_index = (torch.tensor(ei, dtype=torch.long).t().contiguous()
                  if ei else torch.zeros((2, 0), dtype=torch.long))
    batch = torch.zeros(x.size(0), dtype=torch.long)
    with torch.no_grad():
        return torch.sigmoid(model(x, edge_index, batch)).item()


def collect(model, data_path: Path, roles_path: Path):
    role_of = {r["address"].lower(): r["role"] for r in csv.DictReader(open(roles_path))}
    scores, labels, meta = [], [], []
    with open(data_path) as fh:
        for line in fh:
            if not line.strip():
                continue
            g = json.loads(line)
            m = g.get("metadata") or {}
            addr = (m.get("address") or "").lower()
            role = role_of.get(addr, "unknown")
            if role in POSITIVE_ROLES:
                y = 1
            elif role in NEGATIVE_ROLES:
                y = 0
            else:
                continue
            scores.append(score_graph(model, g))
            labels.append(y)
            meta.append({"address": addr, "incident": m.get("incident"), "role": role})
    return np.array(scores), np.array(labels), meta


# ── metrics ───────────────────────────────────────────────────────────────────

def confusion(pred, y):
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    return tp, fp, tn, fn


def rates(pred, y):
    tp, fp, tn, fn = confusion(pred, y)
    recall = tp / max(tp + fn, 1)
    fpr = fp / max(fp + tn, 1)
    return recall, fpr


def auc(scores, y):
    pos = scores[y == 1]
    neg = scores[y == 0]
    if len(pos) == 0 or len(neg) == 0:
        return float("nan")
    wins = (pos[:, None] > neg[None, :]).sum() + 0.5 * (pos[:, None] == neg[None, :]).sum()
    return float(wins) / (len(pos) * len(neg))


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - m) / d, (c + m) / d)


# ── Platt scaling ─────────────────────────────────────────────────────────────

def logit(p):
    p = np.clip(p, EPS, 1 - EPS)
    return np.log(p / (1 - p))


def platt_fit(scores, y, iters=500, lr=0.1):
    """Fit sigmoid(a * logit(p) + b) by gradient descent on log-loss."""
    z = logit(scores)
    a, b = 1.0, 0.0
    n = len(z)
    for _ in range(iters):
        q = 1.0 / (1.0 + np.exp(-(a * z + b)))
        ga = float(((q - y) * z).sum() / n)
        gb = float((q - y).sum() / n)
        a -= lr * ga
        b -= lr * gb
    return a, b


def platt_apply(scores, a, b):
    return 1.0 / (1.0 + np.exp(-(a * logit(scores) + b)))


def brier(p, y):
    return float(((p - y) ** 2).mean())


def logloss(p, y):
    p = np.clip(p, EPS, 1 - EPS)
    return float(-(y * np.log(p) + (1 - y) * np.log(1 - p)).mean())


# ── threshold selection ───────────────────────────────────────────────────────

def best_youden(scores, y):
    """Threshold maximising recall - FPR. Ties broken toward the lower FPR."""
    best = (None, -2.0, 0.0, 1.0)
    for t in np.unique(np.concatenate([scores, [0.0, 1.0]])):
        rec, fpr = rates((scores >= t).astype(int), y)
        j = rec - fpr
        if j > best[1] + 1e-12:
            best = (float(t), j, rec, fpr)
    return best[0]


def banner(t):
    print()
    print("=" * 74)
    print(t)
    print("=" * 74)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--checkpoint", default=str(DEFAULT_CKPT))
    ap.add_argument("--data", default=str(DEFAULT_DATA))
    ap.add_argument("--roles", default=str(DEFAULT_ROLES))
    ap.add_argument("--write-artifact", action="store_true",
                    help=f"write the fitted calibration to {ARTIFACT}")
    args = ap.parse_args()

    model = load_model(Path(args.checkpoint))
    scores, y, meta = collect(model, Path(args.data), Path(args.roles))
    n_pos, n_neg = int((y == 1).sum()), int((y == 0).sum())

    banner("DATA")
    print(f"  checkpoint     : {args.checkpoint}")
    print(f"  scoreable      : {len(y)} contracts — {n_pos} attacker, {n_neg} infrastructure")
    print(f"  AUC            : {auc(scores, y):.3f}")
    print(f"  mean score     : attacker {scores[y==1].mean():.3f} | infrastructure {scores[y==0].mean():.3f}")

    # ── raw, default threshold ────────────────────────────────────────────────
    banner("RAW MODEL AT THE SHIPPING DEFAULT (threshold = 0.5)")
    rec, fpr = rates((scores >= 0.5).astype(int), y)
    tp, fp, tn, fn = confusion((scores >= 0.5).astype(int), y)
    rlo, rhi = wilson(tp, tp + fn)
    flo, fhi = wilson(fp, fp + tn)
    print(f"  recall           {tp}/{tp+fn} = {rec:6.1%}   95% CI [{rlo:.0%}, {rhi:.0%}]")
    print(f"  false-positive   {fp}/{fp+tn} = {fpr:6.1%}   95% CI [{flo:.0%}, {fhi:.0%}]")
    print("  This is the operating point the Snap ships today.")

    # ── in-sample calibration (labelled as optimistic) ────────────────────────
    a_full, b_full = platt_fit(scores, y)
    p_in = platt_apply(scores, a_full, b_full)

    banner("PLATT CALIBRATION")
    print(f"  fitted on all {len(y)} points: p' = sigmoid({a_full:.3f} * logit(p) + {b_full:.3f})")
    print()
    print(f"  {'':<26}{'Brier':>10}{'LogLoss':>10}")
    print(f"  {'uncalibrated':<26}{brier(scores, y):>10.4f}{logloss(scores, y):>10.4f}")
    print(f"  {'Platt (IN-SAMPLE)':<26}{brier(p_in, y):>10.4f}{logloss(p_in, y):>10.4f}   <- optimistic, do not quote")

    # LOO calibration quality
    p_loo = np.zeros_like(scores)
    for i in range(len(scores)):
        mask = np.ones(len(scores), dtype=bool)
        mask[i] = False
        ai, bi = platt_fit(scores[mask], y[mask])
        p_loo[i] = platt_apply(scores[i:i + 1], ai, bi)[0]
    print(f"  {'Platt (LOO-CV)':<26}{brier(p_loo, y):>10.4f}{logloss(p_loo, y):>10.4f}   <- honest")

    # ── threshold: in-sample sweep vs nested-LOO estimate ─────────────────────
    banner("THRESHOLD SELECTION")

    t_full = best_youden(scores, y)
    rec_in, fpr_in = rates((scores >= t_full).astype(int), y)
    print(f"  Best-Youden threshold on all {len(y)} points: {t_full:.6f}")
    print(f"    IN-SAMPLE recall {rec_in:.1%}, FP {fpr_in:.1%}   <- selected and scored on the same data")

    # The optimum sits exactly on a data point, so it is knife-edged: nudging it
    # past that score moves one contract, and with n_pos=21 one contract is 4.8
    # points of recall. Quote the rounded value at your peril.
    rec_r, fpr_r = rates((scores >= round(t_full, 3)).astype(int), y)
    if (rec_r, fpr_r) != (rec_in, fpr_in):
        print(f"    fragility: rounding to {round(t_full,3):.3f} gives recall {rec_r:.1%}, "
              f"FP {fpr_r:.1%} — one contract crosses the line")

    # Nested LOO: pick threshold on n-1, apply to held-out point.
    preds = np.zeros(len(scores), dtype=int)
    chosen = []
    for i in range(len(scores)):
        mask = np.ones(len(scores), dtype=bool)
        mask[i] = False
        t_i = best_youden(scores[mask], y[mask])
        chosen.append(t_i)
        preds[i] = int(scores[i] >= t_i)
    rec_cv, fpr_cv = rates(preds, y)
    tp, fp, tn, fn = confusion(preds, y)
    rlo, rhi = wilson(tp, tp + fn)
    flo, fhi = wilson(fp, fp + tn)
    print()
    print("  Nested LOO-CV estimate of the selection procedure:")
    print(f"    recall         {tp}/{tp+fn} = {rec_cv:6.1%}   95% CI [{rlo:.0%}, {rhi:.0%}]")
    print(f"    false-positive {fp}/{fp+tn} = {fpr_cv:6.1%}   95% CI [{flo:.0%}, {fhi:.0%}]")
    print(f"    threshold chosen: median {np.median(chosen):.3f}, "
          f"range [{min(chosen):.3f}, {max(chosen):.3f}]")
    print(f"    optimism from selection: recall {rec_in-rec_cv:+.1%}, FP {fpr_in-fpr_cv:+.1%}")

    # ── sweep table (in-sample; for shape only) ───────────────────────────────
    banner("THRESHOLD SWEEP (in-sample — shape only, not a performance claim)")
    print(f"  {'threshold':>10}{'recall':>10}{'FP rate':>10}{'Youden J':>11}")
    for t in sorted({0.50, 0.60, 0.70, 0.80, 0.85, 0.90, 0.95, float(t_full), 0.99}):
        rec_t, fpr_t = rates((scores >= t).astype(int), y)
        mark = "  <- Youden optimum" if abs(t - t_full) < 1e-9 else ""
        print(f"  {t:>10.4f}{rec_t:>10.1%}{fpr_t:>10.1%}{rec_t-fpr_t:>11.3f}{mark}")
    print()
    print("  Note: docs/RESULTS.md previously labelled 0.85 the 'best Youden J' point.")
    print("  It is not — J(0.85) = 0.327 against 0.440 at the true optimum above.")

    # ── verdict ───────────────────────────────────────────────────────────────
    banner("VERDICT")
    print(f"  Shipping at 0.5 flags {fpr:.0%} of legitimate infrastructure. That trains")
    print("  users to dismiss the badge, which is worse than showing nothing.")
    print()
    print(f"  Recommended operating point: raw score >= {t_full:.2f}, which the nested-LOO")
    print(f"  estimate puts at recall {rec_cv:.0%} / FP {fpr_cv:.0%} on unseen incidents of this kind.")
    print()
    print("  This is a real improvement in specificity and a real loss in sensitivity.")
    print("  It is not a fix for the underlying weak transfer (AUC 0.719): there is no")
    print("  operating point on this data that is both sensitive and specific. The")
    print(f"  honest claim is a usable badge, not a good detector. n={len(y)} — the")
    print("  intervals are wide and the threshold should be refit as more incidents")
    print("  become scoreable.")

    if args.write_artifact:
        ARTIFACT.write_text(json.dumps({
            "generated": "2026-08-02",
            "checkpoint": Path(args.checkpoint).name,
            "n_positive": n_pos,
            "n_negative": n_neg,
            "auc": round(auc(scores, y), 4),
            "platt": {"a": round(a_full, 6), "b": round(b_full, 6)},
            "threshold_raw": round(float(t_full), 4),
            "loo_cv": {
                "recall": round(rec_cv, 4),
                "fp_rate": round(fpr_cv, 4),
                "brier": round(brier(p_loo, y), 4),
                "logloss": round(logloss(p_loo, y), 4),
            },
            "in_sample": {"recall": round(rec_in, 4), "fp_rate": round(fpr_in, 4)},
            "note": ("Reported loo_cv figures are nested leave-one-out; in_sample is "
                     "shown only to expose selection optimism. Do not quote in_sample."),
        }, indent=2) + "\n")
        print(f"\n  wrote {ARTIFACT}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
