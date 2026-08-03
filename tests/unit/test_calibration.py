"""
Tests for out-of-distribution calibration of the bytecode GNN.

Covers the 2026-08-02 changes:
  - the analyzer defaults to the leakage-controlled checkpoint
  - raw scores are Platt-scaled before being surfaced
  - risk bands derive from the measured operating point, not round numbers
  - everything degrades to the raw scale when the artifact is missing
"""

import json
import math

import pytest

from detectors.gnn_analyzer.bytecode_analyzer import (
    DEFAULT_CALIBRATION,
    DEFAULT_CHECKPOINT,
    BytecodeGNNAnalyzer,
)


@pytest.fixture(scope="module")
def analyzer():
    return BytecodeGNNAnalyzer()


@pytest.fixture(scope="module")
def uncalibrated():
    return BytecodeGNNAnalyzer(calibration_path=None)


# ── checkpoint selection ──────────────────────────────────────────────────────

def test_default_checkpoint_is_the_leakage_controlled_one():
    """The random-split checkpoint (F1=0.878) is inflated; grouped is production."""
    assert DEFAULT_CHECKPOINT.name == "bytecode_model_grouped.pt"


def test_default_checkpoint_exists_and_loads(analyzer):
    assert DEFAULT_CHECKPOINT.exists()
    assert analyzer._available is True


# ── calibration artifact ──────────────────────────────────────────────────────

def test_calibration_artifact_is_well_formed():
    assert DEFAULT_CALIBRATION.exists(), "run scripts/calibrate_threshold.py --write-artifact"
    cal = json.loads(DEFAULT_CALIBRATION.read_text())
    assert set(cal["platt"]) == {"a", "b"}
    assert 0.0 < cal["threshold_raw"] < 1.0
    assert cal["n_positive"] > 0 and cal["n_negative"] > 0
    # LOO figures are the honest ones and must be present.
    assert {"recall", "fp_rate"} <= set(cal["loo_cv"])


def test_loo_estimate_is_not_better_than_in_sample(analyzer):
    """Cross-validated performance should not exceed the figure that selected it.

    If it does, the selection procedure is not what we think it is.
    """
    cal = analyzer.calibration
    assert cal["loo_cv"]["recall"] <= cal["in_sample"]["recall"] + 1e-9


# ── the mapping itself ────────────────────────────────────────────────────────

def test_calibration_is_monotone(analyzer):
    xs = [i / 100 for i in range(1, 100)]
    ps = [analyzer._calibrate(x) for x in xs]
    assert all(b >= a for a, b in zip(ps, ps[1:]))


def test_calibration_stays_in_unit_interval(analyzer):
    for raw in (0.0, 1e-9, 0.5, 1.0 - 1e-9, 1.0):
        p = analyzer._calibrate(raw)
        assert 0.0 <= p <= 1.0
        assert not math.isnan(p)


def test_calibration_pulls_down_the_infrastructure_mean(analyzer):
    """Mean raw score on legitimate infrastructure was 0.662 — above the old 0.5 cut.

    After calibration it must fall below the HIGH band, or the fix did nothing.
    """
    assert analyzer._calibrate(0.662) < analyzer._high_cut


def test_identity_when_no_artifact(uncalibrated):
    assert uncalibrated._platt is None
    for raw in (0.1, 0.5, 0.9):
        assert uncalibrated._calibrate(raw) == raw


# ── risk bands ────────────────────────────────────────────────────────────────

def test_high_band_starts_at_the_measured_operating_point(analyzer):
    """HIGH must begin exactly at the calibrated Youden threshold, not at 0.5."""
    thr_raw = analyzer.calibration["threshold_raw"]
    assert analyzer._high_cut == pytest.approx(analyzer._calibrate(thr_raw))
    assert analyzer._risk_level(analyzer._calibrate(thr_raw)) == "HIGH"


def test_just_below_the_operating_point_is_not_high(analyzer):
    thr_raw = analyzer.calibration["threshold_raw"]
    assert analyzer._risk_level(analyzer._calibrate(thr_raw) - 1e-6) != "HIGH"


def test_old_default_threshold_no_longer_reads_high(analyzer):
    """Raw 0.5 used to trigger a warning. It must not any more."""
    assert analyzer._risk_level(analyzer._calibrate(0.5)) != "HIGH"


def test_bands_are_ordered(analyzer):
    assert analyzer._medium_cut < analyzer._high_cut


def test_fallback_bands_when_no_artifact(uncalibrated):
    assert (uncalibrated._high_cut, uncalibrated._medium_cut) == (0.5, 0.25)


# ── analyze() contract ────────────────────────────────────────────────────────

MINIMAL_RUNTIME = "0x6080604052348015600f57600080fd5b50600080fdfea264697066735822"


def test_analyze_exposes_both_probabilities(analyzer):
    r = analyzer.analyze(MINIMAL_RUNTIME)
    assert {"exploit_probability", "exploit_probability_raw", "risk_level",
            "available", "calibrated"} <= set(r)
    assert r["calibrated"] is True
    assert 0.0 <= r["exploit_probability"] <= 1.0
    assert 0.0 <= r["exploit_probability_raw"] <= 1.0


def test_calibrated_probability_is_consistent_with_raw(analyzer):
    r = analyzer.analyze(MINIMAL_RUNTIME)
    expected = analyzer._calibrate(r["exploit_probability_raw"])
    assert r["exploit_probability"] == pytest.approx(expected, abs=1e-4)


def test_risk_level_matches_the_calibrated_score(analyzer):
    r = analyzer.analyze(MINIMAL_RUNTIME)
    assert r["risk_level"] == analyzer._risk_level(r["exploit_probability"])
