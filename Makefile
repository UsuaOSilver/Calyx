# Calyx — reproducible checks
#
# Every target here runs from a clean checkout with no API keys and no GPU.
# The claims in docs/RESULTS.md should be checkable, not taken on trust.
#
#   make audit        reproduce the leakage finding from committed provenance
#   make audit-gnn    reproduce the withdrawn source-code GNN result
#   make calibrate    recompute the out-of-distribution operating point
#   make seeds        re-run the multi-seed variance study (slow, ~35 min)
#   make test         run the test suites
#   make verify       audit + audit-gnn + test

PY ?= ./venv/bin/python
PIP ?= ./venv/bin/pip

PROVENANCE := data/provenance/bytecode_merged.jsonl
DATASET    := data/datasets/bytecode_merged
CKPT       := models/checkpoints/bytecode_model_grouped.pt

.PHONY: help audit audit-gnn calibrate seeds test test-leakaudit provenance verify install

help:
	@grep -E '^#   make' Makefile | sed 's/^#   //'

install:
	$(PIP) install -q -r requirements.txt
	$(PIP) install -q -e packages/leakaudit

# ── the leakage finding ───────────────────────────────────────────────────────
# Runs against the committed provenance manifest, not the 363 MB of graphs, so
# it works on a fresh clone. Exits non-zero when the split leaks.
audit: $(PROVENANCE)
	@echo "== incident-level leakage audit =========================="
	@echo "Grouping applies to the exploit class only: the benign records'"
	@echo "'incident' field is a source bucket, not an event. See --stratify."
	@echo
	-$(PY) -m leakaudit.cli audit $(PROVENANCE) \
		--group incident --id address --stratify label --show 10
	@echo
	@echo "== corrected split ======================================="
	@$(PY) -m leakaudit.cli split $(PROVENANCE) \
		--out /tmp/calyx_clean_split --group incident --id address \
		--stratify label --seed 42 >/dev/null && \
		echo "corrected split verified clean" || \
		(echo "CORRECTED SPLIT FAILED ITS OWN INVARIANT" && exit 1)

$(PROVENANCE):
	@test -d $(DATASET) || (echo "Need $(DATASET) to regenerate $(PROVENANCE)." && \
		echo "The manifest is committed; you should not normally need this." && exit 1)
	$(PY) scripts/export_provenance.py --src $(DATASET) --out $(PROVENANCE)

provenance:
	$(PY) scripts/export_provenance.py --src $(DATASET) --out $(PROVENANCE)

# ── the withdrawn source-code GNN result ──────────────────────────────────────
# Test 1 is a static proof and needs no data. Test 2 trains the real model.
audit-gnn:
	PYTHONPATH=. $(PY) scripts/audit_source_gnn.py

audit-gnn-fast:
	PYTHONPATH=. $(PY) scripts/audit_source_gnn.py --skip-training

# ── out-of-distribution calibration ───────────────────────────────────────────
calibrate:
	@test -f $(CKPT) || (echo "missing $(CKPT)" && exit 1)
	PYTHONPATH=. $(PY) scripts/calibrate_threshold.py

calibrate-write:
	PYTHONPATH=. $(PY) scripts/calibrate_threshold.py --write-artifact

# ── seed variance (slow) ──────────────────────────────────────────────────────
seeds:
	PYTHONPATH=. $(PY) scripts/multi_seed_eval.py --seeds 10 --epochs 40 \
		--patience 10 --out results/multi_seed_available_data.json

# ── tests ─────────────────────────────────────────────────────────────────────
test:
	PYTHONPATH=. $(PY) -m pytest tests/ detectors/calldata_verifier/tests/ -q

test-leakaudit:
	cd packages/leakaudit && ../../$(PY) -m pytest tests/ -q

verify: audit audit-gnn-fast test test-leakaudit
	@echo
	@echo "All reproducible checks completed."
