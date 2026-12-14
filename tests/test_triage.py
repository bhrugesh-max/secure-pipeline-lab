import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

import triage_summary as t  # noqa: E402

FIX = Path(__file__).parent / "fixtures"


def test_demo_results_block_and_dedupe(tmp_path):
    summary = tmp_path / "summary.md"
    rc = t.main(["--sarif-dir", str(FIX), "--fail-on", "HIGH", "--summary", str(summary)])
    text = summary.read_text()
    assert rc == 1
    assert "4 unique findings (5 raw" in text  # Gitleaks + Trivy secret on one line merged
    assert "Rotate it first" in text
    assert "CVE-2099-0001" in text.split("non-blocking")[1]  # MEDIUM does not block


def test_threshold_critical_only(tmp_path):
    rc = t.main(["--sarif-dir", str(FIX), "--fail-on", "CRITICAL"])
    assert rc == 1


def test_missing_results_is_an_error(tmp_path):
    assert t.main(["--sarif-dir", str(tmp_path)]) == 2
