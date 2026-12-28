"""End-to-end tests for isolated-copy autofix, pipeline orchestration, reporting, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from lceda_fabgate.cli import main as cli_main
from lceda_fabgate.pipeline import run_audit, run_autofix_pipeline
from lceda_fabgate.reporting import render_markdown_report, write_reports
from lceda_fabgate.safe_autofix import apply_safe_autofix
from lceda_fabgate.wal_parser import compute_path_sha256

CASE3_DIR = Path(__file__).resolve().parent.parent / "cases" / "case3_defect_injection"


def test_autofix_refuses_to_write_inside_source_directory() -> None:
    src = CASE3_DIR / "project"
    with pytest.raises(ValueError, match="Refusing to write autofix output"):
        apply_safe_autofix(src, out_dir=src)
    with pytest.raises(ValueError, match="Refusing to write autofix output"):
        apply_safe_autofix(src, out_dir=src / "nested_out")


def test_case3_end_to_end_autofix_preserves_source_and_reduces_p0(tmp_path: Path) -> None:
    src = CASE3_DIR / "project"
    src_sha_before = compute_path_sha256(src)
    out_dir = tmp_path / "case3_run"

    before, after = run_autofix_pipeline(
        src,
        out_dir=out_dir,
        datasheets_dir=CASE3_DIR / "datasheets",
        checklist_path=CASE3_DIR / "fabgate-checklist.json",
        gerber_dir=CASE3_DIR / "gerber",
        cpl_path=CASE3_DIR / "cpl_raw.csv",
        deviations_path=CASE3_DIR / "deviations.json",
        probe_eda=False,
    )

    # Hard safety invariant: source project is 100% untouched byte-for-byte
    assert compute_path_sha256(src) == src_sha_before
    assert after.autofix is not None
    assert after.autofix.source_sha256 == src_sha_before
    assert after.autofix.copy_before_sha256 == src_sha_before
    assert after.autofix.copy_after_sha256 != src_sha_before

    # Whitelist fixes must eliminate SCH-LB-11, WAL CAM-02, CAM-04, CAM-06, CAM-07, and SMT-02
    fix_ids = {a.fix_id for a in after.autofix.actions}
    assert {
        "FIX-BOM-VALUE",
        "FIX-PASTE-SENTINEL",
        "FIX-POUR-CONNECT",
        "FIX-SILK-MIRROR",
        "FIX-ZOMBIE-PAD",
        "FIX-SMT-CPL",
    }.issubset(fix_ids)

    # Quantitative P0 reduction verified
    assert after.autofix.fixed_p0_delta >= 9
    assert after.total_p0_findings < before.total_p0_findings

    # Non-whitelist issues (fake PDF, $2N101, EP segmentation, Gerber pre-export hits, stackup)
    # MUST remain honestly reported — never fake-zeroed!
    assert after.release_allowed is False
    assert after.total_deviations == 1

    # Write & verify JSON + Markdown reports
    json_path, md_path = write_reports(after, out_dir, before_report=before)
    assert json_path.is_file()
    assert md_path.is_file()
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["autofix"]["fixed_p0_delta"] == after.autofix.fixed_p0_delta
    md = render_markdown_report(after, before_report=before)
    assert "Isolated-Copy Auto-Fix Before / After Comparison" in md
    assert "Documented Physical Deviations" in md
    assert "Explicit Unverified Boundaries" in md


def test_cli_subcommands_smoke(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Ensure argparse help renders without percent-format errors
    with pytest.raises(SystemExit) as exc_info:
        cli_main(["--help"])
    assert exc_info.value.code == 0
    assert "check-docs" in capsys.readouterr().out

    rc_inspect = cli_main(["inspect", str(CASE3_DIR / "project")])
    assert rc_inspect == 0
    out_inspect = json.loads(capsys.readouterr().out)
    assert out_inspect["summary"]["tombstones_dropped"] == 2

    out_dir = tmp_path / "cli_autofix"
    rc_fix = cli_main(
        [
            "autofix",
            str(CASE3_DIR / "project"),
            "--out",
            str(out_dir),
            "--cpl",
            str(CASE3_DIR / "cpl_raw.csv"),
            "--no-probe",
        ]
    )
    # Still returns 1 because non-whitelist defects ($2N101, U2 EP, stackup) remain honestly blocked
    assert rc_fix == 1
    out_fix = json.loads(capsys.readouterr().out)
    assert out_fix["autofix"]["fixed_p0_delta"] >= 9
    assert Path(out_fix["report_files"]["markdown"]).is_file()
    assert (out_dir / "CPL_SMT_ONLY.csv").is_file()
