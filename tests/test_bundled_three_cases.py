"""Offline end-to-end verification of all 3 bundled competition test cases."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

from lceda_fabgate.pipeline import run_audit, run_autofix_pipeline
from lceda_fabgate.wal_parser import compute_path_sha256

REPO_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = REPO_ROOT / "cases"


def test_bundled_case1_baseboard_v14_1_zero_p0_offline() -> None:
    c1 = CASES_DIR / "case1_xiao_baseboard_v14_1"
    report = run_audit(
        c1 / "project",
        datasheets_dir=c1 / "datasheets",
        checklist_path=c1 / "fabgate-checklist.json",
        stage3_config_path=c1 / "stage3-signoff.json",
        gerber_dir=c1 / "manufacturing" / "gerber.zip",
        cpl_path=c1 / "manufacturing" / "XIAO_UNIVERSAL_BASE_CPL_SMT_ONLY.csv",
        deviations_path=c1 / "deviations.json",
        probe_eda=False,
    )
    assert report.total_p0_findings == 0
    assert report.total_deviations == 1
    # Zero-trust: without live cold-reopen, verdict is OFFLINE_CLEAN_UNVERIFIED (never fake RELEASE_ALLOWED)
    assert report.release_verdict == "OFFLINE_CLEAN_UNVERIFIED"


def test_bundled_case2_pwm_fan_v5_detects_and_autofixes_all_whitelist_defects(tmp_path: Path) -> None:
    c2 = CASES_DIR / "case2_pwm_fan_v5_autofix"
    src_sha = compute_path_sha256(c2 / "project")

    before, after = run_autofix_pipeline(
        c2 / "project",
        out_dir=tmp_path / "case2_fixed",
        datasheets_dir=c2 / "datasheets",
        checklist_path=c2 / "fabgate-checklist.json",
        stage3_config_path=c2 / "stage3-signoff.json",
        cpl_path=c2 / "manufacturing" / "PickAndPlace_XIAO_ESP32S3_PWM_Fan_Controller.csv",
        probe_eda=False,
        allow_pcb_auto_nets=True,
    )
    # Source untouched
    assert compute_path_sha256(c2 / "project") == src_sha
    # Before had SCH-LB-11 + CAM-02 (shared DNP R10) + CAM-04 (NON_CONNECT + order) + CAM-06 (L4 mirror) + 23 THT CPL rows = 28 P0s!
    assert before.release_verdict == "RELEASE_BLOCKED"
    assert before.total_p0_findings == 27
    # After autofix clears all 27 P0s to 0!
    assert after.total_p0_findings == 0
    assert after.autofix is not None
    assert after.autofix.copy_before_sha256 == src_sha
    assert after.autofix.copy_after_sha256 != src_sha
    assert after.release_verdict == "OFFLINE_CLEAN_UNVERIFIED"
    assert (tmp_path / "case2_fixed" / "CPL_SMT_ONLY.csv").is_file()


def test_bundled_case3_anomaly_injection_blocks_non_whitelist_risks(tmp_path: Path) -> None:
    c3 = CASES_DIR / "case3_defect_injection"
    before, after = run_autofix_pipeline(
        c3 / "project",
        out_dir=tmp_path / "case3_fixed",
        datasheets_dir=c3 / "datasheets",
        checklist_path=c3 / "fabgate-checklist.json",
        stage3_config_path=c3 / "stage3-signoff.json",
        gerber_dir=c3 / "gerber",
        cpl_path=c3 / "cpl_raw.csv",
        deviations_path=c3 / "deviations.json",
        probe_eda=False,
    )
    assert after.autofix is not None
    assert after.autofix.fixed_p0_delta >= 9
    # Fake PDF, Z-axis H=8.5mm open circuit (MECH-01), $2N101, U2 EP, and stackup MUST remain blocked!
    assert after.release_verdict == "RELEASE_BLOCKED"
    remaining_rules = {f.rule_id for g in after.gates for f in g.findings}
    assert {"DOC-01", "MECH-01", "SCH-NET-01", "CAM-03", "CAM-08"}.issubset(remaining_rules)


def test_gitattributes_preserves_pdf_and_binary_fixtures_under_autocrlf(tmp_path: Path) -> None:
    """Regression guard: Windows core.autocrlf=true must not mutate PDF/binary fixture SHA-256s."""
    gitattributes = REPO_ROOT / ".gitattributes"
    assert gitattributes.is_file()

    # 1. Verify .gitattributes explicitly disables text EOL conversion for binary fixture types
    rules: dict[str, list[str]] = {}
    for raw_line in gitattributes.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            rules[parts[0]] = parts[1:]

    for pattern in ("*.pdf", "*.zip", "*.png", "*.xlsx", "*.epro2"):
        attrs = rules.get(pattern, [])
        assert "binary" in attrs or "-text" in attrs, (
            f"{pattern} must be marked binary or -text in .gitattributes to prevent CRLF corruption"
        )

    git_bin = shutil.which("git")
    assert git_bin is not None, "git executable required to verify core.autocrlf checkout behavior"

    # 2. Verify git check-attr resolves text=unset for bundled PDFs and binary fixtures
    sample_targets = [
        "cases/case1_xiao_baseboard_v14_1/datasheets/CSD25402Q3A.pdf",
        "cases/case2_pwm_fan_v5_autofix/datasheets/045106_3MRL.pdf",
        "cases/case3_defect_injection/datasheets/TPS54202DDCR.pdf",
        "cases/case1_xiao_baseboard_v14_1/manufacturing/gerber.zip",
        "fixture.png",
        "fixture.xlsx",
        "fixture.epro2",
    ]
    attr_out = subprocess.check_output(
        [git_bin, "check-attr", "text", "--", *sample_targets],
        cwd=REPO_ROOT,
        text=True,
        encoding="utf-8",
    )
    for line in attr_out.strip().splitlines():
        assert line.endswith(": text: unset"), f"Expected binary (-text) git attribute, got: {line}"

    # 3. Simulate a fresh Windows runner checkout (core.autocrlf=true) on an ASCII LF-only PDF
    # (no NUL bytes, which Git's heuristic would misclassify as text without .gitattributes)
    sim_repo = tmp_path / "autocrlf_sim"
    sim_repo.mkdir()
    (sim_repo / ".gitattributes").write_bytes(gitattributes.read_bytes())

    pdf_payload = b"%PDF-1.4\n% Pure-ASCII LF-only datasheet fixture\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    expected_sha = hashlib.sha256(pdf_payload).hexdigest()
    sim_pdf = sim_repo / "sample.pdf"
    sim_pdf.write_bytes(pdf_payload)

    subprocess.run([git_bin, "init", "-q", "-b", "main"], cwd=sim_repo, check=True)
    subprocess.run([git_bin, "-c", "core.autocrlf=false", "add", ".gitattributes", "sample.pdf"], cwd=sim_repo, check=True)
    subprocess.run(
        [
            git_bin,
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
            "commit",
            "-q",
            "-m",
            "fixture",
        ],
        cwd=sim_repo,
        check=True,
    )

    sim_pdf.unlink()
    subprocess.run([git_bin, "-c", "core.autocrlf=true", "checkout", "--", "sample.pdf"], cwd=sim_repo, check=True)
    assert sim_pdf.read_bytes() == pdf_payload
    assert hashlib.sha256(sim_pdf.read_bytes()).hexdigest() == expected_sha
