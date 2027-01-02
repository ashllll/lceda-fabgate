"""Offline end-to-end verification of all 3 bundled competition test cases."""

from __future__ import annotations

from pathlib import Path

from lceda_fabgate.pipeline import run_audit, run_autofix_pipeline
from lceda_fabgate.wal_parser import compute_path_sha256

CASES_DIR = Path(__file__).resolve().parent.parent / "cases"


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
        firmware_path=c2 / "firmware.yaml",
        probe_eda=False,
        allow_pcb_auto_nets=True,
    )
    # Source untouched
    assert compute_path_sha256(c2 / "project") == src_sha
    # Before had SCH-LB-11 + CAM-02 (shared DNP R10) + CAM-04 (NON_CONNECT + order) + CAM-06 (L4 mirror) + 22 THT/pogo CPL rows = 27 P0s!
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
    assert before.total_p0_findings == 23
    assert after.total_p0_findings == 8
    assert after.autofix is not None
    assert after.autofix.fixed_p0_delta == 15
    # Fake PDF, Z-axis H=8.5mm open circuit (MECH-01), $2N101, U2 EP,CAM-05, and stackup MUST remain blocked!
    assert after.release_verdict == "RELEASE_BLOCKED"
    remaining_rules = {f.rule_id for g in after.gates for f in g.findings}
    assert {"DOC-01", "MECH-01", "SCH-NET-01", "CAM-03", "CAM-05", "CAM-08"}.issubset(remaining_rules)

    # Full README flow with firmware_bad.yaml: 27 -> 12 (delta = 15) and firmware alignment P0s remain blocked!
    before_fw, after_fw = run_autofix_pipeline(
        c3 / "project",
        out_dir=tmp_path / "case3_fixed_fw",
        datasheets_dir=c3 / "datasheets",
        checklist_path=c3 / "fabgate-checklist.json",
        stage3_config_path=c3 / "stage3-signoff.json",
        gerber_dir=c3 / "gerber",
        cpl_path=c3 / "cpl_raw.csv",
        firmware_path=c3 / "firmware_bad.yaml",
        deviations_path=c3 / "deviations.json",
        probe_eda=False,
    )
    assert before_fw.total_p0_findings == 27
    assert after_fw.total_p0_findings == 12
    assert after_fw.autofix is not None
    assert after_fw.autofix.fixed_p0_delta == 15
    assert after_fw.release_verdict == "RELEASE_BLOCKED"
    fw_remaining = {f.rule_id for g in after_fw.gates for f in g.findings}
    assert {"FW-USB-PIN-01", "FW-I2C-ADDR-01", "FW-PIN-01"}.issubset(fw_remaining)
