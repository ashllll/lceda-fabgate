"""Unit tests for Gate 2 (Schematic), Gate 4A (CAM DFM), and Gate 4B (Pure-SMT CPL)."""

from __future__ import annotations

from pathlib import Path

from lceda_fabgate.cam_dfm_gate import run_cam_dfm_gate
from lceda_fabgate.sch_gate import run_schematic_gate
from lceda_fabgate.smt_filter import filter_cpl_to_smt_only
from lceda_fabgate.wal_parser import load_project

CASE3_DIR = Path(__file__).resolve().parent.parent / "cases" / "case3_defect_injection"


def test_case3_schematic_gate_catches_unnamed_net_bom_split_and_overlap() -> None:
    snap = load_project(CASE3_DIR / "project")
    gate = run_schematic_gate(snap)
    assert gate.status == "FAIL"

    rule_ids = {f.rule_id for f in gate.findings}
    assert "SCH-NET-01" in rule_ids  # $2N101
    assert "SCH-LB-11" in rule_ids  # C25804 has "10k" vs "10k 1%"
    assert gate.metrics["unnamed_net_count"] == 1
    assert gate.metrics["bom_split_count"] == 1
    # Overlapping TEXT labels go into non-blocking observations
    assert any(o.rule_id == "SCH-COL-01" for o in gate.observations)


def test_case3_cam_dfm_gate_catches_all_pcb_and_gerber_pitfalls() -> None:
    snap = load_project(CASE3_DIR / "project")
    gate = run_cam_dfm_gate(snapshot=snap, gerber_dir=CASE3_DIR / "gerber")
    assert gate.status == "FAIL"

    rule_ids = {f.rule_id for f in gate.findings}
    # CAM-02: pogo/DNP paste (WAL + Gerber .GTP), CAM-03: U2 large EP, CAM-04: pour connect/priority,
    # CAM-05: via inside .GTS mask, CAM-06: L4 mirror=true, CAM-07: zombie NONE pad, CAM-08: stackup asymmetry
    expected = {"CAM-02", "CAM-03", "CAM-04", "CAM-05", "CAM-06", "CAM-07", "CAM-08"}
    assert expected.issubset(rule_ids), f"Missing CAM rules: {expected - rule_ids}"
    assert gate.metrics["via_drill_in_solder_mask_count"] == 1
    assert gate.metrics["gerber_tht_paste_hits"] == 1
    assert gate.metrics["zombie_pads"] == 1
    assert gate.metrics["bottom_silk_mirror_violations"] == 1


def test_case3_smt_cpl_filter_excludes_low_temp_tht_pogo_and_dnp(tmp_path: Path) -> None:
    snap = load_project(CASE3_DIR / "project")

    # 1. Read-only audit of raw CPL must FAIL with 3 offending parts (PG1, JX1, C99)
    raw_res, audit_gate = filter_cpl_to_smt_only(
        CASE3_DIR / "cpl_raw.csv",
        snapshot=snap,
        output_csv=None,
    )
    assert audit_gate.status == "FAIL"
    assert sorted(e.designator for e in raw_res.excluded_rows) == ["C99", "JX1", "PG1"]
    assert len(raw_res.smt_only_rows) == 5

    # 2. Generating purified CPL_SMT_ONLY.csv must keep only the 5 active SMD parts and pass
    out_csv = tmp_path / "CPL_SMT_ONLY.csv"
    purified_res, clean_gate = filter_cpl_to_smt_only(
        CASE3_DIR / "cpl_raw.csv",
        snapshot=snap,
        output_csv=out_csv,
    )
    assert clean_gate.status == "PASS"
    assert out_csv.is_file()
    assert len(purified_res.smt_only_rows) == 5

    # 3. Re-auditing the generated CPL_SMT_ONLY.csv must PASS with 0 findings
    _, reaudit_gate = filter_cpl_to_smt_only(out_csv, snapshot=snap, output_csv=None)
    assert reaudit_gate.status == "PASS"
    assert reaudit_gate.blocking_failure_count == 0
