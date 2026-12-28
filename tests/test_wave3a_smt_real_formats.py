"""Wave 3A TDD specification tests at the public `filter_cpl_to_smt_only` seam."""

from __future__ import annotations

from pathlib import Path

from lceda_fabgate.smt_filter import filter_cpl_to_smt_only
from lceda_fabgate.wal_parser import ComponentMeta, ProjectSnapshot


def _write_utf16le_tsv(path: Path, lines: list[str]) -> None:
    path.write_bytes("\r\n".join(lines).encode("utf-16"))


def test_utf16le_tab_cpl_honors_smd_column_and_keeps_smd_jp_jumper(tmp_path: Path) -> None:
    cpl = tmp_path / "PickAndPlace.csv"
    _write_utf16le_tsv(
        cpl,
        [
            "Designator\tDevice\tFootprint\tMid X\tMid Y\tLayer\tRotation\tSMD\tComment\tValue",
            '"C3"\t"CL05B104"\t"C0402"\t"40.8mm"\t"20.8mm"\t"T"\t"90"\t"Yes"\t"100nF"\t"100nF"',
            '"JP1"\t"JUMPER_0603"\t"R0603"\t"12.0mm"\t"10.0mm"\t"T"\t"0"\t"Yes"\t"0R"\t"0R"',
            '"TP_BAT"\t"YZ160415119P-01"\t"SMD-1_BD1.5-D0.8"\t"25.0mm"\t"18.0mm"\t"T"\t"0"\t"No"\t"POGO"\t"YZ160415119P-01"',
            '"J_XIAO_L"\t"H5.7"\t"HDR-TH_7P"\t"10.0mm"\t"20.0mm"\t"T"\t"0"\t"No"\t"H5.7_200C"\t"1x7P"',
        ],
    )
    out_csv = tmp_path / "CPL_SMT_ONLY.csv"
    out_xlsx = tmp_path / "CPL_SMT_ONLY.xlsx"

    res, gate = filter_cpl_to_smt_only(
        cpl,
        output_csv=out_csv,
        output_xlsx=out_xlsx,
    )
    assert gate.status == "PASS"
    assert [r["Designator"] for r in res.smt_only_rows] == ["C3", "JP1"]
    assert sorted(e.designator for e in res.excluded_rows) == ["J_XIAO_L", "TP_BAT"]
    assert out_csv.is_file()
    assert out_xlsx.is_file()

    # Round-trip reading the generated .xlsx directly through the same public seam!
    res_xlsx, gate_xlsx = filter_cpl_to_smt_only(out_xlsx)
    assert gate_xlsx.status == "PASS"
    assert [r["Designator"] for r in res_xlsx.smt_only_rows] == ["C3", "JP1"]


def test_purified_cpl_fails_when_smd_count_mismatches_project_or_bom(tmp_path: Path) -> None:
    # CPL is missing R2 which exists in both BOM and ProjectSnapshot!
    cpl = tmp_path / "cpl.csv"
    _write_utf16le_tsv(
        cpl,
        [
            "Designator\tFootprint\tMid X\tMid Y\tLayer\tRotation\tSMD\tComment\tValue",
            "R1\tR0603\t10mm\t10mm\tT\t0\tYes\t10k\t10k",
        ],
    )
    bom = tmp_path / "bom.csv"
    _write_utf16le_tsv(
        bom,
        [
            "No.\tQuantity\tComment\tDesignator\tFootprint\tValue\tManufacturer Part\tSupplier Part",
            "1\t2\t10k\tR1,R2\tR0603\t10k\t0603WAF1002T5E\tC25804",
        ],
    )
    snap = ProjectSnapshot(
        project_name="Demo",
        root_path=str(tmp_path),
        input_sha256="0" * 64,
        sch_components=[
            ComponentMeta(record_id="1", source_file="s", domain="SCH", designator="R1", mount_type="SMD", add_into_bom=True),
            ComponentMeta(record_id="2", source_file="s", domain="SCH", designator="R2", mount_type="SMD", add_into_bom=True),
            ComponentMeta(record_id="3", source_file="s", domain="SCH", designator="LOGO1", mount_type="SMD", add_into_bom=True, add_into_pcb=False),
        ],
    )

    out_csv = tmp_path / "CPL_SMT_ONLY.csv"
    _, gate = filter_cpl_to_smt_only(cpl, snapshot=snap, bom_path=bom, output_csv=out_csv)
    assert gate.status == "FAIL"
    assert any(f.rule_id == "SMT-03" for f in gate.findings)
