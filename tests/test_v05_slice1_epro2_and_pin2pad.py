"""TDD Slice 1: `.epro2` archive loader, multi-PCB ambiguity guard, and `SCH-PIN2PAD-01` parity."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from lceda_fabgate.sch_gate import run_schematic_gate
from lceda_fabgate.wal_parser import load_project


def _make_wal_line(rtype: str, rid: str, ticket: int, payload: dict | None) -> str:
    hdr = json.dumps({"type": rtype, "id": rid, "ticket": ticket}, separators=(",", ":"))
    if payload is None:
        return f"{hdr}|||"
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    return f"{hdr}||{body}|"


def _build_sch_with_symbol_and_footprint(
    *,
    sym_pins: list[str],
    fp_pads: list[str],
    designator: str = "U_SHT1",
) -> str:
    lines: list[str] = []
    # Embedded SYMBOL sub-document
    lines.append(
        json.dumps({"type": "DOCHEAD", "docType": "SYMBOL", "uuid": "sym_sht40", "ticket": 1})
        + "||"
        + json.dumps({"docType": "SYMBOL", "uuid": "sym_sht40"})
        + "|"
    )
    lines.append(_make_wal_line("META", "META", 2, {"docType": 2, "title": "SHT40-AD1B"}))
    t = 3
    for idx, pnum in enumerate(sym_pins, start=1):
        pid = f"pin_{idx}"
        lines.append(_make_wal_line("PIN", pid, t, {"x": -20, "y": idx * 10, "length": 10}))
        t += 1
        lines.append(
            _make_wal_line(
                "ATTR",
                f"attr_pnum_{idx}",
                t,
                {"parentId": pid, "key": "Pin Number", "value": pnum},
            )
        )
        t += 1
        lines.append(
            _make_wal_line(
                "ATTR",
                f"attr_ptype_{idx}",
                t,
                {"parentId": pid, "key": "Pin Type", "value": "Undefined"},
            )
        )
        t += 1

    # Embedded FOOTPRINT sub-document
    lines.append(
        json.dumps({"type": "DOCHEAD", "docType": "FOOTPRINT", "uuid": "fp_sht40", "ticket": t})
        + "||"
        + json.dumps({"docType": "FOOTPRINT", "uuid": "fp_sht40"})
        + "|"
    )
    t += 1
    lines.append(_make_wal_line("META", "META", t, {"title": "DFN-4_SHT40"}))
    t += 1
    for idx, pad_num in enumerate(fp_pads, start=1):
        lines.append(
            _make_wal_line(
                "PAD",
                f"pad_{idx}",
                t,
                {"num": pad_num, "layerId": 1, "centerX": 0, "centerY": idx * 20, "width": 12, "height": 12},
            )
        )
        t += 1

    # Main SCH_PAGE sub-document
    lines.append(
        json.dumps({"type": "DOCHEAD", "docType": "SCH_PAGE", "uuid": "page_1", "ticket": t})
        + "||"
        + json.dumps({"docType": "SCH_PAGE", "uuid": "page_1"})
        + "|"
    )
    t += 1
    lines.append(
        _make_wal_line(
            "COMPONENT",
            "comp_u1",
            t,
            {
                "x": 100,
                "y": 200,
                "rotation": 0,
                "attrs": {
                    "Designator": designator,
                    "Value": "SHT40-AD1B-R2",
                    "Manufacturer Part": "SHT40-AD1B-R2",
                    "Supplier Part": "C2909976",
                    "Symbol": "sym_sht40",
                    "Footprint": "fp_sht40",
                    "Add into BOM": "yes",
                    "Convert to PCB": "yes",
                },
            },
        )
    )
    return "\n".join(lines) + "\n"


def test_epro2_archive_reads_manifest_title_epru_and_ignores_backups(tmp_path: Path) -> None:
    """`.epro2` loader must parse manifest name, support `.epru`/`.esch2`, and skip `backup/` inside ZIP."""
    epro2 = tmp_path / "bundle.epro2"
    clean_sch = _build_sch_with_symbol_and_footprint(
        sym_pins=["1", "2", "3", "4"],
        fp_pads=["1", "2", "3", "4"],
        designator="U1",
    )
    backup_sch = _build_sch_with_symbol_and_footprint(
        sym_pins=["1", "2", "3", "4"],
        fp_pads=["1", "2", "3", "4"],
        designator="U_STALE_BACKUP",
    )
    with zipfile.ZipFile(epro2, "w") as zf:
        zf.writestr("project.eprj3", json.dumps({"name": "Archived Sensor Board v2"}))
        zf.writestr("sch/1_SENSOR.epru", clean_sch)
        zf.writestr("backup/old_1_SENSOR.esch2", backup_sch)

    snap = load_project(epro2)
    assert snap.project_name == "Archived Sensor Board v2"
    des_list = [c.designator for c in snap.sch_components]
    assert des_list == ["U1"]
    assert "U_STALE_BACKUP" not in des_list


def test_symbol_to_footprint_pin2pad_mismatch_detected(tmp_path: Path) -> None:
    """SHT4x trap: deleting center pad '5' from FOOTPRINT while leaving pin '5' on SYMBOL triggers SCH-PIN2PAD-01."""
    proj = tmp_path / "sht_mismatch"
    (proj / "sch").mkdir(parents=True)
    # Symbol has 5 pins (1..4 + center EP '5'), Footprint only has 4 pads (1..4)
    (proj / "sch" / "1_SENS.esch2").write_text(
        _build_sch_with_symbol_and_footprint(
            sym_pins=["1", "2", "3", "4", "5"],
            fp_pads=["1", "2", "3", "4"],
        ),
        encoding="utf-8",
    )

    snap = load_project(proj)
    gate = run_schematic_gate(snap)
    assert gate.status == "FAIL"
    rules = {f.rule_id for f in gate.findings if f.severity == "P0"}
    assert "SCH-PIN2PAD-01" in rules


def test_multiple_unpinned_pcb_files_blocked_with_multi_pcb_rule(tmp_path: Path) -> None:
    """Multiple `.epcb2` files in one project must trigger `SCH-MULTI-PCB-01` instead of silently merging."""
    proj = tmp_path / "multi_pcb"
    (proj / "sch").mkdir(parents=True)
    (proj / "pcb").mkdir(parents=True)
    (proj / "sch" / "1_MAIN.esch2").write_text(
        _build_sch_with_symbol_and_footprint(sym_pins=["1", "2"], fp_pads=["1", "2"], designator="R1"),
        encoding="utf-8",
    )
    pcb_text = (
        json.dumps({"type": "DOCHEAD", "docType": "PCB", "uuid": "pcb_a", "ticket": 1})
        + "||"
        + json.dumps({"docType": "PCB", "uuid": "pcb_a"})
        + "|\n"
        + _make_wal_line("COMPONENT", "c1", 2, {"x": 0, "y": 0, "layerId": 1, "attrs": {"Designator": "R1"}})
        + "\n"
    )
    (proj / "pcb" / "PCB1.epcb2").write_text(pcb_text, encoding="utf-8")
    (proj / "pcb" / "PCB2_OLD.epcb2").write_text(pcb_text, encoding="utf-8")

    snap = load_project(proj)
    gate = run_schematic_gate(snap)
    assert gate.status == "FAIL"
    assert any(f.rule_id == "SCH-MULTI-PCB-01" and f.severity == "P0" for f in gate.findings)


def test_real_case1_and_case2_have_zero_pin2pad_or_multi_pcb_false_positives() -> None:
    """Real signed-off Case 1 and Case 2 must produce 0 `SCH-PIN2PAD-01` and 0 `SCH-MULTI-PCB-01` findings."""
    for case_dir in (
        "cases/case1_xiao_baseboard_v14_1/project",
        "cases/case2_pwm_fan_v5_autofix/project",
    ):
        snap = load_project(case_dir)
        gate = run_schematic_gate(snap, allow_pcb_auto_nets=True)
        hit_rules = {f.rule_id for f in gate.findings if f.rule_id in {"SCH-PIN2PAD-01", "SCH-MULTI-PCB-01"}}
        assert hit_rules == set(), f"Unexpected false positive on {case_dir}: {hit_rules}"
