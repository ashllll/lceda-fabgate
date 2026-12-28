"""TDD Slice 2: Single-pin dead-end net (`SCH-NET-SINGLE-01`), wire orthogonality/grid
(`SCH-WR-03`, `SCH-GRID-WIRE-01`), split-ground symbol domain (`SCH-NF-04`),
A4 title-block intrusion (`SCH-SH-03`), and ERC undefined pin-type coverage (`SCH-ERC-MATRIX-01`).
"""

from __future__ import annotations

import json
from pathlib import Path

from lceda_fabgate.sch_gate import run_schematic_gate
from lceda_fabgate.wal_parser import load_project


def _wl(rtype: str, rid: str, ticket: int, payload: dict | None) -> str:
    hdr = json.dumps({"type": rtype, "id": rid, "ticket": ticket}, separators=(",", ":"))
    if payload is None:
        return f"{hdr}|||"
    return f"{hdr}||{json.dumps(payload, separators=(',', ':'), ensure_ascii=False)}|"


def test_single_pin_dead_end_named_net_triggers_p0_while_tp_is_exempt(tmp_path: Path) -> None:
    """A named signal net attached to only 1 IC/resistor pad (`I2C_SDA_TYPO`) must fail `SCH-NET-SINGLE-01`,
    while a single-pad `TP_3V3` testpoint is exempt.
    """
    proj = tmp_path / "single_pin_proj"
    (proj / "sch").mkdir(parents=True)
    (proj / "pcb").mkdir(parents=True)

    sch = "\n".join(
        [
            json.dumps({"type": "DOCHEAD", "docType": "SCH_PAGE", "uuid": "s1", "ticket": 1})
            + "||"
            + json.dumps({"docType": "SCH_PAGE", "uuid": "s1"})
            + "|",
            _wl("COMPONENT", "u1", 2, {"x": 100, "y": 100, "attrs": {"Designator": "U1", "Value": "MCU"}}),
            _wl("COMPONENT", "r1", 3, {"x": 150, "y": 100, "attrs": {"Designator": "R1", "Value": "4.7K"}}),
            _wl("COMPONENT", "tp1", 4, {"x": 200, "y": 100, "attrs": {"Designator": "TP1", "Value": "TP"}}),
        ]
    ) + "\n"
    (proj / "sch" / "1_MCU.esch2").write_text(sch, encoding="utf-8")

    pcb = "\n".join(
        [
            json.dumps({"type": "DOCHEAD", "docType": "FOOTPRINT", "uuid": "fp2", "ticket": 1})
            + "||"
            + json.dumps({"docType": "FOOTPRINT", "uuid": "fp2"})
            + "|",
            _wl("META", "META", 2, {"title": "R0402"}),
            _wl("PAD", "p1", 3, {"num": "1", "layerId": 1, "centerX": -10, "centerY": 0, "width": 10, "height": 10}),
            _wl("PAD", "p2", 4, {"num": "2", "layerId": 1, "centerX": 10, "centerY": 0, "width": 10, "height": 10}),
            json.dumps({"type": "DOCHEAD", "docType": "FOOTPRINT", "uuid": "fp1", "ticket": 5})
            + "||"
            + json.dumps({"docType": "FOOTPRINT", "uuid": "fp1"})
            + "|",
            _wl("META", "META", 6, {"title": "TP-SMD"}),
            _wl("PAD", "ptp", 7, {"num": "1", "layerId": 1, "centerX": 0, "centerY": 0, "width": 20, "height": 20}),
            json.dumps({"type": "DOCHEAD", "docType": "PCB", "uuid": "pcb1", "ticket": 8})
            + "||"
            + json.dumps({"docType": "PCB", "uuid": "pcb1"})
            + "|",
            _wl("COMPONENT", "cu1", 9, {"x": 100, "y": 100, "layerId": 1, "attrs": {"Designator": "U1", "Footprint": "fp2"}}),
            _wl("COMPONENT", "cr1", 10, {"x": 200, "y": 100, "layerId": 1, "attrs": {"Designator": "R1", "Footprint": "fp2"}}),
            _wl("COMPONENT", "ctp1", 11, {"x": 300, "y": 100, "layerId": 1, "attrs": {"Designator": "TP1", "Footprint": "fp1"}}),
            # Valid 2-pin net GND (U1.1 + R1.1)
            _wl("PAD_NET", json.dumps(["PAD_NET", "cu1", "1", "p1"]), 12, {"padNet": "GND"}),
            _wl("PAD_NET", json.dumps(["PAD_NET", "cr1", "1", "p1"]), 13, {"padNet": "GND"}),
            # Dead-end 1-pin typo net on U1.2 (R1.2 has different typo 'SDA_I2C')
            _wl("PAD_NET", json.dumps(["PAD_NET", "cu1", "2", "p2"]), 14, {"padNet": "I2C_SDA_TYPO"}),
            _wl("PAD_NET", json.dumps(["PAD_NET", "cr1", "2", "p2"]), 15, {"padNet": "SDA_I2C"}),
            # Single-pin testpoint net on TP1.1 (should NOT trigger P0)
            _wl("PAD_NET", json.dumps(["PAD_NET", "ctp1", "1", "ptp"]), 16, {"padNet": "DBG_PROBE_ONLY"}),
        ]
    ) + "\n"
    (proj / "pcb" / "PCB1.epcb2").write_text(pcb, encoding="utf-8")

    snap = load_project(proj)
    gate = run_schematic_gate(snap)
    assert gate.status == "FAIL"
    single_nets = {f.net for f in gate.findings if f.rule_id == "SCH-NET-SINGLE-01" and f.severity == "P0"}
    assert single_nets == {"I2C_SDA_TYPO", "SDA_I2C"}
    assert "DBG_PROBE_ONLY" not in single_nets


def test_schematic_drafting_and_erc_matrix_observations_detected(tmp_path: Path) -> None:
    """Detect diagonal wire (`SCH-WR-03`), off-grid wire vertex (`SCH-GRID-WIRE-01`),
    split-ground symbol mismatch (`SCH-NF-04`), A4 title-block box intrusion (`SCH-SH-03`),
    and undefined IC pin types (`SCH-ERC-MATRIX-01`) as non-blocking observations.
    """
    proj = tmp_path / "drafting_obs"
    (proj / "sch").mkdir(parents=True)
    sch = "\n".join(
        [
            # Embedded Ground-GND symbol (docType=18)
            json.dumps({"type": "DOCHEAD", "docType": "SYMBOL", "uuid": "sym_gnd", "ticket": 1})
            + "||"
            + json.dumps({"docType": "SYMBOL", "uuid": "sym_gnd"})
            + "|",
            _wl("META", "META", 2, {"docType": 18, "title": "Ground-GND"}),
            # Embedded A4 sheet frame (docType=20)
            json.dumps({"type": "DOCHEAD", "docType": "SYMBOL", "uuid": "sym_a4", "ticket": 3})
            + "||"
            + json.dumps({"docType": "SYMBOL", "uuid": "sym_a4"})
            + "|",
            _wl("META", "META", 4, {"docType": 20, "title": "Drawing-Symbol_A4"}),
            # Embedded IC symbol with Undefined Pin Type
            json.dumps({"type": "DOCHEAD", "docType": "SYMBOL", "uuid": "sym_ic", "ticket": 5})
            + "||"
            + json.dumps({"docType": "SYMBOL", "uuid": "sym_ic"})
            + "|",
            _wl("META", "META", 6, {"docType": 2, "title": "TPS54202"}),
            _wl("PIN", "pin1", 7, {"x": -20, "y": 10, "length": 10}),
            _wl("ATTR", "a1", 8, {"parentId": "pin1", "key": "Pin Number", "value": "1"}),
            _wl("ATTR", "a2", 9, {"parentId": "pin1", "key": "Pin Type", "value": "Undefined"}),
            # Main SCH_PAGE
            json.dumps({"type": "DOCHEAD", "docType": "SCH_PAGE", "uuid": "page1", "ticket": 10})
            + "||"
            + json.dumps({"docType": "SCH_PAGE", "uuid": "page1"})
            + "|",
            _wl("COMPONENT", "frame1", 11, {"x": 0, "y": 0, "attrs": {"Symbol": "sym_a4", "DeviceName": "Drawing-Symbol_A4"}}),
            _wl("COMPONENT", "u1", 12, {"x": 100, "y": 400, "attrs": {"Designator": "U1", "Value": "TPS54202", "Symbol": "sym_ic"}}),
            # PGND net mistakenly attached to Ground-GND symbol -> SCH-NF-04
            _wl("COMPONENT", "nf1", 13, {"x": 100, "y": 300, "attrs": {"Symbol": "sym_gnd", "Name": "PGND"}}),
            # Diagonal + off-5-unit-grid wire segment (startY=408 off grid, diagonal to 120,415) -> SCH-WR-03 & SCH-GRID-WIRE-01
            _wl("LINE", "ln1", 14, {"startX": 100, "startY": 408, "endX": 120, "endY": 415, "lineGroup": "w1"}),
            # Partition box intruding into A4 bottom-right title block [460, 1160] x [10, 190] -> SCH-SH-03
            _wl(
                "RECT",
                "box_bad",
                15,
                {"dotX1": 35, "dotX2": 555, "dotY1": 380, "dotY2": 80, "strokeStyle": "SHORT_DASH"},
            ),
        ]
    ) + "\n"
    (proj / "sch" / "1_PWR.esch2").write_text(sch, encoding="utf-8")

    snap = load_project(proj)
    gate = run_schematic_gate(snap)
    assert gate.status == "PASS"  # Observations do not falsely block electrical gate
    obs_rules = {o.rule_id for o in gate.observations}
    assert {"SCH-WR-03", "SCH-GRID-WIRE-01", "SCH-NF-04", "SCH-SH-03", "SCH-ERC-MATRIX-01"} <= obs_rules
