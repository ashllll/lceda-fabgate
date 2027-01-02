"""Adversarial 0-Bug TDD Regression, Boundary & Randomized Property Test Suite.

Verifies every P0/P1/P2 defect uncovered during the multi-axis adversarial review:
- Fails (RED) before fixes; must pass 100% (GREEN) alongside all existing tests after fixes.
"""

from __future__ import annotations

import json
import random
from pathlib import Path
from unittest.mock import patch

import pytest

from lceda_fabgate.cam_dfm_gate import (
    parse_excellon_drills_text,
    parse_gerber_shapes,
    run_cam_dfm_gate,
)
from lceda_fabgate.cli_runner import EdaCliRunner
from lceda_fabgate.datasheet_gate import inspect_pdf_file, run_datasheet_gate
from lceda_fabgate.eda_detector import _candidate_paths, detect_eda_client, probe_doctor
from lceda_fabgate.elec_mech_gate import _parse_resistance_ohms, run_elec_mech_gate
from lceda_fabgate.firmware_gate import parse_firmware_spec, run_firmware_gate
from lceda_fabgate.llm_reviewer import LlmConfig, _extract_json_object, run_llm_stage3_review
from lceda_fabgate.models import (
    AutofixAction,
    AutofixSummary,
    Deviation,
    EdaClientInfo,
    FabGateReport,
    GateResult,
)
from lceda_fabgate.pipeline import run_audit
from lceda_fabgate.reporting import render_markdown_report
from lceda_fabgate.safe_autofix import (
    apply_safe_autofix,
    verify_functional_contract_preserved,
)
from lceda_fabgate.sch_gate import run_schematic_gate
from lceda_fabgate.smt_filter import _write_xlsx_table, filter_cpl_to_smt_only, read_tabular_file
from lceda_fabgate.wal_parser import fold_wal_stream, load_project, parse_wal_line

CASES_DIR = Path(__file__).resolve().parent.parent / "cases"


def _wl(rtype: str, rid: str | None, ticket: int, payload: dict | None) -> str:
    hdr: dict[str, object] = {"type": rtype, "ticket": ticket}
    if rid is not None:
        hdr["id"] = rid
    h_str = json.dumps(hdr, separators=(",", ":"), ensure_ascii=False)
    if payload is None:
        return f"{h_str}|||"
    p_str = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    return f"{h_str}||{p_str}|"


# ---------------------------------------------------------------------------
# 1. WAL Folding Watermarks, Malformed Tickets & Randomized Permutation Property
# ---------------------------------------------------------------------------
def test_wal_out_of_order_tombstone_watermark_and_randomized_folding_property() -> None:
    # 1a. Out-of-order tombstone must NOT allow lower-ticket resurrection
    stream = "\n".join(
        [
            _wl("DOCHEAD", None, 1, {"docType": "PCB", "uuid": "pcb01"}),
            _wl("VIA", "v1", 10, None),
            _wl("VIA", "v1", 5, {"centerX": 100, "centerY": 100, "netName": "GND"}),
            # Non-integer ticket must record malformed line instead of crashing
            '{"type":"VIA","id":"v_bad","ticket":"not_an_int"}||{"centerX":1}|',
            # Trailing pipe metadata must parse cleanly
            '{"type":"VIA","id":"v_meta","ticket":12}||{"centerX":50,"centerY":60,"netName":"3V3"}|extra_meta|',
        ]
    )
    doc = fold_wal_stream(stream, "board.epcb2")
    active_ids = {r.record_id for r in doc.by_type("VIA")}
    assert "v1" not in active_ids, "Tombstone at ticket=10 must suppress stale ticket=5 record"
    assert "v_meta" in active_ids, "Payload with trailing |meta| must parse cleanly"
    assert len(doc.malformed_lines) == 1

    hdr, tomb_payload = parse_wal_line('{"type":"VIA","id":"v_tomb","ticket":3}|||meta|')  # type: ignore[misc]
    assert hdr["id"] == "v_tomb" and tomb_payload is None

    # 1b. Randomized property test: WAL folding with unique tickets is permutation-invariant
    rng = random.Random(20261229)
    keys = [f"v{i}" for i in range(8)]
    for _ in range(40):
        ops: list[tuple[int, str, dict | None]] = []
        oracle: dict[str, tuple[int, dict | None]] = {}
        for ticket in range(2, 55):
            k = rng.choice(keys)
            is_del = rng.random() < 0.35
            payload = None if is_del else {"val": ticket, "netName": f"N{ticket % 4}"}
            ops.append((ticket, k, payload))
            oracle[k] = (ticket, payload)

        rng.shuffle(ops)
        shuffled_lines = [_wl("DOCHEAD", None, 1, {"docType": "PCB", "uuid": "p_prop"})] + [
            _wl("VIA", k, t, pl) for t, k, pl in ops
        ]
        folded = fold_wal_stream("\n".join(shuffled_lines), "prop.epcb2")
        got = {r.record_id: r.payload["val"] for r in folded.by_type("VIA")}
        expected = {k: pl["val"] for k, (_, pl) in oracle.items() if pl is not None}
        assert got == expected


# ---------------------------------------------------------------------------
# 2. Real 4.1.140 DEVICE Footprint Resolution (`SCH-PIN2PAD-01`) & `={...}` Templates
# ---------------------------------------------------------------------------
def test_real_41140_sch_pin2pad_resolves_device_footprint_and_template_expansion(tmp_path: Path) -> None:
    # Real Case 1 & Case 2 store Footprint UUID inside DEVICE.META.attributes["Footprint"]
    c1_snap = load_project(CASES_DIR / "case1_xiao_baseboard_v14_1" / "project")
    resolved_fp_cnt = sum(1 for c in c1_snap.sch_components if c.footprint_uuid)
    assert resolved_fp_cnt >= 50, f"Expected >=50 sch_components with footprint_uuid, got {resolved_fp_cnt}"
    # No unexpanded ={...} templates on PCB components of real boards
    c2_snap = load_project(CASES_DIR / "case2_pwm_fan_v5_autofix" / "project")
    leaked_templates = [
        (c.designator, c.value)
        for c in (c1_snap.pcb_components + c2_snap.pcb_components)
        if "={" in (c.value or "")
    ]
    assert leaked_templates == []

    # Inject a real-style DEVICE-bound component with null child ATTR(key="Footprint") and missing pad #3
    esch = "\n".join(
        [
            _wl("DOCHEAD", None, 1, {"docType": "SYMBOL", "uuid": "sym_u1"}),
            _wl("META", "META", 2, {"docType": 2, "title": "LDO3"}),
            _wl("PIN", "p1", 3, {}),
            _wl("ATTR", "a1", 4, {"parentId": "p1", "key": "Pin Number", "value": "1"}),
            _wl("PIN", "p2", 5, {}),
            _wl("ATTR", "a2", 6, {"parentId": "p2", "key": "Pin Number", "value": "2"}),
            _wl("PIN", "p3", 7, {}),
            _wl("ATTR", "a3", 8, {"parentId": "p3", "key": "Pin Number", "value": "3"}),
            _wl("DOCHEAD", None, 10, {"docType": "FOOTPRINT", "uuid": "fp_2pad"}),
            _wl("META", "META", 11, {"title": "BROKEN-2PAD"}),
            _wl("PAD", "pad1", 12, {"num": "1", "layerId": 1, "width": 20, "height": 20}),
            _wl("PAD", "pad2", 13, {"num": "2", "layerId": 1, "width": 20, "height": 20}),
            _wl("DOCHEAD", None, 20, {"docType": "DEVICE", "uuid": "dev_u1"}),
            _wl(
                "META",
                "META",
                21,
                {
                    "title": "LDO-DEV",
                    "attributes": {
                        "Symbol": "sym_u1",
                        "Footprint": "fp_2pad",
                        "Manufacturer Part": "TLV75533PDBVR",
                        "Tolerance": "1%",
                    },
                },
            ),
            _wl("DOCHEAD", None, 30, {"docType": "SCH_PAGE", "uuid": "page1"}),
            _wl(
                "COMPONENT",
                "comp_u1",
                31,
                {
                    "x": 100,
                    "y": 100,
                    "attrs": {
                        "Designator": "U1",
                        "Device": "dev_u1",
                        "Symbol": "sym_u1",
                        "Value": "={Manufacturer Part} ={Tolerance}",
                    },
                },
            ),
            # Real 4.1.140 null instance override that previously wiped Footprint!
            _wl("ATTR", "att_fp_null", 32, {"parentId": "comp_u1", "key": "Footprint", "value": None}),
        ]
    )
    f = tmp_path / "pin2pad.esch2"
    f.write_text(esch, encoding="utf-8")
    snap = load_project(f)
    assert snap.sch_components[0].value == "TLV75533PDBVR 1%"
    gate = run_schematic_gate(snap)
    assert any(fd.rule_id == "SCH-PIN2PAD-01" for fd in gate.findings)


# ---------------------------------------------------------------------------
# 3. Autofix Safety Guards: Source-Overlap Destruction, Trailing Lib DOCHEAD, Hybrid USB-C & Bottom Paste
# ---------------------------------------------------------------------------
def test_autofix_source_destruction_guard_scoped_main_end_and_hybrid_connector_paste(tmp_path: Path) -> None:
    # 3a. Source inside <out_dir>/copy/<name> must NEVER be deleted!
    parent_out = tmp_path / "workspace"
    overlapping_src = parent_out / "copy" / "my_precious_board"
    (overlapping_src / "pcb").mkdir(parents=True)
    sentinel_file = overlapping_src / "pcb" / "board.epcb2"
    sentinel_file.write_text(_wl("DOCHEAD", None, 1, {"docType": "PCB", "uuid": "p1"}) + "\n", encoding="utf-8")

    with pytest.raises(ValueError):
        apply_safe_autofix(overlapping_src, out_dir=parent_out)
    assert sentinel_file.is_file(), "Source project was destroyed by overlapping out_dir!"

    # 3b. Trailing FOOTPRINT sub-document AFTER main PCB DOCHEAD + Hybrid USB-C + Bottom DNP pad
    proj = tmp_path / "hybrid_proj"
    (proj / "pcb").mkdir(parents=True)
    epcb_lines = [
        # Hybrid USB-C footprint: 2 distinct SMD signal pads + 2 THT shield legs
        _wl("DOCHEAD", None, 1, {"docType": "FOOTPRINT", "uuid": "fp_usbc"}),
        _wl("META", "META", 2, {"title": "USB-C-16P-SMD"}),
        _wl("PAD", "pa1", 3, {"layerId": 1, "num": "A1", "centerX": -40, "centerY": 0, "hole": None, "defaultPad": {"padType": "RECT", "width": 12, "height": 35}, "topPasteExpansion": 0}),
        _wl("PAD", "pb1", 4, {"layerId": 1, "num": "B1", "centerX": 40, "centerY": 0, "hole": None, "defaultPad": {"padType": "RECT", "width": 12, "height": 35}, "topPasteExpansion": 0}),
        _wl("PAD", "psh1", 5, {"layerId": 12, "num": "SH1", "centerX": -150, "centerY": 0, "hole": {"holeType": "ROUND", "width": 25, "height": 25}, "defaultPad": {"padType": "ELLIPSE", "width": 45, "height": 45}}),
        # Bottom-placed DNP footprint (authored on layer 1 with topPasteExpansion=0)
        _wl("DOCHEAD", None, 10, {"docType": "FOOTPRINT", "uuid": "fp_bot_dnp"}),
        _wl("META", "META", 11, {"title": "C0402"}),
        _wl("PAD", "pbot1", 12, {"layerId": 1, "num": "1", "centerX": -20, "centerY": 0, "hole": None, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}, "topPasteExpansion": 0}),
        # Main PCB sub-document in the MIDDLE of the file!
        _wl("DOCHEAD", None, 20, {"docType": "PCB", "uuid": "pcb_mid"}),
        _wl("COMPONENT", "c_usb", 21, {"layerId": 1, "x": 500, "y": 500, "angle": 0, "attrs": {"Designator": "J_USB1", "Footprint": "fp_usbc", "Add into BOM": True}}),
        _wl("COMPONENT", "c_bdnp", 22, {"layerId": 2, "x": 800, "y": 500, "angle": 0, "attrs": {"Designator": "C_BDNP", "Footprint": "fp_bot_dnp", "Add into BOM": False, "Value": "DNP"}}),
        _wl("STRING", "s_l4", 23, {"layerId": 4, "text": "BOT_REV", "mirror": True}),
        # TRAILING library FOOTPRINT sub-document AFTER main PCB!
        _wl("DOCHEAD", None, 40, {"docType": "FOOTPRINT", "uuid": "fp_trailing"}),
        _wl("META", "META", 41, {"title": "TRAILING-LIB"}),
        _wl("PAD", "pt1", 42, {"layerId": 1, "num": "1", "centerX": 0, "centerY": 0, "width": 20, "height": 20}),
    ]
    (proj / "pcb" / "board.epcb2").write_text("\n".join(epcb_lines) + "\n", encoding="utf-8")

    out_dir = tmp_path / "fixed_hybrid"
    summary = apply_safe_autofix(proj, out_dir=out_dir)
    snap_after = load_project(summary.copy_path)
    pcb_after = snap_after.pcb_documents()[0]

    # Trailing FOOTPRINT sub-document must NOT have received STRING records!
    trailing_fp = pcb_after.subdocs_by_type("FOOTPRINT")["fp_trailing"]
    assert trailing_fp.by_type("STRING") == [], "main_appends corrupted trailing FOOTPRINT subdoc!"
    # Main PCB sub-document MUST have received the mirror=False STRING update!
    assert pcb_after.by_type("STRING")[0].payload["mirror"] is False

    # Hybrid USB-C must remain SMD and keep solder paste OPEN on its SMD signal pads A1 & B1!
    usb_pads = {p.pad_num: p for p in snap_after.placed_pads if p.designator == "J_USB1"}
    assert usb_pads["A1"].top_paste_expansion == 0.0
    assert usb_pads["B1"].top_paste_expansion == 0.0

    # Bottom DNP C_BDNP must have its active bottom paste closed!
    bdnp_pad = next(p for p in snap_after.placed_pads if p.designator == "C_BDNP")
    assert bdnp_pad.layer_id == 2
    assert bdnp_pad.bottom_paste_expansion == -3937.008
    assert run_cam_dfm_gate(snapshot=snap_after).blocking_failure_count == 0

    # Circuit breaker must reject accidental SMD paste wipeout or via deletion!
    tampered = load_project(summary.copy_path)
    for p in tampered.placed_pads:
        if p.designator == "J_USB1" and p.pad_num == "A1":
            p.top_paste_expansion = -3937.008
    with pytest.raises(RuntimeError):
        verify_functional_contract_preserved(snap_after, tampered)


# ---------------------------------------------------------------------------
# 4. CAM RS-274X, Pad Angle, %LPC*%, Strokes, 45-deg GKO Slot, Empty GTP & Deviations
# ---------------------------------------------------------------------------
def test_cam_pad_angle_standalone_d03_lpc_cutout_stroke_npth_and_empty_gtp(tmp_path: Path) -> None:
    # 4a. Standalone D03* after D02* must emit 2 flashes (not wipe cur_ap)
    gtp_text = (
        "%MOMM*%\n%FSLAX44Y44*%\n%ADD10R,1.2000X0.6000*%\n"
        "D10*\nX100000Y100000D02*\nD03*\nX200000Y100000D03*\nM02*\n"
    )
    flashes, _ = parse_gerber_shapes(gtp_text, "test.GTP")
    assert len(flashes) == 2

    # 4b. Dark G36/G37 plane with %LPC*% Ø4.0mm cutout at (10, 10) vs solid trace crossing (30, 10)
    gdir = tmp_path / "cam_bundle"
    gdir.mkdir()
    gtl_text = (
        "%MOMM*%\n%FSLAX44Y44*%\n"
        "%ADD12C,0.4000*%\n"
        "%LPD*%\n"
        "G36*\nX0Y0D02*\nX200000Y0D01*\nX200000Y200000D01*\nX0Y200000D01*\nX0Y0D01*\nG37*\n"
        "%LPC*%\n"
        "%ADD15C,4.0000*%\nD15*\nX100000Y100000D03*\n"
        "%LPD*%\n"
        "D12*\nX250000Y100000D02*\nX350000Y100000D01*\n"
        "M02*\n"
    )
    (gdir / "Gerber_TopLayer.GTL").write_text(gtl_text, encoding="utf-8")
    # NPTH #1 at (10, 10) is safely inside the Ø4.0mm %LPC*% cutout; NPTH #2 at (30, 10) is crossed by the D01 trace!
    npth_text = "M48\nMETRIC\nT01C3.200\n%\nT01\nX10.0Y10.0\nX30.0Y10.0\nM30\n"
    (gdir / "Drill_NPTH_Through.DRL").write_text(npth_text, encoding="utf-8")

    # 45-degree rotated 0.60mm x 6.00mm narrow internal slot inside a 50x50mm board outline!
    # At 45 deg, AABB is ~4.67x4.67mm, but true slot width is 0.60mm (< 1.00mm)!
    import math

    c = math.cos(math.radians(45))
    s = math.sin(math.radians(45))
    cx, cy = 25.0, 25.0
    corners_local = [(-3.0, -0.3), (3.0, -0.3), (3.0, 0.3), (-3.0, 0.3), (-3.0, -0.3)]
    slot_pts = [(cx + lx * c - ly * s, cy + lx * s + ly * c) for lx, ly in corners_local]
    gko_lines = [
        "%MOMM*%",
        "%FSLAX44Y44*%",
        "%ADD10C,0.1000*%",
        "D10*",
        "X0Y0D02*",
        "X500000Y0D01*",
        "X500000Y500000D01*",
        "X0Y500000D01*",
        "X0Y0D01*",
    ]
    for idx, (px, py) in enumerate(slot_pts):
        op = "D02" if idx == 0 else "D01"
        gko_lines.append(f"X{int(round(px * 10000))}Y{int(round(py * 10000))}{op}*")
    gko_lines.append("M02*")
    (gdir / "Gerber_BoardOutlineLayer.GKO").write_text("\n".join(gko_lines) + "\n", encoding="utf-8")

    # Directional paste flash at (13.30, 12.70) mm lies INSIDE an unrotated 0° 60x30mil pad at (12.70, 12.70) mm
    # ([11.938..13.462] x [12.319..13.081]), but OUTSIDE the padAngle=90 rotated pad ([12.319..13.081] x [11.938..13.462])!
    (gdir / "Gerber_TopPasteMaskLayer.GTP").write_text(
        "%MOMM*%\n%FSLAX44Y44*%\n%ADD10R,0.3000X0.3000*%\nD10*\nX133000Y127000D03*\nM02*\n",
        encoding="utf-8",
    )

    proj = tmp_path / "cam_proj"
    (proj / "pcb").mkdir(parents=True)
    (proj / "pcb" / "b.epcb2").write_text(
        "\n".join(
            [
                _wl("DOCHEAD", None, 1, {"docType": "FOOTPRINT", "uuid": "fp_r"}),
                _wl("META", "META", 2, {"title": "R0603"}),
                # Pad with padAngle=90
                _wl("PAD", "p1", 3, {"layerId": 1, "num": "1", "centerX": 0, "centerY": 0, "padAngle": 90, "defaultPad": {"padType": "RECT", "width": 60, "height": 30}}),
                _wl("DOCHEAD", None, 10, {"docType": "PCB", "uuid": "pcb1"}),
                _wl("COMPONENT", "c1", 11, {"layerId": 1, "x": 500, "y": 500, "angle": 0, "attrs": {"Designator": "R1", "Footprint": "fp_r", "Add into BOM": True}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    snap = load_project(proj)
    gate = run_cam_dfm_gate(snapshot=snap, gerber_dir=gdir)
    npth_findings = [f for f in gate.findings if f.rule_id == "CAM-07-NPTH"]
    assert len(npth_findings) == 1 and abs(npth_findings[0].evidence["x_mm"] - 30.0) < 0.1
    assert any(f.rule_id == "CAM-08-SLOT" for f in gate.findings), "45-deg 0.6mm narrow GKO slot missed!"
    assert any(f.rule_id == "CAM-02-MISSING-PASTE" for f in gate.findings), "Displaced X flash falsely matched padAngle=90 pad!"

    # Moving the paste flash to (12.70, 13.30) mm lies INSIDE the padAngle=90 pad (and OUTSIDE an unrotated 0° pad) -> 0 missing paste!
    (gdir / "Gerber_TopPasteMaskLayer.GTP").write_text(
        "%MOMM*%\n%FSLAX44Y44*%\n%ADD10R,0.3000X0.3000*%\nD10*\nX127000Y133000D03*\nM02*\n",
        encoding="utf-8",
    )
    gate_rot_ok = run_cam_dfm_gate(snapshot=snap, gerber_dir=gdir)
    assert not any(f.rule_id == "CAM-02-MISSING-PASTE" for f in gate_rot_ok.findings), "padAngle=90 rotated paste flash rejected!"

    # Documented deviation on CAM-08-SLOT must waive that blocking finding into deviations!
    dev = Deviation(
        rule_id="CAM-08-SLOT",
        location="Gerber_BoardOutlineLayer.GKO",
        net=None,
        measured_geometry="0.60 mm slot",
        reason_unfixable="Custom 0.6 mm laser-routed sensor slot approved with fab",
        retest_condition="Standard 1.0 mm router bit flow",
    )
    gate_waived = run_cam_dfm_gate(snapshot=None, gerber_dir=gdir, deviations=[dev])
    assert not any(f.rule_id == "CAM-08-SLOT" for f in gate_waived.findings)
    assert len(gate_waived.deviations) == 1


def test_excellon_lz_file_format_and_single_axis_g85_slot_invariants() -> None:
    drl = (
        "M48\n"
        ";FILE_FORMAT=2:4\n"
        "METRIC,LZ\n"
        "T1C0.900\n"
        "%\n"
        "T01\n"
        "X015Y02\n"
        "X15Y02\n"
        "X010Y010G85Y015\n"
        "M30\n"
    )
    hits = parse_excellon_drills_text(drl, "Drill_PTH_Through.DRL")
    assert len(hits) == 3
    # Under 2:4 LZ: X015 -> 01.5000 = 1.5 mm; Y02 -> 02.0000 = 2.0 mm; X15 -> 15.0000 = 15.0 mm
    assert abs(hits[0].x_mm - 1.5) < 1e-4 and abs(hits[0].y_mm - 2.0) < 1e-4
    assert abs(hits[1].x_mm - 15.0) < 1e-4 and abs(hits[1].y_mm - 2.0) < 1e-4
    # Single-axis G85 inherits X1=1.0 mm, Y2=1.5 mm
    assert hits[2].x2_mm is not None and abs(hits[2].x2_mm - 1.0) < 1e-4 and abs(hits[2].y2_mm - 1.5) < 1e-4  # type: ignore[operator]

    # Under 3:3 LZ: X015 -> 015.000 = 15.0 mm
    drl_33 = "M48\n;FILE_FORMAT=3:3\nMETRIC,LZ\nT1C0.900\n%\nT01\nX015Y002\nM30\n"
    hits_33 = parse_excellon_drills_text(drl_33, "Drill_PTH_33.DRL")
    assert len(hits_33) == 1
    assert abs(hits_33[0].x_mm - 15.0) < 1e-4 and abs(hits_33[0].y_mm - 2.0) < 1e-4


# ---------------------------------------------------------------------------
# 5. SMT Filter: Non-Circular BOM Reconcile, Set Equality, `;` CSV, UTF-16BE & OOXML XLSX
# ---------------------------------------------------------------------------
def test_smt_non_circular_bom_reconcile_set_equality_semicolon_utf16be_and_xlsx(tmp_path: Path) -> None:
    # 5a. Semicolon CSV with leading blank line + BOM with R1-R3 range where R2 was mis-tagged SMD=No in CPL
    cpl_sc = tmp_path / "cpl_semi.csv"
    cpl_sc.write_text(
        "\nDesignator;Mid X;Mid Y;Layer;Rotation;Footprint;Comment;SMD\n"
        "R1;10mm;10mm;Top;0;R0603;10k;Yes\n"
        "R2;12mm;10mm;Top;0;R0603;10k;No\n"
        "R3;14mm;10mm;Top;0;R0603;10k;Yes\n",
        encoding="utf-8",
    )
    bom_csv = tmp_path / "bom.csv"
    bom_csv.write_text("Designator,Footprint,Comment\n\"R1-R3\",R0603,10k\n", encoding="utf-8")
    _, gate_bom = filter_cpl_to_smt_only(cpl_sc, output_csv=tmp_path / "out1.csv", bom_path=bom_csv)
    assert gate_bom.status == "FAIL" and any(f.rule_id == "SMT-03" for f in gate_bom.findings)

    # 5b. Same count (2 == 2) but swapped designator R99 vs R2 against ProjectSnapshot must FAIL SMT-03
    proj = tmp_path / "smt_proj"
    (proj / "sch").mkdir(parents=True)
    (proj / "sch" / "s.esch2").write_text(
        "\n".join(
            [
                _wl("DOCHEAD", None, 1, {"docType": "SCH_PAGE", "uuid": "s1"}),
                _wl("COMPONENT", "c1", 2, {"attrs": {"Designator": "R1", "Value": "10k", "FootprintName": "R0603", "Add into BOM": True}}),
                _wl("COMPONENT", "c2", 3, {"attrs": {"Designator": "R2", "Value": "10k", "FootprintName": "R0603", "Add into BOM": True}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    snap = load_project(proj)
    cpl_swap = tmp_path / "cpl_swap.csv"
    cpl_swap.write_text("Designator,Footprint,Comment\nR1,R0603,10k\nR99,R0603,10k\n", encoding="utf-8")
    _, gate_swap = filter_cpl_to_smt_only(cpl_swap, snapshot=snap, output_csv=tmp_path / "out2.csv")
    assert gate_swap.status == "FAIL" and any(f.rule_id == "SMT-03" for f in gate_swap.findings)

    # 5c. BOM-less UTF-16BE TSV must decode properly without CJK mojibake
    u16be = tmp_path / "u16be.csv"
    u16be.write_bytes("Designator\tFootprint\tSMD\nR1\tR0603\tYes\n".encode("utf-16-be"))
    fields, rows, _ = read_tabular_file(u16be)
    assert fields == ["Designator", "Footprint", "SMD"] and rows[0]["Designator"] == "R1"

    # 5d. Strict OOXML namespace + missing `r` cell attribute + `<rPh>` phonetic run + workbook sheet ordering
    import zipfile

    xlsx_p = tmp_path / "strict_phonetic.xlsx"
    _write_xlsx_table(xlsx_p, ["Designator", "Footprint"], [{"Designator": "R1", "Footprint": "R0603"}])
    with zipfile.ZipFile(xlsx_p, "r") as zin:
        files = {n: zin.read(n) for n in zin.namelist()}
    files["xl/sharedStrings.xml"] = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<sst xmlns="http://purl.oclc.org/ooxml/spreadsheetml/main">'
        b'<si><t>\xe4\xbd\x8d\xe5\x8f\xb7</t><rPh sb="0" eb="2"><t>WEIHAO</t></rPh></si>'
        b'<si><t>Footprint</t></si>'
        b'<si><t>U1</t></si>'
        b'<si><t>QFN-16</t></si>'
        b"</sst>"
    )
    files["xl/worksheets/sheet1.xml"] = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<worksheet xmlns="http://purl.oclc.org/ooxml/spreadsheetml/main">'
        b"<sheetData>"
        b'<row r="1"><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row>'
        b'<row r="2"><c t="s"><v>2</v></c><c t="s"><v>3</v></c></row>'
        b"</sheetData></worksheet>"
    )
    with zipfile.ZipFile(xlsx_p, "w") as zout:
        for k, v in files.items():
            zout.writestr(k, v)
    xf, xrows, _ = read_tabular_file(xlsx_p)
    assert xf == ["位号", "Footprint"] and xrows[0]["位号"] == "U1" and xrows[0]["Footprint"] == "QFN-16"


# ---------------------------------------------------------------------------
# 6. Pipeline Fail-Closed Gates, Datasheet SHA-256/Stopwords, Elec/Mech, Firmware, LLM & CLI
# ---------------------------------------------------------------------------
def test_pipeline_epcb2_format_validate_fail_closed_and_missing_configs(tmp_path: Path) -> None:
    c1 = CASES_DIR / "case1_xiao_baseboard_v14_1"
    # Mock format_validate failing on .epcb2 while passing .esch2 -> MUST block release!
    def _fake_fv(self: EdaCliRunner, file_path: str | Path, lenient: bool = False, max_problems: int = 50) -> dict:
        fp = str(file_path).replace("\\", "/")
        if fp.lower().endswith(".epcb2"):
            return {"file": fp, "ok": False, "error_count": 3, "problems": [{"code": "TYPE_NOT_IN_DOC"}]}
        return {"file": fp, "ok": True, "error_count": 0, "problems": []}

    fake_client = EdaClientInfo(
        ok=True,
        distribution="lceda-pro",
        edition="mainland",
        executable="C:/fake/lceda-pro.exe",
        version="4.1.140",
        cli_capable=True,
        min_version_ok=True,
    )
    with patch("lceda_fabgate.pipeline.detect_eda_client", return_value=fake_client), patch(
        "lceda_fabgate.pipeline.probe_doctor", return_value=None
    ), patch.object(EdaCliRunner, "format_validate", _fake_fv), patch.object(
        EdaCliRunner,
        "run_cold_reopen_drc",
        return_value=GateResult(gate_id="G5-COLD-REOPEN-DRC", title="Cold", status="PASS"),
    ):
        rep = run_audit(
            c1 / "project",
            datasheets_dir=c1 / "datasheets",
            checklist_path=c1 / "fabgate-checklist.json",
            stage3_config_path=c1 / "stage3-signoff.json",
            gerber_dir=c1 / "manufacturing" / "gerber.zip",
            cpl_path=c1 / "manufacturing" / "XIAO_UNIVERSAL_BASE_CPL_SMT_ONLY.csv",
            deviations_path=c1 / "deviations.json",
            run_format_validate=True,
            run_cold_reopen=True,
        )
        assert rep.release_verdict == "RELEASE_BLOCKED", ".epcb2 format validate error was dropped!"

    # Missing explicit --manifest / --checklist / --stage3-config must NOT allow PASS
    rep_missing = run_audit(
        c1 / "project",
        datasheets_dir=c1 / "datasheets",
        manifest_path=tmp_path / "does_not_exist_manifest.json",
        checklist_path=tmp_path / "does_not_exist_checklist.json",
        stage3_config_path=tmp_path / "does_not_exist_s3.json",
        probe_eda=False,
    )
    assert rep_missing.release_verdict == "RELEASE_BLOCKED"

    # Explicit --vendor LLM error must prevent clean verification
    with patch.object(
        EdaCliRunner,
        "run_cold_reopen_drc",
        return_value=GateResult(gate_id="G5-COLD-REOPEN-DRC", title="Cold", status="PASS"),
    ), patch.object(
        EdaCliRunner,
        "format_validate",
        return_value={"file": "x", "ok": True, "error_count": 0, "problems": []},
    ), patch("lceda_fabgate.pipeline.detect_eda_client", return_value=fake_client), patch(
        "lceda_fabgate.pipeline.probe_doctor", return_value=None
    ):
        rep_llm_err = run_audit(
            c1 / "project",
            datasheets_dir=c1 / "datasheets",
            checklist_path=c1 / "fabgate-checklist.json",
            stage3_config_path=c1 / "stage3-signoff.json",
            gerber_dir=c1 / "manufacturing" / "gerber.zip",
            cpl_path=c1 / "manufacturing" / "XIAO_UNIVERSAL_BASE_CPL_SMT_ONLY.csv",
            deviations_path=c1 / "deviations.json",
            llm_config=LlmConfig(vendor="openai", api_key=""),  # guaranteed ERROR
            run_format_validate=True,
            run_cold_reopen=True,
        )
        assert rep_llm_err.release_verdict != "RELEASE_ALLOWED"


def test_datasheet_sha256_exact_stopword_and_case_insensitive_pdf(tmp_path: Path) -> None:
    # 5-byte bare "%PDF-" is NOT a valid PDF
    bare_pdf = tmp_path / "bare.pdf"
    bare_pdf.write_bytes(b"%PDF-")
    assert inspect_pdf_file(bare_pdf).is_valid_pdf is False

    # Generic value "MOSFET" must NOT match AO3400A_MOSFET.pdf; truncated 4-char sha256 must fail DOC-04;
    # externalVerifiedOnly must waive DOC-02 via DOC-EXT-01 deviation!
    proj = tmp_path / "ds_proj"
    (proj / "sch").mkdir(parents=True)
    (proj / "sch" / "s.esch2").write_text(
        "\n".join(
            [
                _wl("DOCHEAD", None, 1, {"docType": "SCH_PAGE", "uuid": "s1"}),
                _wl("COMPONENT", "q1", 2, {"attrs": {"Designator": "Q1", "Value": "MOSFET", "Add into BOM": True}}),
                _wl("COMPONENT", "u1", 3, {"attrs": {"Designator": "U1", "Manufacturer Part": "EXT_CUSTOM_ASIC", "Add into BOM": True}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    ds = tmp_path / "ds"
    ds.mkdir()
    valid_pdf = ds / "AO3400A_MOSFET.PDF"  # Uppercase .PDF extension!
    valid_pdf.write_bytes(b"%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF\n")
    rec = inspect_pdf_file(valid_pdf)
    (ds / "datasheets-manifest.json").write_text(
        json.dumps(
            {
                "datasheets": [{"filename": "AO3400A_MOSFET.PDF", "sha256": rec.sha256[:6]}],
                "externalVerifiedOnly": [{"mpn": "EXT_CUSTOM_ASIC", "reason": "NDA datasheet in NAS vault"}],
            }
        ),
        encoding="utf-8",
    )
    snap = load_project(proj)
    gate = run_datasheet_gate(snap, datasheets_dir=ds)
    rules_by_des = {(f.rule_id, f.designator) for f in gate.findings}
    assert ("DOC-02", "Q1") in rules_by_des, "Generic token 'MOSFET' falsely matched AO3400A_MOSFET.PDF!"
    assert ("DOC-02", "U1") not in rules_by_des, "externalVerifiedOnly part should be covered via DOC-EXT-01 deviation!"
    assert any(f.rule_id == "DOC-04" for f in gate.findings), "Truncated 6-char SHA-256 prefix bypassed DOC-04!"


def test_elec_mech_dnp_exclusion_or_diode_wiring_buck_vbus_and_resistance_parser(tmp_path: Path) -> None:
    assert _parse_resistance_ohms("100k 1%") == 100_000.0
    assert _parse_resistance_ohms("4.7k\u2126 \u00b15% 0402") == 4_700.0

    proj = tmp_path / "elec_proj"
    (proj / "pcb").mkdir(parents=True)
    pcb = "\n".join(
        [
            _wl("DOCHEAD", None, 1, {"docType": "FOOTPRINT", "uuid": "fp3"}),
            _wl("META", "META", 2, {"title": "SOT23"}),
            _wl("PAD", "p1", 3, {"num": "1", "layerId": 1, "width": 20, "height": 20}),
            _wl("PAD", "p2", 4, {"num": "2", "layerId": 1, "width": 20, "height": 20}),
            _wl("DOCHEAD", None, 10, {"docType": "PCB", "uuid": "pcb1"}),
            # USBLC6 on VBUS_EXT without OR diode wired to it, while an unrelated BAT54A exists elsewhere!
            _wl("COMPONENT", "u_esd", 11, {"layerId": 1, "attrs": {"Designator": "U1", "Value": "USBLC6-2SC6", "Footprint": "fp3", "Add into BOM": True}}),
            _wl("PAD_NET", json.dumps(["PAD_NET", "u_esd", "1", "p1"]), 12, {"padNet": "VBUS_EXT"}),
            _wl("COMPONENT", "d_unrelated", 13, {"layerId": 1, "attrs": {"Designator": "D1", "Value": "BAT54A", "Footprint": "fp3", "Add into BOM": True}}),
            _wl("PAD_NET", json.dumps(["PAD_NET", "d_unrelated", "1", "p1"]), 14, {"padNet": "GATE_DRV"}),
            # TPS54202 directly on USB_VBUS, with an unrelated Schottky also touching USB_VBUS
            _wl("COMPONENT", "u_buck", 15, {"layerId": 1, "attrs": {"Designator": "U2", "Value": "TPS54202", "Footprint": "fp3", "Add into BOM": True}}),
            _wl("PAD_NET", json.dumps(["PAD_NET", "u_buck", "1", "p1"]), 16, {"padNet": "USB_VBUS"}),
            _wl("COMPONENT", "d_vbus", 17, {"layerId": 1, "attrs": {"Designator": "D2", "Value": "SS34", "Footprint": "fp3", "Add into BOM": True}}),
            _wl("PAD_NET", json.dumps(["PAD_NET", "d_vbus", "1", "p1"]), 18, {"padNet": "USB_VBUS"}),
            _wl("PAD_NET", json.dumps(["PAD_NET", "d_vbus", "2", "p2"]), 19, {"padNet": "EXT_IN"}),
            # AGND + GND with ONLY a DNP 0R resistor and a populated 100k resistor -> MUST fail ELEC-08!
            _wl("COMPONENT", "r_dnp", 20, {"layerId": 1, "attrs": {"Designator": "R1", "Value": "0R", "Footprint": "fp3", "Add into BOM": False}}),
            _wl("PAD_NET", json.dumps(["PAD_NET", "r_dnp", "1", "p1"]), 21, {"padNet": "AGND"}),
            _wl("PAD_NET", json.dumps(["PAD_NET", "r_dnp", "2", "p2"]), 22, {"padNet": "GND"}),
            _wl("COMPONENT", "r_100k", 23, {"layerId": 1, "attrs": {"Designator": "R2", "Value": "100k 1%", "Footprint": "fp3", "Add into BOM": True}}),
            _wl("PAD_NET", json.dumps(["PAD_NET", "r_100k", "1", "p1"]), 24, {"padNet": "AGND"}),
            _wl("PAD_NET", json.dumps(["PAD_NET", "r_100k", "2", "p2"]), 25, {"padNet": "GND"}),
        ]
    )
    (proj / "pcb" / "b.epcb2").write_text(pcb + "\n", encoding="utf-8")
    s3_cfg = tmp_path / "s3.json"
    s3_cfg.write_text(
        json.dumps(
            {
                "z_axis_stacks": [
                    {
                        "name": "CustomMarginStack",
                        "female_header_h_mm": 5.7,
                        "female_header_tol_mm": 0.15,
                        "male_plastic_h_mm": 2.5,
                        "male_plastic_tol_mm": 0.15,
                        "pogo_free_h_mm": 9.5,
                        "pogo_bottom_out_h_mm": 7.5,
                        "min_crush_margin_mm": 0.60,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    snap = load_project(proj)
    gate = run_elec_mech_gate(snap, stage3_config_path=s3_cfg)
    rule_ids = {f.rule_id for f in gate.findings}
    assert {"ELEC-03", "ELEC-02", "ELEC-08", "MECH-01"}.issubset(rule_ids)


def test_firmware_empty_fail_closed_quoted_yaml_c_defines_json_and_symbol_word_boundary(tmp_path: Path) -> None:
    # Empty firmware file must fail G3B-FIRMWARE (never vacuous PASS)
    empty_fw = tmp_path / "empty.yaml"
    empty_fw.write_text("# comment only\nesphome:\n  name: empty\n", encoding="utf-8")
    c2_snap = load_project(CASES_DIR / "case2_pwm_fan_v5_autofix" / "project")
    g_empty = run_firmware_gate(c2_snap, empty_fw)
    assert g_empty.status == "FAIL"

    # Quoted YAML pins + XIAO D-pin alias + list-item `- pin: "GPIO19"`
    yml = tmp_path / "quoted.yaml"
    yml.write_text(
        'esp32:\n  board: seeed_xiao_esp32s3\ni2c:\n  sda: "D4"\n  scl: \'GPIO6\'\n'
        'switch:\n  - platform: gpio\n    pin: "GPIO19"\nsensor:\n  - platform: sht4x\n    address: "0x44"\n',
        encoding="utf-8",
    )
    yspec = parse_firmware_spec(yml)
    assert yspec.i2c_sda_gpio == 5 and yspec.i2c_scl_gpio == 6 and 19 in yspec.gpios
    assert yspec.i2c_addresses == [(0x44, "sht4x")]

    # C header: non-pin macros ignored, parenthesized & XIAO_D* SDA/SCL swap parsed, block comments stripped
    hdr = tmp_path / "pins.h"
    hdr.write_text(
        "/*\n#define PIN_FAKE 99\n*/\n"
        "#define BUFFER_LEN 64\n#define PWM_FREQ 25000\n#define ADC_BITS 12\n#define LED_COUNT 16\n#define ENABLE_DEBUG 1\n"
        "#define I2C_SDA_PIN XIAO_D5\n#define I2C_SCL_PIN (6)\n",
        encoding="utf-8",
    )
    cspec = parse_firmware_spec(hdr)
    assert set(cspec.gpios.keys()) == {6}
    assert cspec.i2c_sda_gpio == 6 and cspec.i2c_scl_gpio == 6

    # JSON pinmap: uses_usb_serial_jtag=false must be False, and "ESP32_S3_GPIO19" must extract 19 (not 32!)
    js = tmp_path / "pins.json"
    js.write_text(
        json.dumps(
            {
                "board": "esp32-s3",
                "uses_usb_serial_jtag": False,
                "pins": {"i2c_sda": "ESP32_S3_GPIO19", "i2c_scl": "GPIO20"},
            }
        ),
        encoding="utf-8",
    )
    jspec = parse_firmware_spec(js)
    assert jspec.uses_usb_serial_jtag is False
    assert set(jspec.gpios.keys()) == {19, 20}
    assert jspec.i2c_sda_gpio == 19 and jspec.i2c_scl_gpio == 20


def test_llm_api_key_redaction_header_thought_parts_and_verdict_block(tmp_path: Path) -> None:
    # Non-greedy JSON extraction when multiple fenced blocks or trailing {={Value}} prose exist
    messy = '```json\n{"summary": "ok", "verdict_recommendation": "BLOCK", "findings": []}\n```\nNote: attr `={Value}` in `{foo}`.'
    parsed = _extract_json_object(messy)
    assert parsed["verdict_recommendation"] == "BLOCK"

    c2_snap = load_project(CASES_DIR / "case2_pwm_fan_v5_autofix" / "project")
    secret = "SUPER_SECRET_GEMINI_KEY_998877"
    captured_urls: list[str] = []
    captured_headers: list[dict] = []

    def _gemini_post(url: str, headers: dict, body: dict, timeout: int) -> dict:
        captured_urls.append(url)
        captured_headers.append(headers)
        return {
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {"thought": True, "text": "Let me think about {invalid json..."},
                            {"text": '{"summary":"critical risk","verdict_recommendation":"BLOCK","findings":[]}'},
                        ]
                    }
                }
            ]
        }

    findings, rec = run_llm_stage3_review(
        c2_snap,
        LlmConfig(vendor="gemini", model="gemini-2.5-pro", api_key=secret),
        http_post=_gemini_post,
    )
    assert secret not in captured_urls[0], "Gemini API key leaked in URL query string!"
    assert captured_headers[0].get("x-goog-api-key") == secret
    assert rec.status == "OK"
    assert any(f.severity == "P0" for f in findings), "verdict_recommendation=BLOCK with empty findings failed open!"

    # Exception containing secret key must be redacted in LlmReviewRecord.error
    def _failing_post(url: str, headers: dict, body: dict, timeout: int) -> dict:
        raise RuntimeError(f"HTTP 401 for key={secret}")

    _, err_rec = run_llm_stage3_review(
        c2_snap,
        LlmConfig(vendor="gemini", api_key=secret),
        http_post=_failing_post,
    )
    assert err_rec.status == "ERROR" and secret not in (err_rec.error or "")


def test_detector_ranking_doctor_connected_cli_ratlines_object_and_case3_real_41140_format(tmp_path: Path) -> None:
    # 1. Empty LOCALAPPDATA must not inject relative ./Programs candidate
    rel_prog = Path("Programs") / "lceda-pro"
    with patch.dict("os.environ", {"LOCALAPPDATA": ""}, clear=False):
        cands = _candidate_paths()
        assert all(p.is_absolute() and not str(p).endswith(str(rel_prog / "lceda-pro.exe")) for _, _, p, _ in cands)

    # 2. Valid 4.1.140 off-PATH must outrank outdated 4.1.50 on-PATH.
    # Place executables under a parent directory containing "old" (mirroring
    # macOS /private/var/folders/...) so fragile full-path substring checks fail.
    cand_dir = tmp_path / "folders"
    cand_dir.mkdir()
    old_exe = cand_dir / "old_lceda.exe"
    new_exe = cand_dir / "new_lceda.exe"
    old_exe.write_bytes(b"MZ")
    new_exe.write_bytes(b"MZ")

    def _mock_run(exe: str, args: list[str], timeout: int = 20) -> tuple[int, str, str]:
        exe_path = Path(exe).resolve()
        if exe_path == old_exe.resolve():
            return 0, "JLCEDA Pro 4.1.50\nUsage: doctor", ""
        if exe_path == new_exe.resolve():
            return 0, "JLCEDA Pro 4.1.140\nUsage: doctor", ""
        raise AssertionError(f"Unexpected executable invoked: {exe}")

    with patch(
        "lceda_fabgate.eda_detector._candidate_paths",
        return_value=[
            ("lceda-pro", "mainland", old_exe, True),
            ("lceda-pro", "mainland", new_exe, False),
        ],
    ), patch("lceda_fabgate.eda_detector._run_cli", side_effect=_mock_run):
        det = detect_eda_client()
        assert det.ok is True and det.version == "4.1.140"

    # 3. probe_doctor must return ok=False when connected=False
    fake_cli = EdaClientInfo(
        ok=True,
        distribution="lceda-pro",
        edition="mainland",
        executable=str(new_exe),
        version="4.1.140",
        cli_capable=True,
        min_version_ok=True,
    )
    with patch(
        "lceda_fabgate.eda_detector._run_cli",
        return_value=(0, '{"ok":true,"value":{"connected":false,"versionMatch":false}}', ""),
    ):
        doc_res = probe_doctor(fake_cli)
        assert doc_res.connected is False and doc_res.ok is False

    # 4. EdaCliRunner.run_cold_reopen_drc must fail closed on non-zero ratline object or incomplete checkDetailed
    runner = EdaCliRunner(client=fake_cli)
    eprj = tmp_path / "b.eprj3"
    eprj.write_text('{"name":"B"}', encoding="utf-8")
    with patch.object(runner, "open_headless_session", return_value="s1"), patch.object(
        runner, "close_session", return_value=True
    ), patch.object(
        runner,
        "invoke_js",
        return_value={
            "schCheckedCount": 1,
            "schErrors": [],
            "pcbChecked": True,
            "repourOk": True,
            "ratlineTotal": 3,
            "pcbDrcRaw": True,
            "pcbDetailedCount": 0,
            "pcbDetailedState": "incomplete",
            "pcbFailedItems": 1,
        },
    ):
        g5 = runner.run_cold_reopen_drc(eprj)
        assert g5.status == "FAIL"

    # 5. Reporting double-minus & pipe-escaping check
    rep = FabGateReport(
        project_name="Demo",
        project_path="p",
        fabgate_version="0.5.0",
        gates=[GateResult(gate_id="G1", title="Title|Pipe", status="FAIL")],
        autofix=AutofixSummary(
            source_path="s",
            copy_path="c",
            source_sha256="a" * 64,
            copy_before_sha256="b" * 64,
            copy_after_sha256="c" * 64,
            before_p0_count=2,
            after_p0_count=5,
            actions=[AutofixAction(fix_id="F1", rule_id="R1", target_file="f", description="A | B\nC")],
        ),
    )
    md = render_markdown_report(rep)
    assert "--" not in md.split("Δ =")[1].splitlines()[0]

    # 6. Case 3 must have an authentic .eprj3 manifest and pass strict official format validate (including .ecfg!) when CLI exists
    c3_proj = CASES_DIR / "case3_defect_injection" / "project"
    assert list(c3_proj.glob("*.eprj3")), "Case 3 lacks an authentic .eprj3 project manifest!"
    live_runner = EdaCliRunner()
    if live_runner.available:
        for doc_f in sorted(c3_proj.rglob("*")):
            if doc_f.suffix.lower() in {".esch2", ".epcb2", ".epan2", ".ecfg"}:
                fv = live_runner.format_validate(doc_f, lenient=False)
                assert fv["ok"] is True, f"Case 3 {doc_f.name} failed strict format validate: {fv}"


def test_autofix_cold_reopen_mfg_export_failure_fails_closed(tmp_path: Path) -> None:
    proj = tmp_path / "clean_proj"
    (proj / "sch").mkdir(parents=True)
    (proj / "sch" / "s1.esch2").write_text(
        '{"type":"DOCHEAD","ticket":1}||{"docType":"SCH_PAGE","uuid":"s1"}|\n'
        '{"type":"COMPONENT","ticket":2,"id":"c1"}||{"x":100,"y":100,"attrs":{"Designator":"R1","Value":"10k","Supplier Part":"C25804"}}|\n',
        encoding="utf-8",
    )
    from lceda_fabgate.pipeline import run_autofix_pipeline

    with (
        patch.object(EdaCliRunner, "available", property(lambda self: True)),
        patch.object(EdaCliRunner, "export_manufacture_artifacts", side_effect=RuntimeError("headless export boom")),
        patch.object(
            EdaCliRunner,
            "run_cold_reopen_drc",
            return_value=GateResult(gate_id="G5-COLD-REOPEN-DRC", title="Cold Reopen", status="PASS"),
        ),
    ):
        _, after = run_autofix_pipeline(
            proj,
            out_dir=tmp_path / "out_fail_closed",
            probe_eda=False,
            run_cold_reopen=True,
        )
    assert after.release_verdict == "RELEASE_BLOCKED"
    assert any(f.rule_id == "CAM-00-MFG-EXPORT-FAILED" for g in after.gates for f in g.findings)
