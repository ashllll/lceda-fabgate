"""Regression tests closing every concrete P0/P1/P2 defect found in the Round-2 fresh-context blind audit."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from lceda_fabgate.benchmark import CaseRunOutcome, VendorBenchmarkResult, aggregate_vendor_matrix
from lceda_fabgate.cam_dfm_gate import (
    _finding_matches_deviation,
    parse_gerber_shapes,
    run_cam_dfm_gate,
)
from lceda_fabgate.cli import main as cli_main
from lceda_fabgate.cli_runner import EdaCliRunner
from lceda_fabgate.datasheet_gate import _matches_pdf_filename, run_datasheet_gate
from lceda_fabgate.eda_detector import _parse_json_envelope, probe_doctor
from lceda_fabgate.elec_mech_gate import _parse_resistance_ohms, run_elec_mech_gate
from lceda_fabgate.firmware_gate import parse_firmware_spec, run_firmware_gate
from lceda_fabgate.llm_reviewer import LlmConfig, _extract_json_object, run_llm_stage3_review
from lceda_fabgate.models import Deviation, EdaClientInfo, FabGateReport, Finding, GateResult
from lceda_fabgate.pipeline import run_autofix_pipeline
from lceda_fabgate.reporting import render_markdown_report
from lceda_fabgate.safe_autofix import apply_safe_autofix
from lceda_fabgate.sch_gate import run_schematic_gate
from lceda_fabgate.smt_filter import _exclusion_reason, _expand_designator_token, filter_cpl_to_smt_only
from lceda_fabgate.wal_parser import (
    ComponentMeta,
    _polygon_path_bbox_mil,
    fold_wal_stream,
    load_project,
    parse_wal_line,
)


def test_wal_arc_and_rect_bbox_duplicate_dochead_tombstone_multipart_and_scalar_pipe(tmp_path: Path) -> None:
    # 1. ARC sweep angle must NOT shift (x, y) pairs; R rectangle height must NOT double
    arc_bbox = _polygon_path_bbox_mil([[-29.528, 0, "ARC", -180, 29.528, 0, "ARC", -180, -29.528, 0]])
    assert arc_bbox is not None
    assert arc_bbox[0] >= -31.0 and arc_bbox[2] <= 31.0 and arc_bbox[1] >= -31.0 and arc_bbox[3] <= 31.0

    rect_bbox = _polygon_path_bbox_mil(["R", 0, 100, 200, 50, 0, 0])
    assert rect_bbox == (0.0, 50.0, 200.0, 100.0)

    # 2. Quoted scalar string containing '|' must parse cleanly
    hdr, pl = parse_wal_line('{"type":"NOTE","ticket":1}||"a|b"|')
    assert hdr["type"] == "NOTE" and pl == "a|b"

    # 3. Tombstone in second duplicate DOCHEAD UUID block must NOT resurrect record from first block
    wal_dup = "\n".join(
        [
            '{"type":"DOCHEAD","ticket":10}||{"docType":"FOOTPRINT","uuid":"fp1"}|',
            '{"type":"PAD","ticket":5,"id":"e1"}||{"layerId":1,"num":"1"}|',
            '{"type":"DOCHEAD","ticket":20}||{"docType":"FOOTPRINT","uuid":"fp1"}|',
            '{"type":"PAD","ticket":15,"id":"e1"}|||',
        ]
    )
    doc = fold_wal_stream(wal_dup, "dup.epcb2")
    assert len(doc.subdocs_by_type("FOOTPRINT")["fp1"].by_type("PAD")) == 0

    # 4. Multi-unit schematic symbols U1A+U1B + PCB U1 deduplicate to one authoritative U1;
    #    top-level PCB "footprint" is read; empty child ATTR does not shadow DEVICE "Add into BOM": "no"
    proj = tmp_path / "p_wal"
    (proj / "sch").mkdir(parents=True)
    (proj / "pcb").mkdir(parents=True)
    (proj / "sch" / "s1.esch2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"DEVICE","uuid":"dev_dnp"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"DNP_R","attributes":{"Add into BOM":"no","Convert to PCB":"no"}}|',
                '{"type":"DOCHEAD","ticket":2}||{"docType":"SCH_PAGE","uuid":"s1"}|',
                '{"type":"COMPONENT","ticket":3,"id":"c_u1a"}||{"partId":"OP.1","x":100,"y":100,"attrs":{"Designator":"U1A","Value":"LM358"}}|',
                '{"type":"COMPONENT","ticket":4,"id":"c_u1b"}||{"partId":"OP.2","x":200,"y":100,"attrs":{"Designator":"U1B","Value":"LM358"}}|',
                '{"type":"COMPONENT","ticket":5,"id":"c_dnp"}||{"x":300,"y":100,"attrs":{"Designator":"R9","Device":"dev_dnp"}}|',
                '{"type":"ATTR","ticket":6,"id":"a_empty_bom"}||{"parentId":"c_dnp","key":"Add into BOM","value":""}|',
                '{"type":"ATTR","ticket":7,"id":"a_empty_pcb"}||{"parentId":"c_dnp","key":"Convert to PCB","value":""}|',
            ]
        ),
        encoding="utf-8",
    )
    (proj / "pcb" / "b1.epcb2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp_soic"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"SOIC-8"}|',
                '{"type":"PAD","ticket":2,"id":"e1"}||{"layerId":1,"num":"1","centerX":0,"centerY":0,"defaultPad":{"padType":"RECT","width":20,"height":20}}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"PCB","uuid":"p1"}|',
                '{"type":"COMPONENT","ticket":11,"id":"p_u1"}||{"layerId":1,"x":100,"y":100,"footprint":"fp_soic","attrs":{"Designator":"U1"}}|',
            ]
        ),
        encoding="utf-8",
    )
    snap = load_project(proj)
    auth_des = [c.designator for c in snap.authoritative_components()]
    assert auth_des.count("U1") == 1 and "U1A" not in auth_des and "U1B" not in auth_des
    assert len(snap.placed_pads) == 1 and snap.placed_pads[0].designator == "U1"
    r9 = next(c for c in snap.sch_components if c.designator == "R9")
    assert r9.add_into_bom is False and r9.add_into_pcb is False


def test_sch_gate_domain_authority_duplicate_multipart_and_graphic_lines(tmp_path: Path) -> None:
    proj = tmp_path / "sch_r2"
    (proj / "sch").mkdir(parents=True)
    (proj / "pcb").mkdir(parents=True)
    # Schematic SYMBOL has pins {1, 2, 3}, while PCB has stale SYMBOL with {1, 2} & FOOTPRINT with {1, 2} -> MUST fire SCH-PIN2PAD-01!
    (proj / "sch" / "s1.esch2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"SYMBOL","uuid":"sym1"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"S1","docType":2}|',
                '{"type":"PIN","ticket":2,"id":"p1"}||{"x":0,"y":0}|',
                '{"type":"ATTR","ticket":3,"id":"a1"}||{"parentId":"p1","key":"Pin Number","value":"1"}|',
                '{"type":"PIN","ticket":4,"id":"p2"}||{"x":0,"y":10}|',
                '{"type":"ATTR","ticket":5,"id":"a2"}||{"parentId":"p2","key":"Pin Number","value":"2"}|',
                '{"type":"PIN","ticket":6,"id":"p3"}||{"x":0,"y":20}|',
                '{"type":"ATTR","ticket":7,"id":"a3"}||{"parentId":"p3","key":"Pin Number","value":"3"}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"SCH_PAGE","uuid":"s1"}|',
                '{"type":"COMPONENT","ticket":11,"id":"c1"}||{"partId":"S1.1","x":100,"y":100,"attrs":{"Designator":"U1A","Symbol":"sym1","Footprint":"fp1"}}|',
                '{"type":"COMPONENT","ticket":12,"id":"c2"}||{"partId":"S1.1","x":200,"y":100,"attrs":{"Designator":"U1A","Symbol":"sym1","Footprint":"fp1"}}|',
                '{"type":"WIRE","ticket":13,"id":"w1"}||{"zIndex":1}|',
                # Graphic diagonal LINE with NO lineGroup must NOT fire SCH-WR-03/SCH-GRID-WIRE-01
                '{"type":"LINE","ticket":14,"id":"l_gfx"}||{"startX":10,"startY":10,"endX":33,"endY":44}|',
            ]
        ),
        encoding="utf-8",
    )
    (proj / "pcb" / "b1.epcb2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":99}||{"docType":"SYMBOL","uuid":"sym1"}|',
                '{"type":"META","ticket":99,"id":"META"}||{"title":"S1","docType":2}|',
                '{"type":"PIN","ticket":1,"id":"p1"}||{"x":0,"y":0}|',
                '{"type":"ATTR","ticket":2,"id":"a1"}||{"parentId":"p1","key":"Pin Number","value":"1"}|',
                '{"type":"PIN","ticket":3,"id":"p2"}||{"x":0,"y":10}|',
                '{"type":"ATTR","ticket":4,"id":"a2"}||{"parentId":"p2","key":"Pin Number","value":"2"}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"FOOTPRINT","uuid":"fp1"}|',
                '{"type":"META","ticket":10,"id":"META"}||{"title":"FP1"}|',
                '{"type":"PAD","ticket":11,"id":"e1"}||{"layerId":1,"num":"1","centerX":0,"centerY":0,"defaultPad":{"padType":"RECT","width":20,"height":20}}|',
                '{"type":"PAD","ticket":12,"id":"e2"}||{"layerId":1,"num":"2","centerX":40,"centerY":0,"defaultPad":{"padType":"RECT","width":20,"height":20}}|',
                '{"type":"DOCHEAD","ticket":20}||{"docType":"PCB","uuid":"p1"}|',
                '{"type":"COMPONENT","ticket":21,"id":"p_u1"}||{"layerId":1,"x":100,"y":100,"footprint":"fp1","attrs":{"Designator":"U1"}}|',
                '{"type":"COMPONENT","ticket":22,"id":"p_u1_dup"}||{"layerId":1,"x":200,"y":100,"footprint":"fp1","attrs":{"Designator":"U1"}}|',
            ]
        ),
        encoding="utf-8",
    )
    gate = run_schematic_gate(load_project(proj))
    rules = {f.rule_id for f in gate.findings}
    assert "SCH-PIN2PAD-01" in rules
    assert any(f.category == "sch_duplicate_designator" for f in gate.findings)
    assert any(f.category == "pcb_duplicate_designator" for f in gate.findings)
    assert not any(o.rule_id in {"SCH-WR-03", "SCH-GRID-WIRE-01"} for o in gate.observations)


def test_cam_lpc_negative_margin_annular_area_g04_inline_deviation_strict_pour_min_and_via_euclidean(
    tmp_path: Path,
) -> None:
    # 1. Tiny %LPC*% circle MUST NOT clear a larger NPTH keepout radius!
    gtl = (
        "%FSLAX44Y44*%%MOMM*%\n"
        "%ADD10C,0.2000*%\n"
        "G36*X0000000Y0000000D02*X0200000Y0000000D01*X0200000Y0200000D01*X0000000Y0200000D01*X0000000Y0000000D01*G37*\n"
        "%LPC*%\n"
        "D10*X0100000Y0100000D03*\n"
        "M02*\n"
    )
    shapes, _ = parse_gerber_shapes(gtl, "Gerber_TopLayer.GTL")
    assert shapes and shapes[0].contains_point(10.0, 10.0, margin_mm=1.82) is True

    # 2. Annular aperture must NOT double-subtract hole area
    ann, _ = parse_gerber_shapes("G04 inline*%FSLAX44Y44*%%MOMM*%%ADD10C,1.0000X0.8000*%D10*X0100000Y0100000D03*M02*", "GTP")
    assert len(ann) == 1 and abs(ann[0].area_mm2 - (3.14159265 * (0.25 - 0.16))) < 0.01

    # 3. Deviation matching must be strict on net and location (no reverse f.location in d_loc!)
    dev = Deviation("CAM-05", "Gerber_TopSolderMaskLayer.GTS (30.0, 20.0)", "GND", "0.3mm", "reason", "retest")
    unrelated = Finding("CAM-05", "P0", "via_mask", "msg", location="Gerber_TopSolderMaskLayer.GTS", net=None)
    assert _finding_matches_deviation(unrelated, dev) is False

    # 4. CAM-04 min(overlapping_gnds) + CAM-13 Euclidean corner check + CAM-11 diagonal stroke check
    proj = tmp_path / "cam_r2"
    (proj / "pcb").mkdir(parents=True)
    (proj / "pcb" / "b1.epcb2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp1"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"R0603"}|',
                '{"type":"PAD","ticket":2,"id":"e1"}||{"layerId":1,"num":"1","centerX":0,"centerY":0,"defaultPad":{"padType":"RECT","width":39.3701,"height":39.3701},"topPasteExpansion":0}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"PCB","uuid":"p1"}|',
                '{"type":"COMPONENT","ticket":11,"id":"p_r1"}||{"layerId":1,"x":393.701,"y":393.701,"footprint":"fp1","attrs":{"Designator":"R1"}}|',
                # Via at (10.62, 10.62) mm -> outside 1.0x1.0 mm pad corner by hypot(0.12, 0.12) = 0.170 > 0.13 mm!
                '{"type":"VIA","ticket":12,"id":"v1"}||{"centerX":418.110,"centerY":418.110,"holeDiameter":11.811,"netName":"GND"}|',
                # PGND order=1 overlaps VIN order=2, while larger GND is order=3 -> CAM-04 MUST catch VIN swallowed by PGND!
                '{"type":"POUR","ticket":13,"id":"p_pgnd"}||{"layerId":1,"netName":"PGND","name":"PGND","order":1,"path":[["R",0,500,500,500,0,0]]}|',
                '{"type":"POUR","ticket":14,"id":"p_vin"}||{"layerId":1,"netName":"VIN_12V","name":"VIN","order":2,"path":[["R",50,200,150,150,0,0]]}|',
                '{"type":"POUR","ticket":15,"id":"p_gnd"}||{"layerId":1,"netName":"GND","name":"GND","order":3,"path":[["R",0,1000,1000,1000,0,0]]}|',
            ]
        ),
        encoding="utf-8",
    )
    gdir = tmp_path / "gerber_silk"
    gdir.mkdir()
    (gdir / "Gerber_TopSilkscreenLayer.GTO").write_text(
        "%FSLAX44Y44*%%MOMM*%%ADD10C,0.1500*%D10*X0000000Y0000000D02*X0100000Y0100000D01*M02*", encoding="utf-8"
    )
    (gdir / "Gerber_TopSolderMaskLayer.GTS").write_text(
        "%FSLAX44Y44*%%MOMM*%%ADD10R,1.0000X1.0000*%D10*X0010000Y0090000D03*M02*", encoding="utf-8"
    )
    gate = run_cam_dfm_gate(load_project(proj), gerber_dir=gdir)
    assert any(f.rule_id == "CAM-04" for f in gate.findings)
    assert not any(f.rule_id == "CAM-13-VIA-IN-PAD" for f in gate.findings)
    assert not any(o.rule_id == "CAM-11-SILK-ON-MASK" for o in gate.observations)


def test_autofix_zip_guard_clone_toplevel_fp_dup_ticket_and_pgnd_pour_order(tmp_path: Path) -> None:
    # 1. Binary .zip archive guard (not just .epro2)
    zpath = tmp_path / "board.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("pcb/PCB1.epcb2", '{"type":"DOCHEAD","ticket":1}||{"docType":"PCB"}|\n')
    with pytest.raises(ValueError, match="archive"):
        apply_safe_autofix(zpath, out_dir=tmp_path / "z_out")

    # 2. Clone updates top-level "footprint", duplicate DOCHEAD ticket inversion fixed, PGND overlapping VIN elevated
    proj = tmp_path / "af_r2"
    (proj / "pcb").mkdir(parents=True)
    (proj / "pcb" / "PCB1.epcb2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp_shared"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"C0603"}|',
                '{"type":"PAD","ticket":2,"id":"e1"}||{"layerId":1,"num":"1","centerX":0,"centerY":0,"defaultPad":{"padType":"RECT","width":30,"height":30},"topPasteExpansion":0}|',
                # Duplicate DOCHEAD footprint block where block 1 has ticket=100, block 2 has ticket=10
                '{"type":"DOCHEAD","ticket":100}||{"docType":"FOOTPRINT","uuid":"fp_dup"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"POGO"}|',
                '{"type":"PAD","ticket":100,"id":"e1"}||{"layerId":1,"num":"1","centerX":0,"centerY":0,"defaultPad":{"padType":"ELLIPSE","width":50,"height":50},"topPasteExpansion":-3937.008,"pasteMaskEnabled":true}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"FOOTPRINT","uuid":"fp_dup"}|',
                '{"type":"META","ticket":10,"id":"META"}||{"title":"POGO"}|',
                '{"type":"DOCHEAD","ticket":20}||{"docType":"PCB","uuid":"p1"}|',
                '{"type":"COMPONENT","ticket":21,"id":"p_c1"}||{"layerId":1,"x":100,"y":100,"footprint":"fp_shared","attrs":{"Designator":"C1","Add into BOM":"yes"}}|',
                '{"type":"COMPONENT","ticket":22,"id":"p_c99"}||{"layerId":1,"x":300,"y":100,"footprint":"fp_shared","attrs":{"Designator":"C99","Add into BOM":"no"}}|',
                '{"type":"ATTR","ticket":23,"id":"a_c99_fp"}||{"parentId":"p_c99","key":"Footprint","value":"fp_shared"}|',
                '{"type":"COMPONENT","ticket":24,"id":"p_pg1"}||{"layerId":1,"x":500,"y":100,"footprint":"fp_dup","attrs":{"Designator":"PG1","FootprintName":"POGO-TH"}}|',
                '{"type":"POUR","ticket":25,"id":"p_pgnd"}||{"layerId":1,"netName":"PGND","name":"PGND","order":1,"path":[["R",0,500,500,500,0,0]]}|',
                '{"type":"POUR","ticket":26,"id":"p_vin"}||{"layerId":1,"netName":"VIN_12V","name":"VIN","order":5,"path":[["R",50,200,150,150,0,0]]}|',
                '{"type":"POUR","ticket":27,"id":"p_gnd"}||{"layerId":1,"netName":"GND","name":"GND","order":2,"path":[["R",600,1000,900,1000,0,0]]}|',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    out = tmp_path / "af_r2_out"
    apply_safe_autofix(proj, out_dir=out)
    snap_after = load_project(out / "copy" / proj.name)
    cam_after = run_cam_dfm_gate(snap_after)
    assert not any(f.rule_id in {"CAM-02", "CAM-04"} for f in cam_after.findings), [
        (f.rule_id, f.message) for f in cam_after.findings
    ]
    # Top-level COMPONENT.payload["footprint"] on p_c99 must also be updated!
    c99_rec = next(r for r in snap_after.pcb_documents()[0].by_type("COMPONENT") if r.record_id == "p_c99")
    assert c99_rec.payload["footprint"] != "fp_shared"


def test_smt_nc_exclusion_range_expansion_and_offline_gerber_carry_forward(tmp_path: Path) -> None:
    assert _exclusion_reason({"Designator": "R9", "Comment": "NC", "Value": "NC", "Device": "R0603", "Footprint": "R0603"}, {}) is not None
    assert _expand_designator_token("R1-C3") == ["R1-C3"]
    assert _expand_designator_token("R01-R03") == ["R01", "R02", "R03"]

    bom = tmp_path / "bom.csv"
    bom.write_text('Designator,Footprint,Comment\n"R1 - R3",R0603,10k\nR9,R0603,NC\n', encoding="utf-8")
    cpl = tmp_path / "cpl.csv"
    cpl.write_text(
        "Designator,Mid X,Mid Y,Layer,Rotation,Footprint,Comment\n"
        "R1,1mm,1mm,Top,0,R0603,10k\n"
        "R2,2mm,1mm,Top,0,R0603,10k\n"
        "R3,3mm,1mm,Top,0,R0603,10k\n"
        "R9,4mm,1mm,Top,0,R0603,NC\n",
        encoding="utf-8",
    )
    res, gate = filter_cpl_to_smt_only(cpl, output_csv=tmp_path / "smt.csv", bom_path=bom)
    assert gate.status == "PASS" and [r["Designator"] for r in res.smt_only_rows] == ["R1", "R2", "R3"]

    # Offline run_autofix_pipeline MUST carry forward unfixed non-autofixable CAM-05!
    proj = tmp_path / "cam05_proj"
    (proj / "pcb").mkdir(parents=True)
    (proj / "pcb" / "b1.epcb2").write_text('{"type":"DOCHEAD","ticket":1}||{"docType":"PCB","uuid":"p1"}|\n', encoding="utf-8")
    gdir = tmp_path / "cam05_gerber"
    gdir.mkdir()
    (gdir / "Drill_PTH_Through.DRL").write_text("M48\nMETRIC\nT01C0.300\n%\nT01\nX10.000Y10.000\nM30\n", encoding="utf-8")
    (gdir / "Gerber_TopSolderMaskLayer.GTS").write_text(
        "%FSLAX44Y44*%%MOMM*%%ADD10R,1.2000X1.0000*%D10*X0100000Y0100000D03*M02*", encoding="utf-8"
    )
    before, after = run_autofix_pipeline(proj, out_dir=tmp_path / "cam05_out", gerber_dir=gdir, probe_eda=False)
    assert before.total_p0_findings == 1 and after.total_p0_findings == 1
    assert after.release_verdict == "RELEASE_BLOCKED"


def test_elec_milliohm_elec03_anode_elec08_unparseable_and_stage3_invalid_schema(tmp_path: Path) -> None:
    assert abs((_parse_resistance_ohms("10mΩ") or 0.0) - 0.01) < 1e-9
    assert abs((_parse_resistance_ohms("10MΩ") or 0.0) - 1e7) < 1e-3

    # USBLC6 on VBUS_EXT with BAT54C anode (pin 1) + USB connector MUST STILL fire ELEC-03;
    # R_BAD="100K_0402" MUST NOT satisfy ELEC-08!
    proj = tmp_path / "elec_r2"
    (proj / "pcb").mkdir(parents=True)
    (proj / "pcb" / "b1.epcb2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp2"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"SOT23"}|',
                '{"type":"PAD","ticket":2,"id":"e1"}||{"layerId":1,"num":"1","centerX":0,"centerY":0,"defaultPad":{"padType":"RECT","width":20,"height":20}}|',
                '{"type":"PAD","ticket":3,"id":"e2"}||{"layerId":1,"num":"2","centerX":20,"centerY":0,"defaultPad":{"padType":"RECT","width":20,"height":20}}|',
                '{"type":"PAD","ticket":4,"id":"e3"}||{"layerId":1,"num":"3","centerX":10,"centerY":20,"defaultPad":{"padType":"RECT","width":20,"height":20}}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"PCB","uuid":"p1"}|',
                '{"type":"COMPONENT","ticket":11,"id":"p_d1"}||{"layerId":1,"x":100,"y":100,"footprint":"fp2","attrs":{"Designator":"D1","Manufacturer Part":"USBLC6-2SC6"}}|',
                '{"type":"COMPONENT","ticket":12,"id":"p_d2"}||{"layerId":1,"x":200,"y":100,"footprint":"fp2","attrs":{"Designator":"D2","Manufacturer Part":"BAT54C"}}|',
                '{"type":"COMPONENT","ticket":13,"id":"p_r1"}||{"layerId":1,"x":300,"y":100,"footprint":"fp2","attrs":{"Designator":"R1","Value":"100K_0402"}}|',
                '{"type":"PAD_NET","ticket":14,"id":"[\\"PAD_NET\\",\\"p_d1\\",\\"1\\",\\"e1\\"]"}||{"padNet":"VBUS_EXT"}|',
                '{"type":"PAD_NET","ticket":15,"id":"[\\"PAD_NET\\",\\"p_d2\\",\\"1\\",\\"e1\\"]"}||{"padNet":"VBUS_EXT"}|',
                '{"type":"PAD_NET","ticket":16,"id":"[\\"PAD_NET\\",\\"p_d2\\",\\"3\\",\\"e3\\"]"}||{"padNet":"VBUS_ESD"}|',
                '{"type":"PAD_NET","ticket":17,"id":"[\\"PAD_NET\\",\\"p_r1\\",\\"1\\",\\"e1\\"]"}||{"padNet":"AGND"}|',
                '{"type":"PAD_NET","ticket":18,"id":"[\\"PAD_NET\\",\\"p_r1\\",\\"2\\",\\"e2\\"]"}||{"padNet":"GND"}|',
            ]
        ),
        encoding="utf-8",
    )
    bad_cfg = tmp_path / "bad_s3.json"
    bad_cfg.write_text('{"keepout_corridors": [{"name": "broken"}]}', encoding="utf-8")
    gate = run_elec_mech_gate(load_project(proj), stage3_config_path=bad_cfg)
    rules = {f.rule_id for f in gate.findings}
    assert {"ELEC-03", "ELEC-08", "G3-00-INVALID-CONFIG"}.issubset(rules)


def test_firmware_multibus_yaml_deferred_c3_d_pins_usb_regex_and_per_bus_i2c_addr(tmp_path: Path) -> None:
    # 1. Multi-bus YAML with `- sda:` first + separate i2c_id buses sharing 0x44 must NOT collide
    yml = tmp_path / "multi.yaml"
    yml.write_text(
        "esp32:\n  board: seeed_xiao_esp32s3\n"
        "i2c:\n  - sda: GPIO5\n    scl: GPIO6\n    id: bus_a\n  - sda: GPIO8\n    scl: GPIO9\n    id: bus_b\n"
        "sensor:\n  - platform: sht4x\n    i2c_id: bus_a\n    address: 0x44\n  - platform: sht4x\n    i2c_id: bus_b\n    address: 0x44\n",
        encoding="utf-8",
    )
    spec = parse_firmware_spec(yml)
    assert len(spec.i2c_buses) == 2

    mb_proj = tmp_path / "mb_s3"
    (mb_proj / "pcb").mkdir(parents=True)
    (mb_proj / "pcb" / "mb.epcb2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp_mb"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"MOD"}|',
                '{"type":"PAD","ticket":2,"id":"p5"}||{"layerId":1,"num":"GPIO5","centerX":0,"centerY":0,"defaultPad":{"padType":"RECT","width":30,"height":30}}|',
                '{"type":"PAD","ticket":3,"id":"p6"}||{"layerId":1,"num":"GPIO6","centerX":50,"centerY":0,"defaultPad":{"padType":"RECT","width":30,"height":30}}|',
                '{"type":"PAD","ticket":4,"id":"p8"}||{"layerId":1,"num":"GPIO8","centerX":100,"centerY":0,"defaultPad":{"padType":"RECT","width":30,"height":30}}|',
                '{"type":"PAD","ticket":5,"id":"p9"}||{"layerId":1,"num":"GPIO9","centerX":150,"centerY":0,"defaultPad":{"padType":"RECT","width":30,"height":30}}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"PCB","uuid":"p_mb"}|',
                '{"type":"COMPONENT","ticket":11,"id":"c_mcu"}||{"layerId":1,"x":100,"y":100,"footprint":"fp_mb","attrs":{"Designator":"U1","Value":"ESP32-S3-WROOM-1"}}|',
                '{"type":"PAD_NET","ticket":12,"id":"[\\"PAD_NET\\",\\"c_mcu\\",\\"GPIO5\\",\\"p5\\"]"}||{"padNet":"I2C0_SDA"}|',
                '{"type":"PAD_NET","ticket":13,"id":"[\\"PAD_NET\\",\\"c_mcu\\",\\"GPIO6\\",\\"p6\\"]"}||{"padNet":"I2C0_SCL"}|',
                '{"type":"PAD_NET","ticket":14,"id":"[\\"PAD_NET\\",\\"c_mcu\\",\\"GPIO8\\",\\"p8\\"]"}||{"padNet":"I2C1_SDA"}|',
                '{"type":"PAD_NET","ticket":15,"id":"[\\"PAD_NET\\",\\"c_mcu\\",\\"GPIO9\\",\\"p9\\"]"}||{"padNet":"I2C1_SCL"}|',
            ]
        ),
        encoding="utf-8",
    )
    mb_gate = run_firmware_gate(load_project(mb_proj), yml)
    assert not any(f.rule_id == "FW-I2C-ADDR-01" for f in mb_gate.findings), mb_gate.findings

    # 2. Deferred ESP32-C3 D4/D5 (GPIO6/GPIO7) + LED+/LOAD- nets must NOT trigger FW-USB-PIN-01 or FW-I2C-SWAP-01
    proj = tmp_path / "c3_fw"
    (proj / "pcb").mkdir(parents=True)
    (proj / "pcb" / "b1.epcb2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp_hdr"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"HDR"}|',
                '{"type":"PAD","ticket":2,"id":"e5"}||{"layerId":12,"num":"5","centerX":0,"centerY":0,"defaultPad":{"padType":"ELLIPSE","width":40,"height":40}}|',
                '{"type":"PAD","ticket":3,"id":"e6"}||{"layerId":12,"num":"6","centerX":100,"centerY":0,"defaultPad":{"padType":"ELLIPSE","width":40,"height":40}}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"PCB","uuid":"p1"}|',
                '{"type":"COMPONENT","ticket":11,"id":"p_jx1"}||{"layerId":1,"x":100,"y":100,"footprint":"fp_hdr","attrs":{"Designator":"JX1","Value":"XIAO_ESP32C3"}}|',
                '{"type":"COMPONENT","ticket":12,"id":"p_u1"}||{"layerId":1,"x":200,"y":100,"footprint":"fp_hdr","attrs":{"Designator":"U1","Value":"SHT40"}}|',
                '{"type":"PAD_NET","ticket":13,"id":"[\\"PAD_NET\\",\\"p_jx1\\",\\"5\\",\\"e5\\"]"}||{"padNet":"I2C_SDA"}|',
                '{"type":"PAD_NET","ticket":14,"id":"[\\"PAD_NET\\",\\"p_jx1\\",\\"6\\",\\"e6\\"]"}||{"padNet":"I2C_SCL"}|',
                '{"type":"PAD_NET","ticket":15,"id":"[\\"PAD_NET\\",\\"p_u1\\",\\"5\\",\\"e5\\"]"}||{"padNet":"I2C_SDA"}|',
                '{"type":"PAD_NET","ticket":16,"id":"[\\"PAD_NET\\",\\"p_u1\\",\\"6\\",\\"e6\\"]"}||{"padNet":"I2C_SCL"}|',
                '{"type":"COMPONENT","ticket":17,"id":"p_led"}||{"layerId":1,"x":300,"y":100,"footprint":"fp_hdr","attrs":{"Designator":"D1","Value":"LED"}}|',
                '{"type":"PAD_NET","ticket":18,"id":"[\\"PAD_NET\\",\\"p_led\\",\\"5\\",\\"e5\\"]"}||{"padNet":"LED+"}|',
                '{"type":"PAD_NET","ticket":19,"id":"[\\"PAD_NET\\",\\"p_led\\",\\"6\\",\\"e6\\"]"}||{"padNet":"LOAD-"}|',
            ]
        ),
        encoding="utf-8",
    )
    hdr = tmp_path / "pins.h"
    hdr.write_text("#define I2C_SDA_PIN D4\n#define I2C_SCL_PIN D5\n", encoding="utf-8")
    gate = run_firmware_gate(load_project(proj), hdr)
    assert gate.status == "PASS", [(f.rule_id, f.message) for f in gate.findings]


def test_datasheet_llm_detector_cli_benchmark_and_reporting_round2_guards(tmp_path: Path) -> None:
    # 1. Datasheet: nonexistent --datasheets fails closed; pre_fab:null doesn't crash; esp32_c3 doesn't match ESP32-S3
    proj = tmp_path / "ds_r2"
    (proj / "sch").mkdir(parents=True)
    (proj / "sch" / "s1.esch2").write_text('{"type":"DOCHEAD","ticket":1}||{"docType":"SCH_PAGE","uuid":"s1"}|\n', encoding="utf-8")
    cl = tmp_path / "cl.json"
    cl.write_text('{"pre_fab": null, "post_fab": null}', encoding="utf-8")
    g1 = run_datasheet_gate(load_project(proj), datasheets_dir=tmp_path / "missing_ds", checklist_path=cl)
    assert g1.status == "FAIL" and any(f.rule_id == "DOC-00-MISSING-DIR" for f in g1.findings)
    comp_s3 = ComponentMeta(record_id="u1", source_file="s.esch2", domain="SCH", designator="U1", manufacturer_part="ESP32-S3-WROOM-1")
    assert _matches_pdf_filename(comp_s3, "esp32_c3_datasheet") is False

    # 2. LLM: prose-prefix JSON does NOT hijack final BLOCK JSON; NEEDS_VERIFICATION emits P1
    prose = 'Note {"des":"U1"} is hot. Final: {"summary":"bad","verdict_recommendation":"BLOCK","findings":[{"rule_id":"ELEC-01","severity":"P0","message":"fail"}]}'
    extracted = _extract_json_object(prose)
    assert extracted["verdict_recommendation"] == "BLOCK"
    def _mock_post(url: str, headers: dict, body: dict, timeout: int) -> dict:
        return {
            "choices": [{"message": {"content": '{"summary":"check","verdict_recommendation":"NEEDS_VERIFICATION","findings":[]}'}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        }

    cfg = LlmConfig(vendor="openai", model="gpt-4o", api_key="sk-test")
    f_list, rec = run_llm_stage3_review(load_project(proj), cfg, http_post=_mock_post)
    assert rec.status == "OK" and any(f.rule_id == "LLM-VERIFY-01" for f in f_list)

    # 3. Detector: pretty-printed JSON envelope returns root, not inner line; null error doesn't crash probe_doctor
    pretty = '{\n  "ok": true,\n  "value": {\n    "problems": [\n      {"code": "E001"}\n    ]\n  }\n}'
    assert _parse_json_envelope(pretty)["ok"] is True  # type: ignore[index]
    with patch("lceda_fabgate.eda_detector._run_cli", return_value=(1, '{"ok": false, "error": null}', "")):
        dr = probe_doctor(EdaClientInfo(ok=True, executable="fake"))
        assert dr.ok is False and dr.error

    # 4. CLI check-sch --format-validate fails closed on .epro2 archive
    epro2 = tmp_path / "arch.epro2"
    with zipfile.ZipFile(epro2, "w") as zf:
        zf.writestr("sch/s1.esch2", '{"type":"DOCHEAD","ticket":1}||{"docType":"SCH_PAGE","uuid":"s1"}|\n')
    with patch.object(EdaCliRunner, "available", property(lambda self: True)):
        assert cli_main(["check-sch", str(epro2), "--format-validate"]) == 1

    # 5. Benchmark aggregate excludes git_dirty=True / mismatched commits; Reporting includes omitted before gates
    ok_case = CaseRunOutcome("c1", "t", "RELEASE_BLOCKED", "RELEASE_BLOCKED", 1, "OK", 0, 10, True)
    r_ok = VendorBenchmarkResult(
        vendor="v1", model="m1", protocol="openai_compat", fabgate_version="0.5.0",
        git_commit="abc1234", git_dirty=False, timestamp_utc="t", command="cmd", cases=[ok_case],
    )
    r_dirty = VendorBenchmarkResult(
        vendor="v2", model="m2", protocol="openai_compat", fabgate_version="0.5.0",
        git_commit="abc1234", git_dirty=True, timestamp_utc="t", command="cmd", cases=[ok_case],
    )
    agg = aggregate_vendor_matrix([r_ok, r_dirty], expected_git_commit="abc1234", require_clean_git=True)
    assert agg["passed_vendors"] == ["v1"] and agg["version_warnings"]

    b_rep = FabGateReport("D", "p", "0.5.0", gates=[GateResult("G1", "t", "PASS"), GateResult("G_ONLY_BEFORE", "t", "FAIL")])
    a_rep = FabGateReport("D", "p", "0.5.0", gates=[GateResult("G1", "t", "PASS")], autofix=None)
    from lceda_fabgate.models import AutofixSummary
    a_rep.autofix = AutofixSummary(
        source_path="s", copy_path="c", source_sha256="a" * 64,
        copy_before_sha256="b" * 64, copy_after_sha256="c" * 64,
        before_p0_count=1, after_p0_count=0,
    )
    md = render_markdown_report(a_rep, before_report=b_rep)
    assert "G_ONLY_BEFORE" in md


def test_round3_final_verification_regression_guards(tmp_path: Path) -> None:
    # 1. FootprintName must NOT shadow top-level "footprint" UUID (PG1 must actually instantiate pads!)
    proj_fp = tmp_path / "fp_shadow"
    (proj_fp / "pcb").mkdir(parents=True)
    (proj_fp / "pcb" / "PCB1.epcb2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp_real"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"POGO-TH"}|',
                '{"type":"PAD","ticket":2,"id":"e1"}||{"layerId":1,"num":"1","centerX":0,"centerY":0,"defaultPad":{"padType":"ELLIPSE","width":40,"height":40},"topPasteExpansion":0}|',
                '{"type":"PAD","ticket":3,"id":"e2"}||{"layerId":12,"num":"1","centerX":0,"centerY":0,"hole":{"holeType":"ROUND","width":35,"height":35},"defaultPad":{"padType":"ELLIPSE","width":40,"height":40},"topPasteExpansion":-3937.008}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"PCB","uuid":"p1"}|',
                '{"type":"COMPONENT","ticket":11,"id":"p_pg1"}||{"layerId":1,"x":100,"y":100,"footprint":"fp_real","attrs":{"Designator":"PG1","FootprintName":"POGO-TH"}}|',
            ]
        ),
        encoding="utf-8",
    )
    s_fp = load_project(proj_fp)
    assert s_fp.pcb_components[0].footprint_uuid == "fp_real" and len(s_fp.placed_pads) == 2
    assert any(f.rule_id == "CAM-02" for f in run_cam_dfm_gate(s_fp).findings)

    # 2. Multi-sheet SCH SYMBOL max_ticket preserved (later lower-ticket sheet must NOT clobber higher-ticket SYMBOL)
    #    AND two unrelated parts with distinct partIds sharing Designator="R1" MUST trigger SCH-SYNC-01 duplicate!
    proj_ms = tmp_path / "ms_sch"
    (proj_ms / "sch").mkdir(parents=True)
    (proj_ms / "pcb").mkdir(parents=True)
    (proj_ms / "sch" / "1_sheet.esch2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":106}||{"docType":"SYMBOL","uuid":"sym1"}|',
                '{"type":"META","ticket":106,"id":"META"}||{"title":"S1","docType":2}|',
                '{"type":"PIN","ticket":101,"id":"p1"}||{"x":0,"y":0}|',
                '{"type":"ATTR","ticket":102,"id":"a1"}||{"parentId":"p1","key":"Pin Number","value":"1"}|',
                '{"type":"PIN","ticket":103,"id":"p2"}||{"x":0,"y":10}|',
                '{"type":"ATTR","ticket":104,"id":"a2"}||{"parentId":"p2","key":"Pin Number","value":"2"}|',
                '{"type":"PIN","ticket":105,"id":"p3"}||{"x":0,"y":20}|',
                '{"type":"ATTR","ticket":106,"id":"a3"}||{"parentId":"p3","key":"Pin Number","value":"3"}|',
                '{"type":"DOCHEAD","ticket":110}||{"docType":"SCH_PAGE","uuid":"s1"}|',
                '{"type":"COMPONENT","ticket":111,"id":"c1"}||{"partId":"0402WGF1003TCE.1","x":100,"y":100,"attrs":{"Designator":"R1","Device":"dev_10k","Symbol":"sym1","Footprint":"fp1"}}|',
                '{"type":"COMPONENT","ticket":112,"id":"c2"}||{"partId":"0402WGF4700TCE.1","x":200,"y":100,"attrs":{"Designator":"R1","Device":"dev_470r","Symbol":"sym1","Footprint":"fp1"}}|',
            ]
        ),
        encoding="utf-8",
    )
    (proj_ms / "sch" / "2_sheet.esch2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":9}||{"docType":"SYMBOL","uuid":"sym1"}|',
                '{"type":"META","ticket":9,"id":"META"}||{"title":"S1","docType":2}|',
                '{"type":"PIN","ticket":1,"id":"p1"}||{"x":0,"y":0}|',
                '{"type":"ATTR","ticket":2,"id":"a1"}||{"parentId":"p1","key":"Pin Number","value":"1"}|',
                '{"type":"PIN","ticket":3,"id":"p2"}||{"x":0,"y":10}|',
                '{"type":"ATTR","ticket":4,"id":"a2"}||{"parentId":"p2","key":"Pin Number","value":"2"}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"SCH_PAGE","uuid":"s2"}|',
            ]
        ),
        encoding="utf-8",
    )
    (proj_ms / "pcb" / "PCB1.epcb2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp1"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"FP1"}|',
                '{"type":"PAD","ticket":2,"id":"e1"}||{"layerId":1,"num":"1","centerX":0,"centerY":0,"defaultPad":{"padType":"RECT","width":20,"height":20}}|',
                '{"type":"PAD","ticket":3,"id":"e2"}||{"layerId":1,"num":"2","centerX":40,"centerY":0,"defaultPad":{"padType":"RECT","width":20,"height":20}}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"PCB","uuid":"p1"}|',
                '{"type":"COMPONENT","ticket":11,"id":"p_r1"}||{"layerId":1,"x":100,"y":100,"footprint":"fp1","attrs":{"Designator":"R1"}}|',
            ]
        ),
        encoding="utf-8",
    )
    g_ms = run_schematic_gate(load_project(proj_ms))
    assert any(f.rule_id == "SCH-PIN2PAD-01" for f in g_ms.findings)
    assert any(f.category == "sch_duplicate_designator" for f in g_ms.findings)

    # 3. Offline autofix carries forward non-autofixable CAM-02-MISSING-PASTE
    proj_mp = tmp_path / "mp_proj"
    (proj_mp / "pcb").mkdir(parents=True)
    (proj_mp / "pcb" / "PCB1.epcb2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp_r"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"R0603"}|',
                '{"type":"PAD","ticket":2,"id":"e1"}||{"layerId":1,"num":"1","centerX":0,"centerY":0,"defaultPad":{"padType":"RECT","width":30,"height":30},"topPasteExpansion":0}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"PCB","uuid":"p1"}|',
                '{"type":"COMPONENT","ticket":11,"id":"p_r1"}||{"layerId":1,"x":393.701,"y":393.701,"footprint":"fp_r","attrs":{"Designator":"R1","Add into BOM":"yes"}}|',
            ]
        ),
        encoding="utf-8",
    )
    gdir_empty = tmp_path / "gdir_empty"
    gdir_empty.mkdir()
    (gdir_empty / "Gerber_TopPasteMaskLayer.GTP").write_text("%FSLAX44Y44*%%MOMM*%M02*\n", encoding="utf-8")
    b_mp, a_mp = run_autofix_pipeline(proj_mp, out_dir=tmp_path / "mp_out", gerber_dir=gdir_empty, probe_eda=False)
    assert b_mp.total_p0_findings == 1 and a_mp.total_p0_findings == 1 and a_mp.release_verdict == "RELEASE_BLOCKED"

    # 4. Hybrid connector with pasteMaskEnabled=True on THT shield pad is autofixed cleanly
    proj_hyb = tmp_path / "hyb_proj"
    (proj_hyb / "pcb").mkdir(parents=True)
    (proj_hyb / "pcb" / "PCB1.epcb2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp_usb"}|',
                '{"type":"META","ticket":1,"id":"META"}||{"title":"USB-C"}|',
                '{"type":"PAD","ticket":2,"id":"e_sig"}||{"layerId":1,"num":"A1","centerX":0,"centerY":0,"defaultPad":{"padType":"RECT","width":20,"height":40},"topPasteExpansion":0}|',
                '{"type":"PAD","ticket":3,"id":"e_sh"}||{"layerId":1,"num":"S1","centerX":200,"centerY":0,"hole":{"holeType":"ROUND","width":30,"height":30},"defaultPad":{"padType":"ELLIPSE","width":60,"height":60},"topPasteExpansion":-3937.008,"pasteMaskEnabled":true}|',
                '{"type":"DOCHEAD","ticket":10}||{"docType":"PCB","uuid":"p1"}|',
                '{"type":"COMPONENT","ticket":11,"id":"p_j1"}||{"layerId":1,"x":500,"y":500,"footprint":"fp_usb","attrs":{"Designator":"J1","Add into BOM":"yes"}}|',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    hyb_out = tmp_path / "hyb_out"
    apply_safe_autofix(proj_hyb, out_dir=hyb_out)
    assert not any(f.rule_id == "CAM-02" for f in run_cam_dfm_gate(load_project(hyb_out / "copy" / proj_hyb.name)).findings)

    # 5. Electron warning before pretty-printed JSON envelope returns root envelope (not inner dict)
    log_pretty = '[Electron warning] GPU disabled\n{\n  "ok": true,\n  "value": {\n    "problems": [\n      {"code": "E001"}\n    ]\n  }\n}\n'
    parsed_env = _parse_json_envelope(log_pretty)
    assert parsed_env is not None and parsed_env.get("ok") is True and "value" in parsed_env

