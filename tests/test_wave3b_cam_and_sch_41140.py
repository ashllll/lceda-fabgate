"""Wave 3B TDD specification tests at `run_cam_dfm_gate` and `run_schematic_gate` public seams."""

from __future__ import annotations

import zipfile
from pathlib import Path

from lceda_fabgate.cam_dfm_gate import run_cam_dfm_gate
from lceda_fabgate.sch_gate import run_schematic_gate
from lceda_fabgate.wal_parser import load_project


def test_real_41140_epcb2_copper_rule_pour_order_segmented_ep_and_attr_silk(tmp_path: Path) -> None:
    pcb_text = "\n".join(
        [
            # Footprint 1: Segmented QFN EP (-3937.008 on PAD + 4x layerId=7 FILL windows) -> MUST PASS CAM-03!
            '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp_qfn_seg"}|',
            '{"type":"META","ticket":2,"id":"META"}||{"title":"TDFN-14_EP"}|',
            '{"type":"PAD","ticket":3,"id":"ep"}||{"layerId":1,"num":"15","centerX":0,"centerY":0,"hole":null,"defaultPad":{"padType":"RECT","width":118.11,"height":118.11},"topPasteExpansion":-3937.008}|',
            '{"type":"FILL","ticket":4,"id":"f1"}||{"layerId":7,"path":[]}|',
            '{"type":"FILL","ticket":5,"id":"f2"}||{"layerId":7,"path":[]}|',
            # Footprint 2: DNP resistor with topPasteExpansion=-3937.008 BUT leftover layerId=7 FILL -> MUST FAIL CAM-02!
            '{"type":"DOCHEAD","ticket":10}||{"docType":"FOOTPRINT","uuid":"fp_r1206_fill"}|',
            '{"type":"META","ticket":11,"id":"META"}||{"title":"R1206"}|',
            '{"type":"PAD","ticket":12,"id":"p1"}||{"layerId":1,"num":"1","centerX":-60,"centerY":0,"hole":null,"defaultPad":{"padType":"RECT","width":40,"height":60},"topPasteExpansion":-3937.008}|',
            '{"type":"FILL","ticket":13,"id":"f_leak"}||{"layerId":7,"path":[]}|',
            # Main PCB sub-document
            '{"type":"DOCHEAD","ticket":50}||{"docType":"PCB","uuid":"pcb_main"}|',
            '{"type":"COMPONENT","ticket":51,"id":"c_u2"}||{"layerId":1,"x":500,"y":500,"angle":0,"attrs":{"Designator":"U2","Footprint":"fp_qfn_seg","Add into BOM":true}}|',
            '{"type":"COMPONENT","ticket":52,"id":"c_r10"}||{"layerId":1,"x":800,"y":500,"angle":0,"attrs":{"Designator":"R10","Footprint":"fp_r1206_fill","Add into BOM":false}}|',
            # 4.1.140 copperRegion RULE with NON_CONNECT moat bug -> MUST FAIL CAM-04!
            '{"type":"RULE","ticket":53,"id":"[\\"RULE\\",\\"COPPER\\",\\"copperRegion\\"]"}||{"ruleState":"DEFAULT","ruleContext":{"unit":"mm","track":{"isOpen":true,"content":[{"layerId":1,"connType":"NON_CONNECT"}]},"sglPad":{"isOpen":true,"content":[{"layerId":1,"connType":"DIRECT"}]}}}|',
            # Local power pour with higher `order` than GND pour (inverted priority!) -> MUST FAIL CAM-04!
            '{"type":"POUR","ticket":54,"id":"p_gnd"}||{"layerId":1,"netName":"GND","name":"TOP_GND","order":1}|',
            '{"type":"POUR","ticket":55,"id":"p_sw"}||{"layerId":1,"netName":"SW_NODE","name":"TOP_SW","order":5}|',
            # Bottom silkscreen Designator stored on ATTR(layerId=4, valueVisible=true, mirror=true) -> MUST FAIL CAM-06!
            '{"type":"ATTR","ticket":56,"id":"a_des_bot"}||{"parentId":"c_u2","layerId":4,"key":"Designator","value":"U2","valueVisible":true,"mirror":true}|',
        ]
    )
    epcb = tmp_path / "board.epcb2"
    epcb.write_text(pcb_text, encoding="utf-8")
    snap = load_project(epcb)

    gate = run_cam_dfm_gate(snapshot=snap)
    assert gate.status == "FAIL"
    rules = [f.rule_id for f in gate.findings]
    assert "CAM-03" not in rules  # Segmented U2 EP must pass cleanly!
    assert "CAM-02" in rules  # R10 DNP leftover layerId=7 FILL caught!
    assert rules.count("CAM-04") >= 2  # Both NON_CONNECT rule and POUR.order inversion caught!
    assert "CAM-06" in rules  # ATTR layerId=4 mirror=true caught!


def test_gerber_zip_roundrect_g36_bidirectional_gtp_gko_slot_and_npth(tmp_path: Path) -> None:
    # Build a small PCB with 2 SMD pads: C1 (has RoundRect paste at 10,10 mm) and C2 (missing paste at 20,10 mm!),
    # plus DNP C99 (leaking G36 region paste at 30,10 mm!), a 0.70 mm narrow internal .GKO slot, and an M3 NPTH hole encroached by GTL copper!
    pcb_text = "\n".join(
        [
            '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp_1pad"}|',
            '{"type":"META","ticket":2,"id":"META"}||{"title":"C0402_1P"}|',
            '{"type":"PAD","ticket":3,"id":"e1"}||{"layerId":1,"num":"1","centerX":0,"centerY":0,"hole":null,"defaultPad":{"padType":"RECT","width":24,"height":24},"topPasteExpansion":0}|',
            '{"type":"DOCHEAD","ticket":10}||{"docType":"PCB","uuid":"pcb1"}|',
            # 10 mm = 393.7008 mil, 20 mm = 787.4016 mil, 30 mm = 1181.1024 mil
            '{"type":"COMPONENT","ticket":11,"id":"c1"}||{"layerId":1,"x":393.7008,"y":393.7008,"angle":0,"attrs":{"Designator":"C1","Footprint":"fp_1pad","Add into BOM":true}}|',
            '{"type":"COMPONENT","ticket":12,"id":"c2"}||{"layerId":1,"x":787.4016,"y":393.7008,"angle":0,"attrs":{"Designator":"C2","Footprint":"fp_1pad","Add into BOM":true}}|',
            '{"type":"COMPONENT","ticket":13,"id":"c99"}||{"layerId":1,"x":1181.1024,"y":393.7008,"angle":0,"attrs":{"Designator":"C99","Footprint":"fp_1pad","Add into BOM":false,"Value":"DNP"}}|',
        ]
    )
    epcb = tmp_path / "board.epcb2"
    epcb.write_text(pcb_text, encoding="utf-8")
    snap = load_project(epcb)

    gtp = "\n".join(
        [
            "%FSLAX45Y45*%",
            "%MOMM*%",
            "%AMRoundRect*1,1,$1,$2,$3*%",
            "%ADD20RoundRect,0.05X-0.25X-0.25X-0.25X0.25*%",
            "D20*",
            # Flash C1 at (10.0, 10.0) mm -> 1000000, 1000000 in 4.5 format; C2 at (20.0, 10.0) intentionally missing!
            "X1000000Y1000000D03*",
            # G36 region paste leak over DNP C99 around (30.0, 10.0) mm!
            "G36*",
            "X2970000Y970000D02*",
            "X3030000Y970000D01*",
            "X3030000Y1030000D01*",
            "X2970000Y1030000D01*",
            "X2970000Y970000D01*",
            "G37*",
            "M02*",
        ]
    )
    gko = "\n".join(
        [
            "%FSLAX45Y45*%",
            "%MOMM*%",
            "%ADD10C,0.15*%",
            "D10*",
            # Outer board 50x40 mm
            "X0Y0D02*",
            "X5000000Y0D01*",
            "X5000000Y4000000D01*",
            "X0Y4000000D01*",
            "X0Y0D01*",
            # Narrow internal thermal slot: width 0.70 mm (< 1.00 mm minimum!) at X=25.0..25.7, Y=15.0..20.0
            "X2500000Y1500000D02*",
            "X2570000Y1500000D01*",
            "X2570000Y2000000D01*",
            "X2500000Y2000000D01*",
            "X2500000Y1500000D01*",
            "M02*",
        ]
    )
    gtl = "\n".join(
        [
            "%FSLAX45Y45*%",
            "%MOMM*%",
            "%ADD10C,0.50*%",
            "D10*",
            # Copper flash at (4.5, 4.0) mm encroaching on M3 Ø3.20 mm NPTH hole at (4.0, 4.0) mm!
            "X450000Y400000D03*",
            "M02*",
        ]
    )
    npth_drl = "\n".join(
        [
            ";TYPE=NON_PLATED",
            "M48",
            "METRIC,LZ,0000.00000",
            "T01C3.20000",
            "%",
            "T01",
            "X4.0Y4.0",
            "M30",
        ]
    )

    gerber_zip = tmp_path / "gerber.zip"
    with zipfile.ZipFile(gerber_zip, "w") as zf:
        zf.writestr("Gerber_TopPasteMaskLayer.GTP", gtp)
        zf.writestr("Gerber_BoardOutlineLayer.GKO", gko)
        zf.writestr("Gerber_TopLayer.GTL", gtl)
        zf.writestr("Drill_NPTH_Through.DRL", npth_drl)

    gate = run_cam_dfm_gate(snapshot=snap, gerber_dir=gerber_zip)
    assert gate.status == "FAIL"
    rules = {f.rule_id for f in gate.findings}
    assert "CAM-02-MISSING-PASTE" in rules  # C2 missing paste caught!
    assert "CAM-02" in rules  # C99 DNP G36 paste leak caught!
    assert "CAM-08-SLOT" in rules  # 0.70 mm internal GKO slot caught!
    assert "CAM-07-NPTH" in rules  # M3 NPTH copper encroachment caught!


def test_sch_gate_catches_pcb_auto_nets_off_grid_and_sch_pcb_desync(tmp_path: Path) -> None:
    (tmp_path / "sch").mkdir()
    (tmp_path / "pcb").mkdir()
    (tmp_path / "sch" / "p1.esch2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"SCH_PAGE","uuid":"s1"}|',
                # Off 5-unit grid (x=102, y=103) + R2 missing from PCB!
                '{"type":"COMPONENT","ticket":2,"id":"c1"}||{"x":102,"y":103,"attrs":{"Designator":"R1","Value":"10k","Supplier Part":"C25804","Add into BOM":true}}|',
                '{"type":"COMPONENT","ticket":3,"id":"c2"}||{"x":200,"y":100,"attrs":{"Designator":"R2","Value":"10k","Supplier Part":"C25804","Add into BOM":true}}|',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "pcb" / "b1.epcb2").write_text(
        "\n".join(
            [
                '{"type":"DOCHEAD","ticket":1}||{"docType":"PCB","uuid":"p1"}|',
                '{"type":"COMPONENT","ticket":2,"id":"pc1"}||{"layerId":1,"x":500,"y":500,"attrs":{"Designator":"R1"}}|',
                # Auto-generated unnamed net $3N144 synthesized during ECO!
                '{"type":"NET","ticket":3,"id":"[\\"NET\\",\\"$3N144\\"]"}||{}|',
            ]
        ),
        encoding="utf-8",
    )
    snap = load_project(tmp_path)
    gate = run_schematic_gate(snap)
    assert gate.status == "FAIL"
    rules = {f.rule_id for f in gate.findings}
    obs_rules = {o.rule_id for o in gate.observations}
    assert "SCH-NET-01" in rules  # $3N144 caught from PCB nets!
    assert "SCH-SYNC-01" in rules  # R2 missing on PCB caught!
    assert "SCH-GRID-01" in obs_rules  # Off 5-unit grid reported!
