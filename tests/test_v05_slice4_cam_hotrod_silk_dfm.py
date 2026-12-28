"""TDD Slice 4: Gerber HotRod QFN paste segmentation (`CAM-03-HOTROD`), 2/4-layer via-in-pad
(`CAM-13-VIA-IN-PAD`), DC-DC SW trace under IC belly (`CAM-10-SW-BELLY`), silkscreen legibility /
solder-mask overlap (`CAM-11-SILK-SIZE`, `CAM-11-SILK-ON-MASK`), and JLCPCB economy / fine-pitch
green solder-mask advisories (`CAM-14-JLCPCB-ECON`, `CAM-14-GREEN-MASK`).
"""

from __future__ import annotations

import json
from pathlib import Path

from lceda_fabgate.cam_dfm_gate import run_cam_dfm_gate
from lceda_fabgate.wal_parser import load_project

MM_TO_MIL = 1.0 / 0.0254


def _wl(rtype: str, rid: str, ticket: int, payload: dict | None) -> str:
    hdr = json.dumps({"type": rtype, "id": rid, "ticket": ticket}, separators=(",", ":"))
    if payload is None:
        return f"{hdr}|||"
    return f"{hdr}||{json.dumps(payload, separators=(',', ':'), ensure_ascii=False)}|"


def test_gerber_hotrod_unsegmented_bar_blocked_and_3segment_passes(tmp_path: Path) -> None:
    """TI HotRod QFN power bar (0.30 x 3.40 mm on 10-pad U2): solid .GTP flash blocks with CAM-03-HOTROD;
    3 segmented paste flashes pass cleanly.
    """
    proj = tmp_path / "hotrod_proj"
    (proj / "pcb").mkdir(parents=True)
    fp_lines = [
        json.dumps({"type": "DOCHEAD", "docType": "FOOTPRINT", "uuid": "fp_hr", "ticket": 1})
        + "||"
        + json.dumps({"docType": "FOOTPRINT", "uuid": "fp_hr"})
        + "|",
        _wl("META", "META", 2, {"title": "VQFN-HR-24_TPS552892"}),
        # Pad 1: HotRod bar 0.30mm x 3.40mm, pad paste closed via -3937.008 + 2 custom FILLs in WAL
        # (so WAL metadata claims segmented, testing that the GERBER check independently catches unsegmented .GTP!)
        _wl(
            "PAD",
            "p1",
            3,
            {
                "num": "1",
                "layerId": 1,
                "centerX": 0.0,
                "centerY": 0.0,
                "width": 0.30 * MM_TO_MIL,
                "height": 3.40 * MM_TO_MIL,
                "topPasteExpansion": -3937.008,
            },
        ),
        _wl("FILL", "f1", 4, {"layerId": 7}),
        _wl("FILL", "f2", 5, {"layerId": 7}),
    ]
    t = 6
    for i in range(2, 11):
        fp_lines.append(
            _wl(
                "PAD",
                f"p{i}",
                t,
                {
                    "num": str(i),
                    "layerId": 1,
                    "centerX": (2.0 + i * 0.6) * MM_TO_MIL,
                    "centerY": 0.0,
                    "width": 0.25 * MM_TO_MIL,
                    "height": 0.60 * MM_TO_MIL,
                },
            )
        )
        t += 1

    pcb_lines = fp_lines + [
        json.dumps({"type": "DOCHEAD", "docType": "PCB", "uuid": "pcb1", "ticket": t})
        + "||"
        + json.dumps({"docType": "PCB", "uuid": "pcb1"})
        + "|",
        _wl(
            "COMPONENT",
            "cu2",
            t + 1,
            {
                "x": 10.0 * MM_TO_MIL,
                "y": 10.0 * MM_TO_MIL,
                "layerId": 1,
                "attrs": {"Designator": "U2", "Value": "TPS552892", "Footprint": "fp_hr"},
            },
        ),
    ]
    (proj / "pcb" / "PCB1.epcb2").write_text("\n".join(pcb_lines) + "\n", encoding="utf-8")
    snap = load_project(proj)

    # Case A: Bad unsegmented solid 0.30x3.35mm .GTP flash at (10.0, 10.0) mm + small pads
    g_bad = tmp_path / "gerber_bad"
    g_bad.mkdir()
    other_flashes = "\n".join(
        f"X{int(round((10.0 + 2.0 + i * 0.6) * 10000))}Y{100000}D03*" for i in range(2, 11)
    )
    (g_bad / "Gerber_TopPasteMaskLayer.GTP").write_text(
        "%MOMM*%\n%FSLAX44Y44*%\n"
        "%ADD10R,0.3000X3.3500*%\n%ADD11R,0.2500X0.6000*%\n"
        "D10*\nX100000Y100000D03*\n"
        f"D11*\n{other_flashes}\nM02*\n",
        encoding="utf-8",
    )
    res_bad = run_cam_dfm_gate(snap, gerber_dir=g_bad)
    assert any(f.rule_id == "CAM-03-HOTROD" and f.severity == "P0" for f in res_bad.findings)

    # Case B: Good 3-segment 0.25x0.85mm .GTP windows along Y at y=8.9, 10.0, 11.1 mm
    g_good = tmp_path / "gerber_good"
    g_good.mkdir()
    (g_good / "Gerber_TopPasteMaskLayer.GTP").write_text(
        "%MOMM*%\n%FSLAX44Y44*%\n"
        "%ADD10R,0.2500X0.8500*%\n%ADD11R,0.2500X0.6000*%\n"
        "D10*\nX100000Y89000D03*\nX100000Y100000D03*\nX100000Y111000D03*\n"
        f"D11*\n{other_flashes}\nM02*\n",
        encoding="utf-8",
    )
    res_good = run_cam_dfm_gate(snap, gerber_dir=g_good)
    assert not any(f.rule_id == "CAM-03-HOTROD" for f in res_good.findings)


def test_via_in_pad_2_4_layer_blocked_and_sw_belly_silk_jlcpcb_advisories(tmp_path: Path) -> None:
    """Verify:
    - 2-layer board with via inside 0402 SMD pad -> `CAM-13-VIA-IN-PAD` (P0)
    - 2-layer board with 4 mil trace / 0.20mm via -> `CAM-14-JLCPCB-ECON` (observation)
    - 0.50mm fine-pitch QFN with blue solder mask (`D3_ATTRIBUTE`) -> `CAM-14-GREEN-MASK` (observation)
    - `SW` trace routed under U1 belly -> `CAM-10-SW-BELLY` (observation)
    - Tiny 0.50mm silkscreen text + `.GTO` on `.GTS` -> `CAM-11-SILK-SIZE` & `CAM-11-SILK-ON-MASK`
    """
    proj = tmp_path / "dfm_2layer"
    (proj / "pcb").mkdir(parents=True)

    # 8-pad QFN footprint at 0.50mm pitch + 2-pad R0402
    lines = [
        json.dumps({"type": "DOCHEAD", "docType": "FOOTPRINT", "uuid": "fp_r0402", "ticket": 1})
        + "||"
        + json.dumps({"docType": "FOOTPRINT", "uuid": "fp_r0402"})
        + "|",
        _wl("META", "META", 2, {"title": "R0402"}),
        _wl("PAD", "rp1", 3, {"num": "1", "layerId": 1, "centerX": -20.0, "centerY": 0.0, "width": 20.0, "height": 24.0}),
        _wl("PAD", "rp2", 4, {"num": "2", "layerId": 1, "centerX": 20.0, "centerY": 0.0, "width": 20.0, "height": 24.0}),
        json.dumps({"type": "DOCHEAD", "docType": "FOOTPRINT", "uuid": "fp_qfn", "ticket": 5})
        + "||"
        + json.dumps({"docType": "FOOTPRINT", "uuid": "fp_qfn"})
        + "|",
        _wl("META", "META", 6, {"title": "QFN-8_0.5P"}),
    ]
    t = 7
    # Left 4 pads at x=-2.0mm, y=-0.75,-0.25,0.25,0.75mm; Right 4 pads at x=+2.0mm
    qfn_coords = [(-2.0, -0.75), (-2.0, -0.25), (-2.0, 0.25), (-2.0, 0.75), (2.0, -0.75), (2.0, -0.25), (2.0, 0.25), (2.0, 0.75)]
    for idx, (lx, ly) in enumerate(qfn_coords, start=1):
        lines.append(
            _wl(
                "PAD",
                f"qp{idx}",
                t,
                {
                    "num": str(idx),
                    "layerId": 1,
                    "centerX": lx * MM_TO_MIL,
                    "centerY": ly * MM_TO_MIL,
                    "width": 0.60 * MM_TO_MIL,
                    "height": 0.25 * MM_TO_MIL,
                },
            )
        )
        t += 1

    lines.extend(
        [
            json.dumps({"type": "DOCHEAD", "docType": "PCB", "uuid": "pcb1", "ticket": t})
            + "||"
            + json.dumps({"docType": "PCB", "uuid": "pcb1"})
            + "|",
            _wl("LAYER", '["LAYER",1]', t + 1, {"layerId": 1, "layerType": "TOP", "use": True}),
            _wl("LAYER", '["LAYER",2]', t + 2, {"layerId": 2, "layerType": "BOTTOM", "use": True}),
            _wl("LAYER", '["LAYER",15]', t + 3, {"layerId": 15, "layerType": "INNER", "use": False}),
            _wl("D3_ATTRIBUTE", "D3_ATTRIBUTE", t + 4, {"boardColor": "blue"}),
            _wl("COMPONENT", "cr1", t + 5, {"x": 200.0, "y": 200.0, "layerId": 1, "attrs": {"Designator": "R1", "Footprint": "fp_r0402"}}),
            _wl("COMPONENT", "cu1", t + 6, {"x": 1000.0, "y": 1000.0, "layerId": 1, "attrs": {"Designator": "U1", "Footprint": "fp_qfn"}}),
            _wl("PAD_NET", json.dumps(["PAD_NET", "cu1", "1", "qp1"]), t + 7, {"padNet": "BUCK_SW"}),
            # Via drilled right inside R1 pad 1 at (180, 200) mil with sub-0.30mm (0.20mm = 7.874 mil) hole on 2-layer board!
            _wl("VIA", "v_in_pad", t + 8, {"centerX": 180.0, "centerY": 200.0, "holeDiameter": 7.874, "viaDiameter": 16.0, "netName": "GND"}),
            # Sub-5mil (4.0 mil) BUCK_SW copper trace cutting straight through U1 inner belly (1000, 960) -> (1000, 1040) mil
            _wl("LINE", "trk_sw_belly", t + 9, {"layerId": 1, "netName": "BUCK_SW", "strokeWidth": 4.0, "startX": 1000.0, "startY": 960.0, "endX": 1000.0, "endY": 1040.0}),
            # Tiny 0.50mm (19.68 mil) silkscreen text on TopSilkLayer (layerId=3)
            _wl("STRING", "s_tiny", t + 10, {"layerId": 3, "text": "TINY", "fontSize": 19.68, "strokeWidth": 4.0, "x": 100.0, "y": 100.0}),
        ]
    )
    (proj / "pcb" / "PCB1.epcb2").write_text("\n".join(lines) + "\n", encoding="utf-8")

    gdir = tmp_path / "gerber_silk"
    gdir.mkdir()
    (gdir / "Gerber_TopSolderMaskLayer.GTS").write_text(
        "%MOMM*%\n%FSLAX44Y44*%\n%ADD10R,1.0000X1.0000*%\nD10*\nX50000Y50000D03*\nM02*\n",
        encoding="utf-8",
    )
    (gdir / "Gerber_TopSilkscreenLayer.GTO").write_text(
        "%MOMM*%\n%FSLAX44Y44*%\n%ADD11C,0.2000*%\nD11*\nX50000Y50000D03*\nM02*\n",
        encoding="utf-8",
    )

    snap = load_project(proj)
    gate = run_cam_dfm_gate(snap, gerber_dir=gdir)
    p0_rules = {f.rule_id for f in gate.findings if f.severity == "P0"}
    obs_rules = {o.rule_id for o in gate.observations}
    assert "CAM-13-VIA-IN-PAD" in p0_rules
    assert {"CAM-10-SW-BELLY", "CAM-11-SILK-SIZE", "CAM-11-SILK-ON-MASK", "CAM-14-JLCPCB-ECON", "CAM-14-GREEN-MASK"} <= obs_rules


def test_real_case1_gerber_has_zero_new_cam_p0_false_positives() -> None:
    """Real signed-off Case 1 + gerber.zip must remain 0 P0 PASS after Slice 4 CAM enhancements."""
    snap = load_project("cases/case1_xiao_baseboard_v14_1/project")
    gate = run_cam_dfm_gate(snap, gerber_dir="cases/case1_xiao_baseboard_v14_1/manufacturing/gerber.zip")
    assert gate.status == "PASS", f"Unexpected P0s on Case 1: {[(f.rule_id, f.message) for f in gate.findings]}"
