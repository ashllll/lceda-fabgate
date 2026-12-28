"""Wave 4 TDD specification tests for real 4.1.140 scoped autofix, version gate & 2D/3D previews."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from unittest.mock import patch

from lceda_fabgate import __version__
from lceda_fabgate.cam_dfm_gate import run_cam_dfm_gate
from lceda_fabgate.cli_runner import EdaCliRunner
from lceda_fabgate.eda_detector import detect_eda_client
from lceda_fabgate.models import EdaClientInfo, FabGateReport, GateResult
from lceda_fabgate.reporting import render_markdown_report
from lceda_fabgate.safe_autofix import apply_safe_autofix
from lceda_fabgate.wal_parser import load_project


def test_scoped_41140_autofix_clones_shared_dnp_footprint_and_preserves_smd_paste(tmp_path: Path) -> None:
    src = tmp_path / "src_proj"
    (src / "pcb").mkdir(parents=True)
    pcb_lines = [
        # Shared R1206 footprint used by BOTH populated R1 and DNP R10!
        '{"type":"DOCHEAD","ticket":10}||{"docType":"FOOTPRINT","uuid":"fp_r1206"}|',
        '{"type":"META","ticket":11,"id":"META"}||{"title":"R1206"}|',
        '{"type":"PAD","ticket":12,"id":"e1"}||{"layerId":1,"num":"1","centerX":-60,"centerY":0,"hole":null,"defaultPad":{"padType":"RECT","width":40,"height":60},"topPasteExpansion":0}|',
        '{"type":"FILL","ticket":13,"id":"f_paste"}||{"layerId":7,"path":[]}|',
        # Dedicated pogo footprint used only by THT PG1
        '{"type":"DOCHEAD","ticket":20}||{"docType":"FOOTPRINT","uuid":"fp_pogo"}|',
        '{"type":"META","ticket":21,"id":"META"}||{"title":"POGO-TH-1.5MM"}|',
        '{"type":"PAD","ticket":22,"id":"p1"}||{"layerId":1,"num":"1","centerX":0,"centerY":0,"hole":{"holeType":"ROUND","width":35.4,"height":35.4},"defaultPad":{"padType":"ELLIPSE","width":59,"height":59},"topPasteExpansion":0}|',
        # Main PCB subdoc
        '{"type":"DOCHEAD","ticket":100}||{"docType":"PCB","uuid":"pcb_main"}|',
        '{"type":"COMPONENT","ticket":101,"id":"c_r1"}||{"layerId":1,"x":500,"y":500,"angle":0,"attrs":{"Designator":"R1","Add into BOM":true}}|',
        '{"type":"ATTR","ticket":102,"id":"a_r1_fp"}||{"parentId":"c_r1","key":"Footprint","value":"fp_r1206"}|',
        '{"type":"COMPONENT","ticket":103,"id":"c_r10"}||{"layerId":1,"x":800,"y":500,"angle":0,"attrs":{"Designator":"R10","Add into BOM":false,"Value":"DNP"}}|',
        '{"type":"ATTR","ticket":104,"id":"a_r10_fp"}||{"parentId":"c_r10","key":"Footprint","value":"fp_r1206"}|',
        '{"type":"COMPONENT","ticket":105,"id":"c_pg1"}||{"layerId":1,"x":1000,"y":500,"angle":0,"attrs":{"Designator":"PG1","Add into BOM":true}}|',
        '{"type":"ATTR","ticket":106,"id":"a_pg1_fp"}||{"parentId":"c_pg1","key":"Footprint","value":"fp_pogo"}|',
        '{"type":"RULE","ticket":107,"id":"[\\"RULE\\",\\"COPPER\\",\\"copperRegion\\"]"}||{"ruleState":"DEFAULT","ruleContext":{"unit":"mm","track":{"isOpen":true,"content":[{"layerId":1,"connType":"NON_CONNECT"}]}}}|',
        '{"type":"POUR","ticket":108,"id":"p_gnd"}||{"layerId":1,"netName":"GND","name":"TOP_GND","order":1}|',
        '{"type":"POUR","ticket":109,"id":"p_sw"}||{"layerId":1,"netName":"SW_NODE","name":"TOP_SW","order":5}|',
        '{"type":"ATTR","ticket":110,"id":"a_l4_des"}||{"parentId":"c_r1","layerId":4,"key":"Designator","value":"R1","valueVisible":true,"mirror":true}|',
    ]
    # Write with CRLF initially to verify autofix normalizes to Unix LF (\n)!
    (src / "pcb" / "board.epcb2").write_bytes("\r\n".join(pcb_lines).encode("utf-8"))

    out_dir = tmp_path / "autofix_out"
    summary = apply_safe_autofix(src, out_dir=out_dir)
    assert len(summary.actions) >= 5

    fixed_epcb = Path(summary.copy_path) / "pcb" / "board.epcb2"
    raw_bytes = fixed_epcb.read_bytes()
    assert b"\r\n" not in raw_bytes, "Mutated .epcb2 must normalize to Unix LF (\\n)"
    assert b"pasteMaskEnabled" not in raw_bytes, "Must not inject non-schema pasteMaskEnabled key"

    snap_after = load_project(summary.copy_path)
    # Must NOT have spawned detached free PCB pads at EOF!
    assert snap_after.summary["free_pcb_pad_count"] == 0

    pads_by_des = {p.designator: p for p in snap_after.placed_pads}
    # R1 populated SMD paste MUST remain untouched!
    assert pads_by_des["R1"].footprint_uuid == "fp_r1206"
    assert pads_by_des["R1"].top_paste_expansion == 0.0
    assert pads_by_des["R1"].footprint_paste_fill_count == 1

    # R10 DNP MUST be rebound to a cloned no-paste footprint with identical title "R1206"!
    assert pads_by_des["R10"].footprint_uuid != "fp_r1206"
    assert pads_by_des["R10"].footprint_title == "R1206"
    assert pads_by_des["R10"].top_paste_expansion == -3937.008
    assert pads_by_des["R10"].footprint_paste_fill_count == 0

    # Re-auditing fixed copy must PASS CAM DFM with 0 P0 findings!
    cam_after = run_cam_dfm_gate(snapshot=snap_after)
    assert cam_after.status == "PASS"
    assert cam_after.blocking_failure_count == 0


def test_detector_rejects_outdated_version_in_top_level_ok(tmp_path: Path) -> None:
    fake_exe = tmp_path / "lceda-pro.exe"
    fake_exe.write_bytes(b"MZ")
    with patch("lceda_fabgate.eda_detector._candidate_paths", return_value=[("lceda-pro", "mainland", fake_exe, True)]), patch(
        "lceda_fabgate.eda_detector._run_cli",
        return_value=(0, "JLCEDA Pro 4.1.60\nUsage: lceda-pro doctor", ""),
    ):
        info = detect_eda_client()
        assert info.cli_capable is True
        assert info.min_version_ok is False
        assert info.ok is False


def test_cli_runner_exports_manufacture_and_2d_3d_previews_and_renders_report(tmp_path: Path) -> None:
    png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\nfake").decode("ascii")
    zip_b64 = base64.b64encode(b"PK\x03\x04fakezip").decode("ascii")
    csv_b64 = base64.b64encode("Designator\tSMD\nC1\tYes\n".encode("utf-16")).decode("ascii")

    client = EdaClientInfo(
        ok=True,
        distribution="lceda-pro",
        edition="mainland",
        executable="C:/Program Files/lceda-pro/lceda-pro.exe",
        version="4.1.140",
        cli_capable=True,
        min_version_ok=True,
    )
    runner = EdaCliRunner(client=client)
    proj = tmp_path / "demo.eprj3"
    proj.write_text(json.dumps({"name": "Demo"}), encoding="utf-8")

    with patch.object(runner, "open_headless_session", return_value="sess_1"), patch.object(
        runner, "close_session", return_value=True
    ) as mock_close, patch.object(
        runner,
        "invoke_js",
        side_effect=[
            {"gerberB64": zip_b64, "bomCsvB64": csv_b64, "cplCsvB64": csv_b64},
            {"pcb2dTopB64": png_b64, "pcb3dTopB64": png_b64, "pcb3dIsoB64": png_b64, "pcb3dBottomB64": png_b64},
        ],
    ):
        mfg = runner.export_manufacture_artifacts(proj, tmp_path / "mfg")
        assert Path(mfg["gerber_zip"]).is_file()
        assert Path(mfg["cpl_csv"]).is_file()

        previews = runner.export_2d_3d_previews(proj, tmp_path / "previews")
        assert Path(previews["pcb_2d_top"]).is_file()
        assert Path(previews["pcb_3d_iso"]).is_file()
        assert mock_close.call_count == 2  # Two isolated headless sessions cleanly destroyed!

    report = FabGateReport(
        project_name="Demo",
        project_path=str(proj),
        fabgate_version=__version__,
        gates=[GateResult(gate_id="G4-CAM-DFM", title="CAM", status="PASS")],
        preview_artifacts=previews,
    )
    md = render_markdown_report(report)
    assert "PCB 2D & 3D Visual Previews" in md
    assert "pcb_2d_top" in md
    assert "pcb_3d_iso" in md
