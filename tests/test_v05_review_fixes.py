"""TDD regression tests for v0.5.0 Dual-Axis Review (Standards + Spec) fixes."""

from __future__ import annotations

import json
import os
from pathlib import Path

from lceda_fabgate.cam_dfm_gate import run_cam_dfm_gate
from lceda_fabgate.cli import main as cli_main
from lceda_fabgate.elec_mech_gate import run_elec_mech_gate
from lceda_fabgate.firmware_gate import parse_firmware_spec, run_firmware_gate
from lceda_fabgate.wal_parser import ComponentMeta, PlacedPad, ProjectSnapshot


def test_cli_check_sch_forwards_sch_png_dir_freshness(tmp_path: Path) -> None:
    """`--sch-png-dir` on `check-sch` and `audit` must reach `SCH-PNG-FRESH-01`."""
    proj = tmp_path / "p"
    (proj / "sch").mkdir(parents=True)
    esch = proj / "sch" / "1_PWR.esch2"
    esch.write_text(
        json.dumps({"type": "DOCHEAD", "docType": "SCH_PAGE", "uuid": "s1", "ticket": 1})
        + "||"
        + json.dumps({"docType": "SCH_PAGE", "uuid": "s1"})
        + "|\n",
        encoding="utf-8",
    )
    png_dir = tmp_path / "pngs"
    png_dir.mkdir()
    stale = png_dir / "1_PWR.png"
    stale.write_bytes(b"\x89PNG\r\n\x1a\n")
    now = esch.stat().st_mtime
    os.utime(stale, (now - 120.0, now - 120.0))

    out_dir = tmp_path / "out"
    cli_main(["audit", str(proj), "--sch-png-dir", str(png_dir), "--no-probe", "--out", str(out_dir)])
    rep = json.loads((out_dir / "fabgate-report.json").read_text(encoding="utf-8"))
    g2 = next(g for g in rep["gates"] if g["gate_id"] == "G2-SCHEMATIC")
    assert any(o["rule_id"] == "SCH-PNG-FRESH-01" for o in g2["observations"])


def test_firmware_parser_supports_constexpr_xiao_d_json_and_generic_mcu_fallback(tmp_path: Path) -> None:
    """C++ `constexpr int`, JSON `D0` aliases, comment stripping for USB_SERIAL_JTAG, and generic MCU fallback."""
    cpp = tmp_path / "pins.hpp"
    cpp.write_text(
        "// Target STM32G431 (NOTE: USB_SERIAL_JTAG in comment only!)\n"
        "constexpr int PIN_PWM_A = 8;\n"
        "const int PIN_EN = 9;\n",
        encoding="utf-8",
    )
    spec = parse_firmware_spec(cpp)
    assert spec.mcu_family == "generic"
    assert spec.uses_usb_serial_jtag is False
    assert 8 in spec.gpios and 9 in spec.gpios

    jpin = tmp_path / "pinmap.json"
    jpin.write_text(
        json.dumps({"board": "seeed_xiao_esp32s3", "pins": {"fan_en": "D0", "sda": "D4"}}),
        encoding="utf-8",
    )
    jspec = parse_firmware_spec(jpin)
    assert jspec.mcu_family == "esp32s3"
    assert 1 in jspec.gpios  # XIAO ESP32-S3 D0 -> GPIO1 (not GPIO0!)
    assert jspec.i2c_sda_gpio == 5


def test_firmware_pin_bridging_only_jx1_and_jx2_with_no_external_load_fails() -> None:
    """A net touching only JX1 and JX2 carrier headers with zero external load must fail `FW-PIN-01`."""
    def _p(des: str, num: str, net: str) -> PlacedPad:
        return PlacedPad(
            source_file="pcb/PCB1.epcb2",
            record_id=f"{des}_{num}",
            pad_num=num,
            designator=des,
            component_id=des,
            footprint_uuid="fp",
            footprint_title="HDR",
            net_name=net,
            layer_id=1,
            world_x_mil=0.0,
            world_y_mil=0.0,
            width_mm=1.0,
            height_mm=1.0,
            pad_type="OVAL",
            has_real_hole=True,
            top_paste_expansion=None,
            bottom_paste_expansion=None,
        )

    snap = ProjectSnapshot(
        project_name="DeadBridge",
        root_path=".",
        input_sha256="0" * 64,
        placed_pads=[_p("JX1", "1", "DEAD_HDR_BRIDGE"), _p("JX2", "1", "DEAD_HDR_BRIDGE")],
        pcb_nets={"DEAD_HDR_BRIDGE"},
    )
    # Write temp firmware referencing GPIO1 (JX1.1)
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        fw = Path(td) / "fw.yaml"
        fw.write_text("esp32:\n  board: seeed_xiao_esp32s3\nswitch:\n  - platform: gpio\n    pin: GPIO1\n", encoding="utf-8")
        gate = run_firmware_gate(snap, fw)
        assert gate.status == "FAIL"
        assert any(f.rule_id == "FW-PIN-01" for f in gate.findings)


def test_elec_05_allows_probe_tp_on_connector_side_of_series_resistor() -> None:
    """A `TP_J9_EN` probe pad on `J9_EN_EXT` before series resistor `R43` must NOT false-positive `ELEC-05`."""
    def _p(des: str, num: str, net: str) -> PlacedPad:
        return PlacedPad(
            source_file="pcb/PCB1.epcb2",
            record_id=f"{des}_{num}",
            pad_num=num,
            designator=des,
            component_id=des,
            footprint_uuid="fp",
            footprint_title="FP",
            net_name=net,
            layer_id=1,
            world_x_mil=0.0,
            world_y_mil=0.0,
            width_mm=1.0,
            height_mm=1.0,
            pad_type="RECT",
            has_real_hole=False,
            top_paste_expansion=None,
            bottom_paste_expansion=None,
        )

    snap = ProjectSnapshot(
        project_name="ProbeSafe",
        root_path=".",
        input_sha256="0" * 64,
        pcb_components=[
            ComponentMeta(record_id="j9", source_file="pcb", domain="PCB", designator="J9", value="USB-5P"),
            ComponentMeta(record_id="tp", source_file="pcb", domain="PCB", designator="TP_EXT_EN", value="TP"),
            ComponentMeta(record_id="r43", source_file="pcb", domain="PCB", designator="R43", value="1k"),
            ComponentMeta(record_id="u1", source_file="pcb", domain="PCB", designator="U1", value="XIAO"),
        ],
        placed_pads=[
            _p("J9", "1", "J9_VBUS"),
            _p("J9", "4", "J9_EN_EXT"),
            _p("TP_EXT_EN", "1", "J9_EN_EXT"),
            _p("R43", "1", "J9_EN_EXT"),
            _p("R43", "2", "XIAO_EN"),
            _p("U1", "21", "XIAO_EN"),
        ],
        pcb_nets={"J9_VBUS", "J9_EN_EXT", "XIAO_EN"},
    )
    gate = run_elec_mech_gate(snap)
    assert not any(f.rule_id == "ELEC-05" for f in gate.findings)


def test_cam_11_silk_line_crossing_solder_mask_opening_detected(tmp_path: Path) -> None:
    """A silkscreen line crossing a solder-mask opening (even when midpoint is offset) must trigger `CAM-11-SILK-ON-MASK`."""
    gdir = tmp_path / "g_cross"
    gdir.mkdir()
    # Mask box centered at (5.0, 5.0) mm, 1.0x1.0 mm ([4.5..5.5] x [4.5..5.5])
    (gdir / "Gerber_TopSolderMaskLayer.GTS").write_text(
        "%MOMM*%\n%FSLAX44Y44*%\n%ADD10R,1.0000X1.0000*%\nD10*\nX50000Y50000D03*\nM02*\n",
        encoding="utf-8",
    )
    # Silkscreen bar centered at (6.0, 5.0) mm, width=2.4 mm -> spans x=[4.8..7.2], overlapping mask [4.5..5.5],
    # even though its center cx=6.0 is outside the mask!
    (gdir / "Gerber_TopSilkscreenLayer.GTO").write_text(
        "%MOMM*%\n%FSLAX44Y44*%\n%ADD11R,2.4000X0.2000*%\nD11*\nX60000Y50000D03*\nM02*\n",
        encoding="utf-8",
    )
    gate = run_cam_dfm_gate(snapshot=None, gerber_dir=gdir)
    assert any(o.rule_id == "CAM-11-SILK-ON-MASK" for o in gate.observations)


def test_benchmark_case_spec_forwards_firmware_path() -> None:
    """`BenchmarkCaseSpec` must accept and forward `firmware_path` so `cases/benchmark-suite.json` runs `G3B-FIRMWARE`."""
    from lceda_fabgate.benchmark import BenchmarkCaseSpec, run_vendor_benchmark
    from lceda_fabgate.llm_reviewer import LlmConfig

    cases_dir = Path(__file__).resolve().parent.parent / "cases"
    spec = BenchmarkCaseSpec(
        case_id="case3_fw_bench",
        title="Case 3 with firmware_bad.yaml",
        project_path=str(cases_dir / "case3_defect_injection" / "project"),
        expected_release_verdict="RELEASE_BLOCKED",
        firmware_path=str(cases_dir / "case3_defect_injection" / "firmware_bad.yaml"),
    )
    cfg = LlmConfig(vendor="deepseek", model="deepseek-chat", api_key="dummy-key")
    res = run_vendor_benchmark(
        cfg,
        [spec],
        http_post=lambda _url, _hdr, _body, _t: {
            "choices": [{"message": {"content": '{"findings": []}'}}]
        },
    )
    assert res.overall_pass is True
    assert res.cases[0].p0_findings >= 4

