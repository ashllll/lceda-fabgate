"""TDD Slice 3: Deep Stage 3 electrical & mechanical deterministic rules distilled from local board lessons:
- `ELEC-05`: External USB/debug connector exposing unisolated MCU `EN`/`CHIP_PU` (5P OTG Pin-4 GND hold-in-reset)
- `ELEC-06`: Unidirectional TVS wired directly across raw battery input connector without series P-MOS
- `ELEC-07`: DC-DC internal gate-drive `VCC`/`INTVCC` bypass capacitor returning to `AGND` instead of `PGND`/`GND`
- `ELEC-09`: Power Schottky OR-ing into MOSFET control node with high-impedance (`>=22 kΩ`) pull-down resistor
- `MECH-02`: Narrow-pitch (`<2.54 mm`) backside pogo pins with oversized/flanged diameter (`clearance < 0.20 mm`)
- `MECH-03`: 3D cable plug keepout corridor obstructed by tall THT/pogo components
"""

from __future__ import annotations

import json
from pathlib import Path

from lceda_fabgate.elec_mech_gate import run_elec_mech_gate
from lceda_fabgate.wal_parser import ComponentMeta, PlacedPad, ProjectSnapshot, load_project

MM_TO_MIL = 1.0 / 0.0254


def _pad(des: str, num: str, net: str, x_mm: float = 0.0, y_mm: float = 0.0, diam_mm: float = 1.0) -> PlacedPad:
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
        world_x_mil=x_mm * MM_TO_MIL,
        world_y_mil=y_mm * MM_TO_MIL,
        width_mm=diam_mm,
        height_mm=diam_mm,
        pad_type="OVAL",
        has_real_hole=False,
        top_paste_expansion=None,
        bottom_paste_expansion=None,
    )


def _comp(des: str, mpn: str, val: str = "", mount: str = "SMD", x_mm: float = 0.0, y_mm: float = 0.0) -> ComponentMeta:
    return ComponentMeta(
        record_id=des,
        source_file="pcb/PCB1.epcb2",
        domain="PCB",
        designator=des,
        manufacturer_part=mpn,
        value=val or mpn,
        mount_type=mount,
        x=x_mm * MM_TO_MIL,
        y=y_mm * MM_TO_MIL,
    )


def _snap(comps: list[ComponentMeta], pads: list[PlacedPad]) -> ProjectSnapshot:
    return ProjectSnapshot(
        project_name="Slice3Fixture",
        root_path=".",
        input_sha256="0" * 64,
        pcb_components=comps,
        placed_pads=pads,
        pcb_nets={p.net_name for p in pads if p.net_name},
    )


def test_elec_05_external_usb_header_exposing_bare_xiao_en_blocked() -> None:
    """5P USB header J9 carrying USB_DP/USB_DM and directly tied to XIAO_EN must trigger ELEC-05."""
    snap = _snap(
        comps=[_comp("J9", "CONN-5P-USB"), _comp("U1", "XIAO-ESP32-S3"), _comp("PG7", "YZ1604", mount="THT")],
        pads=[
            _pad("J9", "1", "J9_VBUS"),
            _pad("J9", "2", "USB_DM"),
            _pad("J9", "3", "USB_DP"),
            _pad("J9", "4", "XIAO_EN"),  # Missing 1k series isolation resistor!
            _pad("U1", "21", "XIAO_EN"),
            _pad("PG7", "1", "XIAO_EN"),
        ],
    )
    gate = run_elec_mech_gate(snap)
    assert any(f.rule_id == "ELEC-05" and f.severity == "P0" for f in gate.findings)


def test_elec_06_unidirectional_tvs_across_raw_battery_input_blocked() -> None:
    """Unidirectional SMF5.0A directly across J_BAT raw terminals without series P-MOS triggers ELEC-06."""
    snap = _snap(
        comps=[_comp("J_BAT", "PH2.0-2P", mount="THT"), _comp("D1", "SMF5.0A"), _comp("U1", "TP4056")],
        pads=[
            _pad("J_BAT", "1", "VBAT_RAW"),
            _pad("J_BAT", "2", "GND"),
            _pad("D1", "1", "VBAT_RAW"),
            _pad("D1", "2", "GND"),
            _pad("U1", "4", "VBAT_RAW"),
        ],
    )
    gate = run_elec_mech_gate(snap)
    assert any(f.rule_id == "ELEC-06" and f.severity == "P0" for f in gate.findings)


def test_elec_07_dcdc_internal_vcc_cap_returning_to_agnd_blocked() -> None:
    """TPS552892 internal gate-drive LDO `VCC_552892` bypass cap C17 returning to `AGND` triggers ELEC-07."""
    snap = _snap(
        comps=[
            _comp("U2", "TPS552892RYQR"),
            _comp("C17", "CC1206", "10uF"),
            _comp("R18", "R0603", "0R"),
        ],
        pads=[
            _pad("U2", "18", "VCC_552892"),
            _pad("U2", "19", "AGND"),
            _pad("U2", "7", "GND"),
            _pad("C17", "1", "VCC_552892"),
            _pad("C17", "2", "AGND"),  # Bug! Injects 1-2A gate-drive pulses into AGND
            _pad("R18", "1", "AGND"),
            _pad("R18", "2", "GND"),
        ],
    )
    gate = run_elec_mech_gate(snap)
    assert any(f.rule_id == "ELEC-07" and f.severity == "P0" for f in gate.findings)


def test_elec_09_schottky_high_temp_leakage_into_100k_mosfet_gate_pulldown_blocked() -> None:
    """SS34 feeding MOSFET Q2 gate node with 100kΩ pull-down triggers ELEC-09 (`I_R(85C)*100k -> ~4.2V`)."""
    snap = _snap(
        comps=[
            _comp("D2", "SS34"),
            _comp("Q2", "AO3401A"),
            _comp("R9", "0402WGF1003TCE", "100kΩ"),
        ],
        pads=[
            _pad("D2", "1", "5V_OR_GATE"),
            _pad("D2", "2", "VSYS"),
            _pad("Q2", "1", "5V_OR_GATE"),
            _pad("Q2", "2", "VBAT"),
            _pad("Q2", "3", "VSYS"),
            _pad("R9", "1", "5V_OR_GATE"),
            _pad("R9", "2", "GND"),
        ],
    )
    gate = run_elec_mech_gate(snap)
    assert any(f.rule_id == "ELEC-09" and f.severity == "P0" for f in gate.findings)


def test_mech_02_oversized_flanged_pogo_on_1905mm_pitch_and_mech_03_corridor_blocked(tmp_path: Path) -> None:
    """Flanged Ø2.00mm pogos on 1.905mm XIAO battery pitch trigger MECH-02, and THT header in USB-C plug corridor triggers MECH-03."""
    snap = _snap(
        comps=[
            _comp("PG9", "POGO-2.0MM", mount="THT", x_mm=10.0, y_mm=10.0),
            _comp("PG10", "POGO-2.0MM", mount="THT", x_mm=10.0, y_mm=11.905),
            _comp("J_TALL", "HDR-TH-1X4P", mount="THT", x_mm=25.0, y_mm=42.0),
        ],
        pads=[
            _pad("PG9", "1", "BAT_POS", x_mm=10.0, y_mm=10.0, diam_mm=2.00),
            _pad("PG10", "1", "BAT_NEG", x_mm=10.0, y_mm=11.905, diam_mm=2.00),
            _pad("J_TALL", "1", "GND", x_mm=25.0, y_mm=42.0, diam_mm=1.70),
        ],
    )
    cfg = tmp_path / "stage3.json"
    cfg.write_text(
        json.dumps(
            {
                "keepout_corridors": [
                    {
                        "name": "USB-C Overmolded Cable Plug Corridor (26.8mm x 12.5mm)",
                        "x1_mm": 18.0,
                        "y1_mm": 35.0,
                        "x2_mm": 31.0,
                        "y2_mm": 61.8,
                        "allowed_designators": ["U_XIAO"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    gate = run_elec_mech_gate(snap, stage3_config_path=cfg)
    p0_rules = {f.rule_id for f in gate.findings if f.severity == "P0"}
    assert "MECH-02" in p0_rules
    assert "MECH-03" in p0_rules


def test_real_case1_and_case2_pass_all_new_slice3_elec_mech_rules() -> None:
    """Real signed-off Case 1 and Case 2 must pass all new ELEC-05/06/07/09 & MECH-02/03 rules with 0 P0."""
    for proj_dir, cfg_path in [
        ("cases/case1_xiao_baseboard_v14_1/project", "cases/case1_xiao_baseboard_v14_1/stage3-signoff.json"),
        ("cases/case2_pwm_fan_v5_autofix/project", "cases/case2_pwm_fan_v5_autofix/stage3-signoff.json"),
    ]:
        snap = load_project(proj_dir)
        gate = run_elec_mech_gate(snap, stage3_config_path=cfg_path)
        assert gate.status == "PASS", f"{proj_dir} failed with {[f.rule_id + ':' + f.message for f in gate.findings]}"
