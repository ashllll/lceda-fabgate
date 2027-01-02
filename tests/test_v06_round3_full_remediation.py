"""Comprehensive regression tests for Round 3 adversarial blind audit remediation (P0-01..P0-15, P1-01..P1-13, P2-01..P2-03)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from lceda_fabgate.benchmark import (
    BenchmarkCaseSpec,
    CaseRunOutcome,
    VendorBenchmarkResult,
    aggregate_vendor_matrix,
    run_vendor_benchmark,
)
from lceda_fabgate.cam_dfm_gate import (
    _oriented_rect_gap_mm,
    parse_excellon_drills_text,
    parse_gerber_shapes,
    run_cam_dfm_gate,
)
from lceda_fabgate.cli import main as cli_main
from lceda_fabgate.cli_runner import EdaCliError, EdaCliRunner
from lceda_fabgate.datasheet_gate import run_datasheet_gate
from lceda_fabgate.eda_detector import _parse_json_envelope, detect_eda_client
from lceda_fabgate.elec_mech_gate import run_elec_mech_gate
from lceda_fabgate.firmware_gate import run_firmware_gate
from lceda_fabgate.llm_reviewer import LlmConfig, build_stage3_prompt, run_llm_stage3_review
from lceda_fabgate.models import Deviation, DoctorResult, EdaClientInfo, FabGateReport, Finding, GateResult
from lceda_fabgate.pipeline import load_deviations_file, run_audit, run_autofix_pipeline
from lceda_fabgate.reporting import render_markdown_report
from lceda_fabgate.safe_autofix import apply_safe_autofix
from lceda_fabgate.sch_gate import run_schematic_gate
from lceda_fabgate.smt_filter import filter_cpl_to_smt_only
from lceda_fabgate.wal_parser import load_project

REPO_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = REPO_ROOT / "cases"


def _rec(rtype: str, rid: str | None, ticket: int, payload: Any) -> str:
    hdr: dict[str, Any] = {"type": rtype, "ticket": ticket}
    if rid is not None:
        hdr["id"] = rid
    h_s = json.dumps(hdr, ensure_ascii=False, separators=(",", ":"))
    if payload is None:
        return f"{h_s}|||"
    p_s = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return f"{h_s}||{p_s}|"


def test_p0_01_to_p0_04_elec_mech_si_ohms_buck_inductor_esd_tvs_reset_and_sch_only(tmp_path: Path) -> None:
    # 1. P0-01 + P0-02 + P0-03:
    # - AGND-GND tied by "10 kΩ" must FAIL ELEC-08 (never misparsed as 10.0 Ω)
    # - SS34 Schottky driving MOSFET gate with "100 kΩ" / "47kOhm" / "100k_0402" pull-down must FAIL ELEC-09
    # - TPS54202 SW -> L1 -> USB_VBUS (no VOUT pin on U1) must FAIL ELEC-02, while USB_VBUS -> VIN -> SW -> L2 -> 3V3 PASSES
    # - USBLC6-2SC6 tied to single-rail VBUS (or single-anode BAT54C) must FAIL ELEC-03
    # - J_BAT -> F1 (fuse) -> D_TVS (SMBJ15AT3G) must FAIL ELEC-06
    # - External 5P USB EN -> R_JMP (0R) -> XIAO_EN must FAIL ELEC-05
    proj = tmp_path / "elec_p0"
    (proj / "pcb").mkdir(parents=True)
    lines = [
        _rec("DOCHEAD", None, 1, {"docType": "FOOTPRINT", "uuid": "fp2"}),
        _rec("META", "META", 2, {"title": "P2"}),
        _rec("PAD", "e1", 3, {"layerId": 1, "num": "1", "centerX": -20, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}}),
        _rec("PAD", "e2", 4, {"layerId": 1, "num": "2", "centerX": 20, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}}),
        _rec("PAD", "e3", 5, {"layerId": 1, "num": "3", "centerX": 0, "centerY": 20, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}}),
        _rec("PAD", "e4", 6, {"layerId": 1, "num": "4", "centerX": 0, "centerY": -20, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}}),
        _rec("PAD", "e5", 7, {"layerId": 1, "num": "5", "centerX": 40, "centerY": 20, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}}),
        _rec("DOCHEAD", None, 10, {"docType": "PCB", "uuid": "pcb1"}),
        # ELEC-08: 10 kΩ (with space before kΩ) between AGND and GND
        _rec("COMPONENT", "c_rtie", 11, {"layerId": 1, "x": 100, "y": 100, "footprint": "fp2", "attrs": {"Designator": "R_TIE", "Value": "10 kΩ"}}),
        _rec("PAD_NET", '["PAD_NET","c_rtie","1","e1"]', 12, {"padNet": "AGND"}),
        _rec("PAD_NET", '["PAD_NET","c_rtie","2","e2"]', 13, {"padNet": "GND"}),
        # ELEC-09: SS34 -> GATE_HI <- R_PD ("47kOhm") -> GND + Q1 MOSFET
        _rec("COMPONENT", "c_d_sch", 14, {"layerId": 1, "x": 200, "y": 100, "footprint": "fp2", "attrs": {"Designator": "D_OR", "Value": "SS34"}}),
        _rec("PAD_NET", '["PAD_NET","c_d_sch","1","e1"]', 15, {"padNet": "VIN_12V"}),
        _rec("PAD_NET", '["PAD_NET","c_d_sch","2","e2"]', 16, {"padNet": "GATE_HI"}),
        _rec("COMPONENT", "c_rpd", 17, {"layerId": 1, "x": 250, "y": 100, "footprint": "fp2", "attrs": {"Designator": "R_PD", "Value": "47kOhm"}}),
        _rec("PAD_NET", '["PAD_NET","c_rpd","1","e1"]', 18, {"padNet": "GATE_HI"}),
        _rec("PAD_NET", '["PAD_NET","c_rpd","2","e2"]', 19, {"padNet": "GND"}),
        _rec("COMPONENT", "c_q1", 20, {"layerId": 1, "x": 300, "y": 100, "footprint": "fp2", "attrs": {"Designator": "Q1", "Value": "AO3400"}}),
        _rec("PAD_NET", '["PAD_NET","c_q1","1","e1"]', 21, {"padNet": "GATE_HI"}),
        _rec("PAD_NET", '["PAD_NET","c_q1","2","e2"]', 22, {"padNet": "GND"}),
        _rec("PAD_NET", '["PAD_NET","c_q1","3","e3"]', 23, {"padNet": "LOAD_OUT"}),
        # ELEC-02 true positive: U_BUCK5 (TPS54202) VIN=VIN_12V, SW=$1N10 -> L1 -> USB_VBUS
        _rec("COMPONENT", "c_ub5", 24, {"layerId": 1, "x": 400, "y": 100, "footprint": "fp2", "attrs": {"Designator": "U_BUCK5", "Value": "TPS54202DDCR"}}),
        _rec("PAD_NET", '["PAD_NET","c_ub5","1","e1"]', 25, {"padNet": "GND"}),
        _rec("PAD_NET", '["PAD_NET","c_ub5","2","e2"]', 26, {"padNet": "$1N10"}),
        _rec("PAD_NET", '["PAD_NET","c_ub5","3","e3"]', 27, {"padNet": "VIN_12V"}),
        _rec("COMPONENT", "c_l1", 28, {"layerId": 1, "x": 450, "y": 100, "footprint": "fp2", "attrs": {"Designator": "L1", "Value": "10uH"}}),
        _rec("PAD_NET", '["PAD_NET","c_l1","1","e1"]', 29, {"padNet": "$1N10"}),
        _rec("PAD_NET", '["PAD_NET","c_l1","2","e2"]', 30, {"padNet": "USB_VBUS"}),
        # ELEC-02 negative control: U_BUCK33 powered FROM USB_VBUS on VIN, outputting 3V3 via L2
        _rec("COMPONENT", "c_ub33", 31, {"layerId": 1, "x": 500, "y": 100, "footprint": "fp2", "attrs": {"Designator": "U_BUCK33", "Value": "TPS54202DDCR"}}),
        _rec("PAD_NET", '["PAD_NET","c_ub33","1","e1"]', 32, {"padNet": "GND"}),
        _rec("PAD_NET", '["PAD_NET","c_ub33","2","e2"]', 33, {"padNet": "SW_3V3"}),
        _rec("PAD_NET", '["PAD_NET","c_ub33","3","e3"]', 34, {"padNet": "USB_VBUS"}),
        _rec("COMPONENT", "c_l2", 35, {"layerId": 1, "x": 550, "y": 100, "footprint": "fp2", "attrs": {"Designator": "L2", "Value": "4.7uH"}}),
        _rec("PAD_NET", '["PAD_NET","c_l2","1","e1"]', 36, {"padNet": "SW_3V3"}),
        _rec("PAD_NET", '["PAD_NET","c_l2","2","e2"]', 37, {"padNet": "3V3"}),
        # ELEC-03: USBLC6-2SC6 biased via fake single-rail BAT54C (only VBUS_EXT connected, no 2nd supply anode)
        _rec("COMPONENT", "c_jusb", 38, {"layerId": 1, "x": 600, "y": 100, "footprint": "fp2", "attrs": {"Designator": "J_EXT1", "Value": "USB_5P"}}),
        _rec("PAD_NET", '["PAD_NET","c_jusb","1","e1"]', 39, {"padNet": "VBUS"}),
        _rec("PAD_NET", '["PAD_NET","c_jusb","4","e4"]', 40, {"padNet": "EXT_EN_RAW"}),
        _rec("COMPONENT", "c_bat54", 41, {"layerId": 1, "x": 650, "y": 100, "footprint": "fp2", "attrs": {"Designator": "D_FAKE_OR", "Value": "BAT54C"}}),
        _rec("PAD_NET", '["PAD_NET","c_bat54","1","e1"]', 42, {"padNet": "VBUS"}),
        _rec("PAD_NET", '["PAD_NET","c_bat54","3","e3"]', 43, {"padNet": "ESD_RAIL"}),
        _rec("COMPONENT", "c_esd", 44, {"layerId": 1, "x": 700, "y": 100, "footprint": "fp2", "attrs": {"Designator": "U_ESD", "Value": "USBLC6-2SC6"}}),
        _rec("PAD_NET", '["PAD_NET","c_esd","5","e5"]', 45, {"padNet": "ESD_RAIL"}),
        _rec("PAD_NET", '["PAD_NET","c_esd","1","e1"]', 46, {"padNet": "USB_DP"}),
        _rec("PAD_NET", '["PAD_NET","c_esd","2","e2"]', 47, {"padNet": "GND"}),
        # ELEC-05: 0R resistor fails to isolate external 5P EN from XIAO_EN
        _rec("COMPONENT", "c_rjmp", 48, {"layerId": 1, "x": 750, "y": 100, "footprint": "fp2", "attrs": {"Designator": "R_EN0", "Value": "0R"}}),
        _rec("PAD_NET", '["PAD_NET","c_rjmp","1","e1"]', 49, {"padNet": "EXT_EN_RAW"}),
        _rec("PAD_NET", '["PAD_NET","c_rjmp","2","e2"]', 50, {"padNet": "XIAO_EN"}),
        _rec("COMPONENT", "c_mcu", 51, {"layerId": 1, "x": 800, "y": 100, "footprint": "fp2", "attrs": {"Designator": "U_XIAO", "Value": "XIAO_ESP32S3"}}),
        _rec("PAD_NET", '["PAD_NET","c_mcu","1","e1"]', 52, {"padNet": "XIAO_EN"}),
        # ELEC-06: J_BAT -> F1 (fuse) -> D_TVS (SMBJ15AT3G unidirectional reel suffix)
        _rec("COMPONENT", "c_jbat", 53, {"layerId": 1, "x": 850, "y": 100, "footprint": "fp2", "attrs": {"Designator": "J_BAT", "Value": "CONN_BAT"}}),
        _rec("PAD_NET", '["PAD_NET","c_jbat","1","e1"]', 54, {"padNet": "VBAT_IN"}),
        _rec("COMPONENT", "c_f1", 55, {"layerId": 1, "x": 900, "y": 100, "footprint": "fp2", "attrs": {"Designator": "F1", "Value": "045106.3MRL"}}),
        _rec("PAD_NET", '["PAD_NET","c_f1","1","e1"]', 56, {"padNet": "VBAT_IN"}),
        _rec("PAD_NET", '["PAD_NET","c_f1","2","e2"]', 57, {"padNet": "VBAT_FUSED"}),
        _rec("COMPONENT", "c_tvs", 58, {"layerId": 1, "x": 950, "y": 100, "footprint": "fp2", "attrs": {"Designator": "D_TVS", "Value": "SMBJ15AT3G"}}),
        _rec("PAD_NET", '["PAD_NET","c_tvs","1","e1"]', 59, {"padNet": "VBAT_FUSED"}),
        _rec("PAD_NET", '["PAD_NET","c_tvs","2","e2"]', 60, {"padNet": "GND"}),
    ]
    (proj / "pcb" / "b.epcb2").write_text("\n".join(lines) + "\n", encoding="utf-8")
    gate = run_elec_mech_gate(load_project(proj))
    by_rule = {f.rule_id: [x for x in gate.findings if x.rule_id == f.rule_id] for f in gate.findings}
    assert {"ELEC-02", "ELEC-03", "ELEC-05", "ELEC-06", "ELEC-08", "ELEC-09"}.issubset(by_rule)
    assert [f.designator for f in by_rule["ELEC-02"]] == ["U_BUCK5"]

    # 2. P0-04: Schematic-only input must NOT vacuous-PASS ELEC or feed 2D schematic coords into MECH-02/03
    sch_only = tmp_path / "sch_only.esch2"
    sch_only.write_text(
        "\n".join(
            [
                _rec("DOCHEAD", None, 1, {"docType": "SCH_PAGE", "uuid": "s1"}),
                _rec("COMPONENT", "cu1", 2, {"x": 100, "y": 100, "attrs": {"Designator": "J_USB1", "FootprintName": "USB-C-16P"}}),
                _rec("COMPONENT", "cu2", 3, {"x": 102, "y": 100, "attrs": {"Designator": "TP1", "FootprintName": "POGO-2.0MM"}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    snap_sch = load_project(sch_only)
    assert all(c.x is None and c.domain == "SCH" for c in snap_sch.authoritative_components())
    g_sch = run_elec_mech_gate(snap_sch)
    assert g_sch.status == "WARN"
    assert any(o.rule_id == "ELEC-OBS-NO-PCB-NETLIST" for o in g_sch.observations)
    assert not any(f.rule_id.startswith("MECH-") for f in g_sch.findings + g_sch.observations)


def test_p0_04_to_p0_06_and_p1_02_05_09_cam_wal_dnp_rotated_pads_paste_fill_and_readonly_zombie_autofix(tmp_path: Path) -> None:
    proj = tmp_path / "cam_rot_proj"
    (proj / "pcb").mkdir(parents=True)
    # 1. fp_dnp: SMD pads with topPasteExpansion=0 placed with Comment="DNP", MountType="DNP", Add into BOM="yes" -> CAM-02
    # 2. fp_hotrod: 2.60x0.40mm (102.362x15.748 mil) HotRod pad rotated 45 deg with topPasteExpansion=0 -> CAM-03
    # 3. fp_sig: 1.60x0.45mm (62.992x17.717 mil = 0.72 mm² < 2.0 mm²) rotated 45 deg with via at pad center -> CAM-13-VIA-IN-PAD
    # 4. fp_rc: populated R1 with topPasteExpansion=-3937.008 -> CAM-02-MISSING-PASTE
    # 5. fp_ep_overfill: 3.0x3.0mm EP with -3937.008 + two 1.45x2.95mm (57.087x116.142 mil) layerId=7 FILLs (95.1% > 80%) -> CAM-03
    # 6. fp_ep_via: 3.0x3.0mm EP (segmented 55%) + embedded 0.30mm layerId=12 thermal via (-3937.008) -> NO false CAM-02!
    # 7. fp_zombie: embedded FOOTPRINT padType="NONE" zero-size zombie pad -> CAM-07 autofixed even on read-only file!
    lines = [
        _rec("DOCHEAD", None, 1, {"docType": "FOOTPRINT", "uuid": "fp_rc"}),
        _rec("META", "META", 2, {"title": "R0603"}),
        _rec("PAD", "p1", 3, {"layerId": 1, "num": "1", "centerX": 0, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 32, "height": 35}, "topPasteExpansion": 0}),
        _rec("DOCHEAD", None, 5, {"docType": "FOOTPRINT", "uuid": "fp_rc_nopaste"}),
        _rec("META", "META", 6, {"title": "R0603_NP"}),
        _rec("PAD", "p1", 7, {"layerId": 1, "num": "1", "centerX": 0, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 32, "height": 35}, "topPasteExpansion": -3937.008}),
        _rec("DOCHEAD", None, 10, {"docType": "FOOTPRINT", "uuid": "fp_hotrod"}),
        _rec("META", "META", 11, {"title": "HOTROD_QFN"}),
        _rec("PAD", "p1", 12, {"layerId": 1, "num": "1", "centerX": 0, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 102.3622, "height": 15.748}, "topPasteExpansion": 0}),
        _rec("DOCHEAD", None, 15, {"docType": "FOOTPRINT", "uuid": "fp_sig"}),
        _rec("META", "META", 16, {"title": "SOIC"}),
        _rec("PAD", "p1", 17, {"layerId": 1, "num": "1", "centerX": 0, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 62.9921, "height": 17.7165}, "topPasteExpansion": 0}),
        _rec("DOCHEAD", None, 20, {"docType": "FOOTPRINT", "uuid": "fp_ep_over"}),
        _rec("META", "META", 21, {"title": "QFN_OVER"}),
        _rec("PAD", "ep", 22, {"layerId": 1, "num": "9", "centerX": 0, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 118.1102, "height": 118.1102}, "topPasteExpansion": -3937.008}),
        _rec("FILL", "f1", 23, {"layerId": 7, "path": [["R", -58.0, 58.0, 57.0866, 116.1417, 0, 0]]}),
        _rec("FILL", "f2", 24, {"layerId": 7, "path": [["R", 1.0, 58.0, 57.0866, 116.1417, 0, 0]]}),
        _rec("DOCHEAD", None, 25, {"docType": "FOOTPRINT", "uuid": "fp_ep_tvia"}),
        _rec("META", "META", 26, {"title": "QFN_TVIA"}),
        _rec("PAD", "ep", 27, {"layerId": 1, "num": "9", "centerX": 0, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 118.1102, "height": 118.1102}, "topPasteExpansion": -3937.008}),
        _rec("PAD", "tv", 28, {"layerId": 12, "num": "9", "centerX": 0, "centerY": 0, "hole": {"holeType": "ROUND", "width": 11.811, "height": 11.811}, "defaultPad": {"padType": "ELLIPSE", "width": 23.622, "height": 23.622}, "topPasteExpansion": -3937.008}),
        _rec("FILL", "g1", 29, {"layerId": 7, "path": [["R", -45.0, 45.0, 40.0, 80.0, 0, 0]]}),
        _rec("FILL", "g2", 30, {"layerId": 7, "path": [["R", 5.0, 45.0, 40.0, 80.0, 0, 0]]}),
        _rec("DOCHEAD", None, 35, {"docType": "FOOTPRINT", "uuid": "fp_zombie"}),
        _rec("META", "META", 36, {"title": "ZOMBIE_FP"}),
        _rec("PAD", "pz", 37, {"layerId": 12, "num": "1", "centerX": 0, "centerY": 0, "hole": {"holeType": "ROUND", "width": 0, "height": 0}, "defaultPad": {"padType": "NONE", "width": 0, "height": 0}}),
        _rec("DOCHEAD", None, 50, {"docType": "PCB", "uuid": "pcb_main"}),
        # Damaged 2-layer stackup where bottom copper thickness is 0 mil -> must FAIL CAM-08!
        _rec("LAYER_PHYS", '["LAYER_PHYS",1]', 51, {"material": "COPPER", "thickness": 1.378, "zIndex": 1}),
        _rec("LAYER_PHYS", '["LAYER_PHYS",101]', 52, {"material": "FR4", "thickness": 59.055, "zIndex": 2}),
        _rec("LAYER_PHYS", '["LAYER_PHYS",2]', 53, {"material": "COPPER", "thickness": 0.0, "zIndex": 3}),
        # Local PGND island (50x50, order=0) + larger VIN pour (100x100, order=1) + full-board GND flood (2000x2000, order=10) -> NO false CAM-04!
        _rec("POUR", "pr_pgnd", 54, {"layerId": 1, "netName": "PGND", "order": 0, "path": [["R", 0, 50, 50, 50, 0, 0]]}),
        _rec("POUR", "pr_vin", 55, {"layerId": 1, "netName": "VIN", "order": 1, "path": [["R", 0, 100, 100, 100, 0, 0]]}),
        _rec("POUR", "pr_gnd", 56, {"layerId": 1, "netName": "GND", "order": 10, "path": [["R", 0, 2000, 2000, 2000, 0, 0]]}),
        _rec("COMPONENT", "c_dnp", 60, {"layerId": 1, "x": 200, "y": 200, "angle": 0, "footprint": "fp_rc", "attrs": {"Designator": "C_DNP", "Value": "100nF", "Comment": "DNP", "MountType": "DNP", "Add into BOM": "yes"}}),
        _rec("COMPONENT", "c_hr", 61, {"layerId": 1, "x": 500, "y": 500, "angle": 45, "footprint": "fp_hotrod", "attrs": {"Designator": "U_HR", "Value": "TPS552892", "Add into BOM": "yes"}}),
        _rec("COMPONENT", "c_sig", 62, {"layerId": 1, "x": 800, "y": 500, "angle": 45, "footprint": "fp_sig", "attrs": {"Designator": "U_SIG", "Value": "LM358", "Add into BOM": "yes"}}),
        _rec("VIA", "v_vip", 63, {"centerX": 800, "centerY": 500, "holeDiameter": 11.811, "viaDiameter": 23.622, "netName": "SIG"}),
        _rec("COMPONENT", "c_rnp", 64, {"layerId": 1, "x": 1100, "y": 500, "angle": 0, "footprint": "fp_rc_nopaste", "attrs": {"Designator": "R_NOPASTE", "Value": "10k", "Add into BOM": "yes"}}),
        _rec("COMPONENT", "c_epo", 65, {"layerId": 1, "x": 1400, "y": 500, "angle": 0, "footprint": "fp_ep_over", "attrs": {"Designator": "U_EPOVER", "Value": "QFN", "Add into BOM": "yes"}}),
        _rec("COMPONENT", "c_ept", 66, {"layerId": 1, "x": 1700, "y": 500, "angle": 0, "footprint": "fp_ep_tvia", "attrs": {"Designator": "U_EPTVIA", "Value": "QFN_OK", "Add into BOM": "yes"}}),
        _rec("COMPONENT", "c_zmb", 67, {"layerId": 1, "x": 1900, "y": 500, "angle": 0, "footprint": "fp_zombie", "attrs": {"Designator": "MH_ZMB", "Value": "MH", "Add into BOM": "no"}}),
    ]
    pcb_file = proj / "pcb" / "b.epcb2"
    pcb_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    snap = load_project(proj)
    dnp_comp = next(c for c in snap.authoritative_components() if c.designator == "C_DNP")
    assert dnp_comp.mount_type == "DNP"

    gate = run_cam_dfm_gate(snapshot=snap)
    rules_by_des = {(f.rule_id, f.designator) for f in gate.findings}
    assert ("CAM-02", "C_DNP") in rules_by_des
    assert ("CAM-03", "U_HR") in rules_by_des
    assert ("CAM-13-VIA-IN-PAD", "U_SIG") in rules_by_des
    assert ("CAM-02-MISSING-PASTE", "R_NOPASTE") in rules_by_des
    assert ("CAM-03", "U_EPOVER") in rules_by_des
    assert ("CAM-02", "U_EPTVIA") not in rules_by_des
    assert ("CAM-03", "U_EPTVIA") not in rules_by_des
    assert not any(f.rule_id == "CAM-04" for f in gate.findings)
    assert any(f.rule_id == "CAM-08" for f in gate.findings)
    assert any(f.rule_id == "CAM-07" for f in gate.findings)

    # Make source file read-only on Windows and verify apply_safe_autofix succeeds AND removes embedded FOOTPRINT zombie pad!
    os.chmod(pcb_file, stat.S_IREAD)
    try:
        copy_dir = tmp_path / "fixed_copy"
        summary = apply_safe_autofix(proj, copy_dir)
        assert any(a.rule_id == "CAM-07" for a in summary.actions)
        after_gate = run_cam_dfm_gate(snapshot=load_project(copy_dir))
        assert not any(f.rule_id == "CAM-07" for f in after_gate.findings)
    finally:
        os.chmod(pcb_file, stat.S_IWRITE)


def test_p0_07_to_p0_09_gerber_grouped_blocks_gko_segments_g36_keyhole_lpc_excellon_m71_and_deviations(tmp_path: Path) -> None:
    # 1. Grouped RS-274X %FS...*MOMM*LPD*ADD10...*% block must scale 4:6 accurately to (10.0, 10.0) mm
    grouped_gtp = "%FSLAX46Y46*MOMM*LPD*ADD10R,1.0X1.0*%\nD10*\nX10000000Y10000000D03*\nM02*\n"
    shapes, loops = parse_gerber_shapes(grouped_gtp, "grouped.GTP")
    assert len(shapes) == 1 and abs(shapes[0].cx - 10.0) < 1e-4 and abs(shapes[0].cy - 10.0) < 1e-4

    # 2. Excellon METRIC,TZ,0000.0000 followed by M71 must NOT clobber 4:4 to 3:3
    drl_text = "M48\nMETRIC,TZ,0000.0000\nT01C3.200\n%\nM71\nT01\nX125000Y161500\nX000000Y300000G85X100000Y300000\nM30\n"
    hits = parse_excellon_drills_text(drl_text, "Drill_NPTH_Through.DRL")
    assert len(hits) == 2 and abs(hits[0].x_mm - 12.5) < 1e-4 and abs(hits[0].y_mm - 16.15) < 1e-4

    # 3. Full Gerber bundle:
    # - Multi-contour G36...G37 copper plane (0..25) with inner cutout (10..15, 13..19) -> NPTH at (12.5, 16.15) is SAFE!
    # - 10 mm G85 NPTH slot from (0,30) to (10,30) crossed at 1/4 span x=2.5 mm -> MUST FAIL CAM-07-NPTH!
    # - Segment-by-segment D02+D01 .GKO 50x50 outline + 0.60x6.00 mm internal slot at y=40 with nearby trace -> CAM-08-SLOT + CAM-08-SLOT-CLEARANCE!
    # - %LPD*% 2.0x2.0 paste at (5,5) 100% erased by %LPC*% 2.2x2.2 clear -> CAM-02-MISSING-PASTE!
    # - Circular .GTS mask opening Ø2.0 mm (R=1.0) at (40,10) with silk stroke at corner (40.88, 10.88) (dist=1.245 > 1.05) -> NO false CAM-11-SILK-ON-MASK!
    # - Unsegmented 3.0x3.0 mm EP in .GTP + .GTL at (35,10) -> Gerber-only CAM-03!
    gdir = tmp_path / "g_adv"
    gdir.mkdir()
    (gdir / "Gerber_TopLayer.GTL").write_text(
        "%FSLAX44Y44*MOMM*LPD*%\n"
        "%ADD10R,1.0000X1.0000*%\n"
        "%ADD11C,0.2000*%\n"
        "%ADD12R,3.0000X3.0000*%\n"
        "D10*\nX050000Y050000D03*\n"
        "D12*\nX350000Y100000D03*\n"
        "G36*\n"
        "X0Y0D02*\nX250000Y0D01*\nX250000Y250000D01*\nX0Y250000D01*\nX0Y0D01*\n"
        "X100000Y130000D02*\nX150000Y130000D01*\nX150000Y190000D01*\nX100000Y190000D01*\nX100000Y130000D01*\n"
        "G37*\n"
        "D11*\n"
        "X025000Y270000D02*\nX025000Y330000D01*\n"
        "X200000Y398500D02*\nX260000Y398500D01*\n"
        "M02*\n",
        encoding="utf-8",
    )
    (gdir / "Gerber_TopPasteMaskLayer.GTP").write_text(
        "%FSLAX44Y44*MOMM*LPD*%\n"
        "%ADD10R,2.0000X2.0000*%\n"
        "%ADD11R,2.2000X2.2000*%\n"
        "%ADD12R,3.0000X3.0000*%\n"
        "D10*\nX050000Y050000D03*\n"
        "%LPC*%\n"
        "D11*\nX050000Y050000D03*\n"
        "%LPD*%\n"
        "D12*\nX350000Y100000D03*\n"
        "M02*\n",
        encoding="utf-8",
    )
    (gdir / "Gerber_TopSolderMaskLayer.GTS").write_text(
        "%FSLAX44Y44*MOMM*LPD*%\n%ADD10C,2.0000*%\n%ADD11R,1.2000X1.2000*%\n%ADD12R,3.1000X3.1000*%\n"
        "D10*\nX400000Y100000D03*\nD11*\nX050000Y050000D03*\nD12*\nX350000Y100000D03*\nM02*\n",
        encoding="utf-8",
    )
    (gdir / "Gerber_TopSilkscreenLayer.GTO").write_text(
        "%FSLAX44Y44*MOMM*LPD*%\n%ADD10C,0.1000*%\nD10*\nX408800Y108800D02*\nX415000Y115000D01*\nM02*\n",
        encoding="utf-8",
    )
    (gdir / "Gerber_BoardOutlineLayer.GKO").write_text(
        "%FSLAX44Y44*MOMM*LPD*%\n%ADD10C,0.1000*%\nD10*\n"
        "X0Y0D02*\nX500000Y0D01*\n"
        "X500000Y0D02*\nX500000Y500000D01*\n"
        "X500000Y500000D02*\nX0Y500000D01*\n"
        "X0Y500000D02*\nX0Y0D01*\n"
        "X200000Y400000D02*\nX260000Y400000D01*\n"
        "X260000Y400000D02*\nX260000Y406000D01*\n"
        "X260000Y406000D02*\nX200000Y406000D01*\n"
        "X200000Y406000D02*\nX200000Y400000D01*\n"
        "M02*\n",
        encoding="utf-8",
    )
    (gdir / "Drill_NPTH_Through.DRL").write_text(drl_text, encoding="utf-8")

    g_proj = tmp_path / "g_adv_proj"
    (g_proj / "pcb").mkdir(parents=True)
    # R1 at (5,5) mm = (196.8504, 196.8504) mil (WAL paste open, Gerber paste 100% erased by %LPC*%)
    # U_GEP at (35,10) mm = (1377.9528, 393.7008) mil (WAL segmented via pasteSegmented=True, Gerber .GTP unsegmented 3.0x3.0 mm!)
    (g_proj / "pcb" / "gp.epcb2").write_text(
        "\n".join(
            [
                _rec("DOCHEAD", None, 1, {"docType": "FOOTPRINT", "uuid": "fp_r"}),
                _rec("META", "META", 2, {"title": "R0603"}),
                _rec("PAD", "p1", 3, {"layerId": 1, "num": "1", "centerX": 0, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 39.3701, "height": 39.3701}, "topPasteExpansion": 0}),
                _rec("DOCHEAD", None, 4, {"docType": "FOOTPRINT", "uuid": "fp_ep"}),
                _rec("META", "META", 5, {"title": "QFN"}),
                _rec("PAD", "ep", 6, {"layerId": 1, "num": "9", "centerX": 0, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 118.1102, "height": 118.1102}, "topPasteExpansion": -3937.008, "pasteSegmented": True, "pasteCoverageRatio": 0.55}),
                _rec("DOCHEAD", None, 10, {"docType": "PCB", "uuid": "p_gp"}),
                _rec("COMPONENT", "cr1", 11, {"layerId": 1, "x": 196.8504, "y": 196.8504, "footprint": "fp_r", "attrs": {"Designator": "R1", "Value": "10k", "Add into BOM": "yes"}}),
                _rec("COMPONENT", "cu1", 12, {"layerId": 1, "x": 1377.9528, "y": 393.7008, "footprint": "fp_ep", "attrs": {"Designator": "U_GEP", "Value": "QFN", "Add into BOM": "yes"}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    gate = run_cam_dfm_gate(snapshot=load_project(g_proj), gerber_dir=gdir)
    rule_ids = {f.rule_id for f in gate.findings}
    obs_ids = {o.rule_id for o in gate.observations}
    assert {"CAM-02-MISSING-PASTE", "CAM-03", "CAM-07-NPTH", "CAM-08-SLOT"}.issubset(rule_ids)
    assert "CAM-08-SLOT-CLEARANCE" in obs_ids
    assert "CAM-11-SILK-ON-MASK" not in obs_ids
    npth = [f for f in gate.findings if f.rule_id == "CAM-07-NPTH"]
    assert len(npth) == 1 and abs(npth[0].evidence["y_mm"] - 30.0) < 0.2

    # 4. WAL layerId=12 CIRCLE FILL M3 mounting hole crossed by layerId=1 LINE must FAIL CAM-07-NPTH
    m3_proj = tmp_path / "m3_fill"
    (m3_proj / "pcb").mkdir(parents=True)
    (m3_proj / "pcb" / "m3.epcb2").write_text(
        "\n".join(
            [
                _rec("DOCHEAD", None, 1, {"docType": "PCB", "uuid": "p_m3"}),
                _rec("FILL", "mh1", 2, {"layerId": 12, "netName": "", "path": [["CIRCLE", 157.4803, 157.4803, 62.9921]]}),
                _rec("LINE", "tr1", 3, {"layerId": 1, "netName": "VCC", "startX": 100.0, "startY": 157.4803, "endX": 220.0, "endY": 157.4803, "width": 10.0}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    g_m3 = run_cam_dfm_gate(snapshot=load_project(m3_proj))
    assert any(f.rule_id == "CAM-07-NPTH" for f in g_m3.findings)

    # 5. P0-09: Wildcard/short-substring deviations, empty gerber_dir, and non-EDA inputs fail closed!
    bad_dev = tmp_path / "bad_dev.json"
    bad_dev.write_text('{"deviations": [{"rule_id": "CAM-02", "measured_geometry": "x", "reason_unfixable": "y", "retest_condition": "z"}]}', encoding="utf-8")
    with pytest.raises(ValueError, match="location"):
        load_deviations_file(bad_dev, strict=True)
    short_dev = Deviation("CAM-08", "B1", None, "g", "r", "c")
    g_short = run_cam_dfm_gate(snapshot=load_project(CASES_DIR / "case3_defect_injection" / "project"), deviations=[short_dev])
    assert any(f.rule_id == "CAM-08" for f in g_short.findings)

    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()
    g_empty_gerb = run_cam_dfm_gate(snapshot=None, gerber_dir=empty_dir)
    assert g_empty_gerb.status == "FAIL" and any(f.rule_id == "CAM-00-EMPTY-GERBER" for f in g_empty_gerb.findings)
    assert cli_main(["check-cam", str(empty_dir)]) == 1
    readme = tmp_path / "README.md"
    readme.write_text("# Not an EDA file\n", encoding="utf-8")
    assert cli_main(["check-elec-mech", str(readme)]) == 1
    assert cli_main(["audit", str(empty_dir), "--no-probe"]) == 1


def test_p0_10_and_p1_04_smt_hybrid_usbc_bom_cols_case1_standalone_and_corrupt_xlsx(tmp_path: Path) -> None:
    # 1. Hybrid SMD USB-C (mount_type="SMD" in project, SMD=No in CPL) MUST stay in CPL_SMT_ONLY and pass SMT-03!
    proj = tmp_path / "usbc_proj"
    (proj / "pcb").mkdir(parents=True)
    (proj / "pcb" / "u.epcb2").write_text(
        "\n".join(
            [
                _rec("DOCHEAD", None, 1, {"docType": "FOOTPRINT", "uuid": "fp_usbc"}),
                _rec("META", "META", 2, {"title": "USB-C-SMD_16P"}),
                _rec("PAD", "a1", 3, {"layerId": 1, "num": "A1", "centerX": -20, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 12, "height": 35}}),
                _rec("PAD", "a2", 4, {"layerId": 1, "num": "A2", "centerX": 0, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 12, "height": 35}}),
                _rec("PAD", "a3", 5, {"layerId": 1, "num": "A3", "centerX": 20, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 12, "height": 35}}),
                _rec("PAD", "sh1", 6, {"layerId": 12, "num": "S1", "centerX": -100, "centerY": 0, "hole": {"holeType": "SLOT", "width": 24, "height": 40}, "defaultPad": {"padType": "OVAL", "width": 40, "height": 60}, "topPasteExpansion": -3937.008}),
                _rec("DOCHEAD", None, 10, {"docType": "PCB", "uuid": "p_u"}),
                _rec("COMPONENT", "c_usb", 11, {"layerId": 1, "x": 500, "y": 500, "footprint": "fp_usbc", "attrs": {"Designator": "USB1", "Value": "TYPE-C-16P", "Add into BOM": "yes"}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    cpl = tmp_path / "cpl_usbc.csv"
    cpl.write_text("Designator,Mid X,Mid Y,Layer,Rotation,Footprint,Comment,SMD\nUSB1,12.7mm,12.7mm,Top,0,USB-C-SMD_16P,TYPE-C-16P,No\n", encoding="utf-8")
    res, gate = filter_cpl_to_smt_only(cpl, output_csv=tmp_path / "usbc_smt.csv", snapshot=load_project(proj))
    assert gate.status == "PASS" and len(res.smt_only_rows) == 1

    # 2. Semicolon CSV with quoted commas + J_I2C1-J_I2C4 range + BOM Comment="10k" with Value="DNP" / "不贴" / MPN "H5.7_200C"
    cpl_semi = tmp_path / "semi.csv"
    cpl_semi.write_text(
        'Designator;Mid X;Mid Y;Layer;Rotation;Footprint;Comment\n'
        'J_I2C1;10mm;10mm;Top;0;CONN-SMD-4P;"I2C, port 1, 3.3V"\n'
        'J_I2C2;15mm;10mm;Top;0;CONN-SMD-4P;"I2C, port 2, 3.3V"\n'
        'J_I2C3;20mm;10mm;Top;0;CONN-SMD-4P;"I2C, port 3, 3.3V"\n'
        'J_I2C4;25mm;10mm;Top;0;CONN-SMD-4P;"I2C, port 4, 3.3V"\n',
        encoding="utf-8",
    )
    bom_semi = tmp_path / "bom_semi.csv"
    bom_semi.write_text(
        'Designator;Footprint;Comment;Value;Manufacturer Part\n'
        '"J_I2C1-J_I2C4";CONN-SMD-4P;"I2C, 4P";CONN_4P;BM04B-SRSS-TB\n'
        'R_DNP1;R0603;10k;DNP;RC0603FR-0710KL\n'
        'R_DNP2;R0603;不贴;10k;RC0603FR-0710KL\n'
        'JX1;CONN-7P;Header;1x7P;HDR_H5.7_200C\n',
        encoding="utf-8",
    )
    res2, gate2 = filter_cpl_to_smt_only(cpl_semi, output_csv=tmp_path / "semi_smt.csv", bom_path=bom_semi)
    assert gate2.status == "PASS" and len(res2.smt_only_rows) == 4

    # 3. Standalone Case 1 CPL + BOM (without --project): raw CPL strips THT/pogos with 0 SMT-03 mismatch,
    #    and purified CPL_SMT_ONLY + BOM passes with status == "PASS" and 0 findings!
    c1_mfg = CASES_DIR / "case1_xiao_baseboard_v14_1" / "manufacturing"
    _, g_c1_raw = filter_cpl_to_smt_only(
        c1_mfg / "XIAO_UNIVERSAL_BASE_CPL.csv",
        output_csv=tmp_path / "c1_standalone.csv",
        bom_path=c1_mfg / "XIAO_UNIVERSAL_BASE_BOM.csv",
        snapshot=None,
    )
    assert not any(f.rule_id == "SMT-03" for f in g_c1_raw.findings), g_c1_raw.findings
    _, g_c1_clean = filter_cpl_to_smt_only(
        tmp_path / "c1_standalone.csv",
        output_csv=tmp_path / "c1_standalone_recheck.csv",
        bom_path=c1_mfg / "XIAO_UNIVERSAL_BASE_BOM.csv",
        snapshot=None,
    )
    assert g_c1_clean.status == "PASS" and not g_c1_clean.findings, g_c1_clean.findings

    # 4. Corrupt fake .xlsx fails closed with SMT-00-CORRUPT-CPL (no uncaught BadZipFile)
    bad_xlsx = tmp_path / "bad.xlsx"
    bad_xlsx.write_text("<html>403 Forbidden</html>", encoding="utf-8")
    _, g_bad = filter_cpl_to_smt_only(bad_xlsx, output_csv=tmp_path / "bad_out.csv")
    assert g_bad.status == "FAIL" and any(f.rule_id == "SMT-00-CORRUPT-CPL" for f in g_bad.findings)


def test_p0_11_p0_12_p1_01_p1_03_datasheet_and_firmware_and_multipart_sync(tmp_path: Path) -> None:
    # 1. P0-11: Datasheet prefix boundary (TPS5420 != TPS54202), generic 10uH rejection, malformed manifest/checklist & path traversal block
    proj = tmp_path / "ds_fw_proj"
    (proj / "sch").mkdir(parents=True)
    (proj / "pcb").mkdir(parents=True)
    (proj / "sch" / "s1.esch2").write_text(
        "\n".join(
            [
                _rec("DOCHEAD", None, 1, {"docType": "SYMBOL", "uuid": "sym_mcu_a"}),
                _rec("PIN", "p1", 2, {"partId": "M.1", "x": 0, "y": 0, "length": 10}),
                _rec("ATTR", "a1", 3, {"parentId": "p1", "key": "Pin Number", "value": "1"}),
                _rec("ATTR", "a2", 4, {"parentId": "p1", "key": "Pin Name", "value": "GPIO45"}),
                _rec("DOCHEAD", None, 5, {"docType": "SYMBOL", "uuid": "sym_mcu_b"}),
                _rec("PIN", "p2", 6, {"partId": "M.2", "x": 0, "y": 0, "length": 10}),
                _rec("ATTR", "a3", 7, {"parentId": "p2", "key": "Pin Number", "value": "2"}),
                _rec("ATTR", "a4", 8, {"parentId": "p2", "key": "Pin Name", "value": "GPIO19"}),
                _rec("DOCHEAD", None, 9, {"docType": "SYMBOL", "uuid": "sym_flash"}),
                _rec("PIN", "pf", 10, {"partId": "F.1", "x": 0, "y": 0, "length": 10}),
                _rec("ATTR", "af1", 11, {"parentId": "pf", "key": "Pin Number", "value": "1"}),
                _rec("ATTR", "af2", 12, {"parentId": "pf", "key": "Pin Name", "value": "DI(IO0)"}),
                _rec("DOCHEAD", None, 20, {"docType": "SCH_PAGE", "uuid": "sp1"}),
                _rec("COMPONENT", "cm1", 21, {"x": 100, "y": 100, "attrs": {"Designator": "U_MCU1A", "Symbol": "sym_mcu_a", "Footprint": "fp_mcu", "Value": "ESP32-S3-WROOM-1", "Manufacturer Part": "ESP32-S3-WROOM-1"}}),
                _rec("COMPONENT", "cm2", 22, {"x": 200, "y": 100, "attrs": {"Designator": "U_MCU1B", "Symbol": "sym_mcu_b", "Footprint": "fp_mcu", "Value": "ESP32-S3-WROOM-1", "Manufacturer Part": "ESP32-S3-WROOM-1"}}),
                _rec("COMPONENT", "cf1", 23, {"x": 300, "y": 100, "attrs": {"Designator": "U1", "Symbol": "sym_flash", "Footprint": "fp_fl", "Value": "W25Q128JVSIQ", "Manufacturer Part": "W25Q128JVSIQ"}}),
                _rec("COMPONENT", "cu2", 24, {"x": 400, "y": 100, "attrs": {"Designator": "U2", "Symbol": "sym_flash", "Footprint": "fp_fl", "Value": "TPS54202DDCR", "Manufacturer Part": "TPS54202DDCR"}}),
                _rec("COMPONENT", "cl1", 25, {"x": 500, "y": 100, "attrs": {"Designator": "L1", "Symbol": "sym_flash", "Footprint": "fp_fl", "Value": "10uH", "Manufacturer Part": "SPH4018H100MT"}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (proj / "pcb" / "p1.epcb2").write_text(
        "\n".join(
            [
                _rec("DOCHEAD", None, 1, {"docType": "FOOTPRINT", "uuid": "fp_mcu"}),
                _rec("META", "META", 2, {"title": "ESP32_MOD"}),
                _rec("PAD", "e1", 3, {"layerId": 1, "num": "1", "centerX": 0, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 30, "height": 30}}),
                _rec("PAD", "e2", 4, {"layerId": 1, "num": "2", "centerX": 50, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 30, "height": 30}}),
                _rec("DOCHEAD", None, 5, {"docType": "FOOTPRINT", "uuid": "fp_fl"}),
                _rec("META", "META", 6, {"title": "SOIC8"}),
                _rec("PAD", "e1", 7, {"layerId": 1, "num": "1", "centerX": 0, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 30, "height": 30}}),
                _rec("DOCHEAD", None, 10, {"docType": "PCB", "uuid": "pcb1"}),
                _rec("COMPONENT", "pm1", 11, {"layerId": 1, "x": 100, "y": 100, "footprint": "fp_mcu", "attrs": {"Designator": "U_MCU1", "Value": "ESP32-S3-WROOM-1", "Manufacturer Part": "ESP32-S3-WROOM-1"}}),
                _rec("PAD_NET", '["PAD_NET","pm1","1","e1"]', 12, {"padNet": "EXT_3V3"}),
                _rec("PAD_NET", '["PAD_NET","pm1","2","e2"]', 13, {"padNet": "USB_DM"}),
                _rec("COMPONENT", "pf1", 14, {"layerId": 1, "x": 300, "y": 100, "footprint": "fp_fl", "attrs": {"Designator": "U1", "Value": "W25Q128JVSIQ", "Manufacturer Part": "W25Q128JVSIQ"}}),
                _rec("PAD_NET", '["PAD_NET","pf1","1","e1"]', 15, {"padNet": "GND"}),
                _rec("COMPONENT", "pu2", 16, {"layerId": 1, "x": 400, "y": 100, "footprint": "fp_fl", "attrs": {"Designator": "U2", "Value": "TPS54202DDCR", "Manufacturer Part": "TPS54202DDCR"}}),
                _rec("COMPONENT", "pl1", 17, {"layerId": 1, "x": 500, "y": 100, "footprint": "fp_fl", "attrs": {"Designator": "L1", "Value": "10uH", "Manufacturer Part": "SPH4018H100MT"}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    snap = load_project(proj)

    # P1-01: Underscore multi-unit U_MCU1A/U_MCU1B <-> U_MCU1 must NOT false-positive SCH-SYNC-01, and missing --sch-png-dir fails P0
    g_sch = run_schematic_gate(snap, sch_png_dir=tmp_path / "no_such_png_dir")
    assert not any(f.rule_id == "SCH-SYNC-01" for f in g_sch.findings)
    assert any(f.rule_id == "SCH-PNG-FRESH-01" and f.severity == "P0" for f in g_sch.findings)

    # P0-11 checks
    secret_file = tmp_path / "secret_outside.bin"
    secret_file.write_bytes(b"TOP_SECRET_BYTES_123456")
    ds_dir = tmp_path / "datasheets"
    ds_dir.mkdir()
    (ds_dir / "TPS5420_10uH_appnote.pdf").write_bytes(b"%PDF-1.7\nvalid minimal header " + b"0" * 200)
    bad_manifest = tmp_path / "bad_manifest.json"
    bad_manifest.write_text(
        json.dumps({"datasheets": [{"part": "TPS54202DDCR", "path": "../secret_outside.bin", "sha256": ""}]}),
        encoding="utf-8",
    )
    bad_cl = tmp_path / "bad_cl.json"
    bad_cl.write_text(json.dumps({"pre_fab": {"PF-01": {"status": "OPEN"}}, "post_fab": 123}), encoding="utf-8")
    g_ds = run_datasheet_gate(snap, datasheets_dir=ds_dir, manifest_path=bad_manifest, checklist_path=bad_cl)
    assert g_ds.status == "FAIL"
    ds_dump = json.dumps(g_ds.to_dict())
    assert "TOP_SECRET" not in ds_dump and secret_file.read_bytes().hex()[:16] not in ds_dump
    ds_rules = [f.rule_id for f in g_ds.findings]
    assert "DOC-04" in ds_rules and "DOC-03" in ds_rules
    missing_parts = {f.designator for f in g_ds.findings if f.rule_id == "DOC-02"}
    assert {"U2", "L1"}.issubset(missing_parts)

    # P0-12: ESPHome ${var}, inline flow dict, single named i2c bus vs default 0x48, `-` list cur_platform reset,
    # pcf8574 expander exclusion, multi-unit U_MCU1A GPIO45->EXT_3V3 strapping (while W25Q128 IO0->GND is NOT treated as MCU GPIO0!)
    fw_yml = tmp_path / "fw_s3.yaml"
    fw_yml.write_text(
        "substitutions:\n  usb_pin: GPIO19\n"
        "esp32:\n  board: esp32-s3-devkitc-1\n"
        "logger:\n  hardware_uart: USB_SERIAL_JTAG\n"
        "i2c: {sda: GPIO5, scl: GPIO6, id: bus_a}\n"
        "pcf8574:\n  - id: exp1\n    address: 0x20\n"
        "switch:\n  - platform: gpio\n    pin: {number: ${usb_pin}, inverted: true}\n"
        "  - platform: gpio\n    pin:\n      pcf8574: exp1\n      number: 0\n"
        "sensor:\n  - platform: modbus_controller\n    address: 1\n"
        "  - platform: tmp102\n    i2c_id: bus_a\n    address: 0x48\n"
        "  - platform: ads1115\n    address: 0x48\n",
        encoding="utf-8",
    )
    g_fw = run_firmware_gate(snap, fw_yml)
    fw_rules = [f.rule_id for f in g_fw.findings]
    assert "FW-USB-PIN-01" in fw_rules
    assert "FW-I2C-ADDR-01" in fw_rules
    strap_gpios = [f.evidence.get("gpio") for f in g_fw.findings if f.rule_id == "FW-STRAPPING-01"]
    assert strap_gpios == [45]  # W25Q128 DI(IO0)->GND ignored, expander number:0 ignored!

    # P1-03 + ESP32-C3 GPIO8/GPIO2 strapping
    c3_hw = tmp_path / "c3_strap"
    (c3_hw / "pcb").mkdir(parents=True)
    (c3_hw / "pcb" / "c3.epcb2").write_text(
        "\n".join(
            [
                _rec("DOCHEAD", None, 1, {"docType": "FOOTPRINT", "uuid": "fp_c3"}),
                _rec("META", "META", 2, {"title": "C3"}),
                _rec("PAD", "p6", 3, {"layerId": 1, "num": "GPIO6", "centerX": 0, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}}),
                _rec("PAD", "p7", 4, {"layerId": 1, "num": "GPIO7", "centerX": 40, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}}),
                _rec("PAD", "p8", 5, {"layerId": 1, "num": "GPIO8", "centerX": 80, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}}),
                _rec("DOCHEAD", None, 10, {"docType": "PCB", "uuid": "p_c3"}),
                _rec("COMPONENT", "cm", 11, {"layerId": 1, "x": 100, "y": 100, "footprint": "fp_c3", "attrs": {"Designator": "U1", "Value": "XIAO_ESP32_C3"}}),
                _rec("PAD_NET", '["PAD_NET","cm","GPIO6","p6"]', 12, {"padNet": "I2C_SDA"}),
                _rec("PAD_NET", '["PAD_NET","cm","GPIO7","p7"]', 13, {"padNet": "I2C_SCL"}),
                _rec("PAD_NET", '["PAD_NET","cm","GPIO8","p8"]', 14, {"padNet": "GND"}),
                _rec("COMPONENT", "cu", 15, {"layerId": 1, "x": 200, "y": 100, "footprint": "fp_c3", "attrs": {"Designator": "U2", "Value": "SHT40"}}),
                _rec("PAD_NET", '["PAD_NET","cu","GPIO6","p6"]', 16, {"padNet": "I2C_SDA"}),
                _rec("PAD_NET", '["PAD_NET","cu","GPIO7","p7"]', 17, {"padNet": "I2C_SCL"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    c3_json = tmp_path / "c3_pins.json"
    c3_json.write_text(json.dumps({"board": "my_custom_xiao_carrier_v1", "pins": {"i2c_sda": "D4", "i2c_scl": "D5"}}), encoding="utf-8")
    g_c3 = run_firmware_gate(load_project(c3_hw), c3_json)
    assert not any(f.rule_id in {"FW-I2C-SWAP-01", "FW-PIN-01"} for f in g_c3.findings)
    assert any(f.rule_id == "FW-STRAPPING-01" and f.evidence.get("gpio") == 8 for f in g_c3.findings)


def test_p0_13_p0_14_p1_06_to_p1_13_p2_03_llm_pipeline_cli_benchmark_and_reporting(tmp_path: Path) -> None:
    # 1. P0-13 + P1-08 + P1-13:
    # - api_key with trailing newline never leaks raw or \n-escaped secret on transport error
    # - Stage 3 prompt injects aligned ELEC-01..ELEC-09
    # - NEEDS_VERIFICATION + string unverified_risks produces 1 risk (not 20 char findings!) and blocks RELEASE_ALLOWED
    # - Truncated unclosed <think>{"verdict_recommendation":"PASS","findings":[]} fails closed
    # - "RELEASE_BLOCKED" + "CRITICAL" maps to P0 BLOCK
    # - list[dict] message.content, models/gemini-*, and gpt-5 (omits temperature) succeed
    c1_snap = load_project(CASES_DIR / "case1_xiao_baseboard_v14_1" / "project")
    prompt = build_stage3_prompt(c1_snap)
    for idx in range(1, 10):
        assert f"`ELEC-0{idx}`" in prompt

    secret_nl = "sk-LIVE-SUPER-SECRET-9999\n"

    def _boom_post(url: str, headers: dict[str, str], body: dict[str, Any], timeout: int) -> dict[str, Any]:
        raise ValueError(f"Invalid header value b'Bearer {secret_nl!r}' raw={secret_nl.strip()}")

    _, rec_err = run_llm_stage3_review(c1_snap, LlmConfig(vendor="openai", api_key=secret_nl), http_post=_boom_post)
    assert rec_err.status == "ERROR"
    assert "SUPER-SECRET" not in (rec_err.error or "")

    captured_calls: list[tuple[str, dict[str, Any]]] = []

    def _gpt5_list_post(url: str, headers: dict[str, str], body: dict[str, Any], timeout: int) -> dict[str, Any]:
        captured_calls.append((url, body))
        return {
            "choices": [
                {
                    "message": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    {
                                        "summary": "Verify hot-plug transient",
                                        "verdict_recommendation": "NEEDS_VERIFICATION",
                                        "findings": [],
                                        "unverified_risks": "Check thermal derating on Q1",
                                    }
                                ),
                            }
                        ]
                    }
                }
            ]
        }

    f_nv, rec_nv = run_llm_stage3_review(
        c1_snap,
        LlmConfig(vendor="openai", model="gpt-5-mini", api_key="sk-test-12345"),
        http_post=_gpt5_list_post,
    )
    assert "temperature" not in captured_calls[0][1]
    assert len(f_nv) == 1 and f_nv[0].message == "Check thermal derating on Q1"
    assert rec_nv.verdict_recommendation == "NEEDS_VERIFICATION"

    # Gemini "models/gemini-2.5-pro" must NOT double-prefix models/models/
    gem_urls: list[str] = []

    def _gem_post(url: str, headers: dict[str, str], body: dict[str, Any], timeout: int) -> dict[str, Any]:
        gem_urls.append(url)
        return {"candidates": [{"content": {"parts": [{"text": "<think>{\"verdict_recommendation\":\"PASS\",\"findings\":[]}"}]}}]}

    _, rec_trunc = run_llm_stage3_review(
        c1_snap,
        LlmConfig(vendor="gemini", model="models/gemini-2.5-pro", api_key="gem-key-12345"),
        http_post=_gem_post,
    )
    assert "models/models/" not in gem_urls[0]
    assert rec_trunc.status == "ERROR"  # Truncated unclosed <think> fails closed!

    # Pipeline with NEEDS_VERIFICATION LLM even when cold-reopen passes MUST NOT yield RELEASE_ALLOWED!
    min_proj = tmp_path / "min_clean"
    (min_proj / "sch").mkdir(parents=True)
    (min_proj / "sch" / "s.esch2").write_text(
        _rec("DOCHEAD", None, 1, {"docType": "SCH_PAGE", "uuid": "s1"}) + "\n"
        + _rec("COMPONENT", "c1", 2, {"x": 100, "y": 100, "attrs": {"Designator": "R1", "Value": "10k", "Supplier Part": "C25804"}}) + "\n",
        encoding="utf-8",
    )
    with (
        patch.object(EdaCliRunner, "available", property(lambda self: True)),
        patch.object(EdaCliRunner, "format_validate", return_value={"file": "s.esch2", "ok": True, "error_count": 0, "warning_count": 0, "problems": []}),
        patch.object(EdaCliRunner, "run_cold_reopen_drc", return_value=GateResult(gate_id="G5-COLD-REOPEN-DRC", title="Cold Reopen", status="PASS")),
    ):
        rep_nv = run_audit(
            min_proj,
            llm_config=LlmConfig(vendor="openai", model="gpt-5-mini", api_key="sk-test-12345"),
            llm_http_post=_gpt5_list_post,
            probe_eda=False,
            run_format_validate=True,
            run_cold_reopen=True,
        )
        assert rep_nv.release_verdict == "OFFLINE_CLEAN_UNVERIFIED"
        assert not rep_nv.release_allowed

    # 2. P0-14: When headless export_manufacture_artifacts fails, pre-fix CAM-05 P0s MUST NOT vanish via elif!
    g_cam05 = tmp_path / "g_cam05"
    g_cam05.mkdir()
    (g_cam05 / "Gerber_TopSolderMaskLayer.GTS").write_text("%FSLAX44Y44*MOMM*%\n%ADD10C,1.0000*%\nD10*\nX100000Y100000D03*\nM02*\n", encoding="utf-8")
    (g_cam05 / "Drill_PTH_Through.DRL").write_text("M48\nMETRIC\nT01C0.300\n%\nT01\nX10.000Y10.000\nM30\n", encoding="utf-8")
    with (
        patch.object(EdaCliRunner, "available", property(lambda self: True)),
        patch.object(EdaCliRunner, "export_manufacture_artifacts", side_effect=RuntimeError("export failed")),
        patch.object(EdaCliRunner, "run_cold_reopen_drc", return_value=GateResult(gate_id="G5-COLD-REOPEN-DRC", title="Cold Reopen", status="PASS")),
    ):
        b_cf, a_cf = run_autofix_pipeline(
            min_proj,
            out_dir=tmp_path / "cf_out",
            gerber_dir=g_cam05,
            probe_eda=False,
            run_cold_reopen=True,
        )
        assert b_cf.total_p0_findings == 1 and a_cf.total_p0_findings == 2
        after_cf_rules = {f.rule_id for g in a_cf.gates for f in g.findings}
        assert {"CAM-00-MFG-EXPORT-FAILED", "CAM-05"}.issubset(after_cf_rules)

    # 3. P0-14 + P1-06 + P1-07: _parse_json_envelope outer-only parsing + EdaCliRunner partial-sheet ERC & missing 3D guard
    assert _parse_json_envelope('{"ok":false,"meta":{"ok":true,"value":1}', require_ok=True) is None
    env_parsed = _parse_json_envelope('{"level":"info","msg":"boot"}\n{"ok":false,"error":{"code":"ERR"}}', require_ok=True)
    assert env_parsed is not None and env_parsed["ok"] is False

    fake_client = EdaClientInfo(ok=True, distribution="lceda-pro", edition="mainland", executable="lceda-pro", cli_capable=True, min_version_ok=True)
    runner = EdaCliRunner(client=fake_client)
    eprj = tmp_path / "demo.eprj3"
    eprj.write_text("{}", encoding="utf-8")
    with (
        patch.object(runner, "open_headless_session", return_value="sess_1"),
        patch.object(runner, "close_session", return_value=False),
        patch.object(
            runner,
            "invoke_js",
            return_value={
                "schExpectedCount": 3,
                "schCheckedCount": 1,
                "schPassed": True,
                "pcbCount": 1,
                "rebuiltCopper": True,
                "ratlineTotal": 0,
                "pcbDrcRaw": True,
                "pcbDetailedCount": 0,
                "pcbDetailedState": "passed",
                "pcbFailedItems": 0,
            },
        ),
    ):
        g_erc = runner.run_cold_reopen_drc(eprj)
        assert g_erc.status == "FAIL"
        assert any(f.rule_id == "CLI-ERC-02" for f in g_erc.findings)
        assert any(o.rule_id == "CLI-CLEANUP-WARN" for o in g_erc.observations)

    with (
        patch.object(runner, "open_headless_session", return_value="sess_2"),
        patch.object(runner, "close_session", return_value=False),
        patch.object(runner, "invoke_js", side_effect=EdaCliError("js boom")),
    ):
        g_exc = runner.run_cold_reopen_drc(eprj)
        assert g_exc.status == "FAIL"
        assert any(o.rule_id == "CLI-CLEANUP-WARN" for o in g_exc.observations)

    # 4. P1-09: .GM1 Gerber ZIP recognized, --protocol without --vendor works, missing --cpl returns JSON error rc=1
    gm1_zip = tmp_path / "only_outline.zip"
    with zipfile.ZipFile(gm1_zip, "w") as zf:
        zf.writestr("BoardOutline.GM1", "%FSLAX44Y44*MOMM*%\n%ADD10C,0.1000*%\nD10*\nX0Y0D02*\nX200000Y0D01*\nX200000Y200000D01*\nX0Y200000D01*\nX0Y0D01*\nM02*\n")
    rep_gm1 = run_audit(gm1_zip, probe_eda=False)
    g4_gm1 = next(g for g in rep_gm1.gates if g.gate_id == "G4-CAM-DFM")
    assert g4_gm1.status != "SKIPPED"
    assert cli_main(["filter-cpl", str(tmp_path / "nonexistent_cpl.csv"), "--out", str(tmp_path / "o.csv")]) == 1
    assert cli_main(["audit", str(min_proj), "--cpl", str(tmp_path / "nonexistent_cpl.csv"), "--no-probe"]) == 1

    # 5. P1-10: Vacuous PASS LLM rejected on RELEASE_BLOCKED board; mixed commits pinned; Case 2 benchmark-suite has 27 P0s
    suite_obj = json.loads((CASES_DIR / "benchmark-suite.json").read_text(encoding="utf-8"))
    specs = [BenchmarkCaseSpec(**item) for item in suite_obj["cases"]]
    assert specs[1].allow_pcb_auto_nets is True

    def _vacuous_pass_llm(url: str, headers: dict[str, str], body: dict[str, Any], timeout: int) -> dict[str, Any]:
        return {"choices": [{"message": {"content": '{"summary":"looks fine","verdict_recommendation":"PASS","findings":[]}'}}]}

    bench_vac = run_vendor_benchmark(
        LlmConfig(vendor="openai", api_key="sk-bench-12345"),
        specs,
        repo_root=REPO_ROOT,
        http_post=_vacuous_pass_llm,
    )
    assert bench_vac.cases[1].p0_findings == 27
    assert bench_vac.cases[1].passed is False and bench_vac.cases[2].passed is False
    assert bench_vac.overall_pass is False

    r_dirty = VendorBenchmarkResult("openai", "m1", "openai_compat", "0.5.0", "aaa1111", True, "t", "cmd", [CaseRunOutcome("c1", "t", "RELEASE_BLOCKED", "RELEASE_BLOCKED", 1, "OK", 1, 10, True, response_sha256="ab" * 32)])
    r_clean = VendorBenchmarkResult("openai", "m1", "openai_compat", "0.5.0", "aaa1111", False, "t", "cmd", [CaseRunOutcome("c1", "t", "RELEASE_BLOCKED", "RELEASE_BLOCKED", 1, "OK", 1, 10, True, response_sha256="cd" * 32)])
    r_other = VendorBenchmarkResult("anthropic", "m2", "anthropic", "0.5.0", "bbb2222", False, "t", "cmd", [CaseRunOutcome("c1", "t", "RELEASE_BLOCKED", "RELEASE_BLOCKED", 1, "OK", 1, 10, True, response_sha256="ef" * 32)])
    agg = aggregate_vendor_matrix([r_dirty, r_clean, r_other], require_clean_git=True)
    assert agg["fixed_git_commit"] == "aaa1111"
    assert agg["passed_vendors"] == ["openai"]

    # 6. P1-11 + P2-03: Markdown report wraps preview path with spaces/parens in <...>, renders doctor & designator/net
    rep_md = FabGateReport(
        project_name="DemoBoard",
        project_path="demo",
        fabgate_version="0.5.0",
        doctor=DoctorResult(ok=False, connected=False, error="Bridge offline\nline2"),
        preview_artifacts={"pcb_3d_iso": str(tmp_path / "dir (v2)" / "pcb 3d (iso).png")},
        gates=[
            GateResult(
                gate_id="G3",
                title="Elec",
                status="FAIL",
                findings=[Finding(rule_id="ELEC-02", severity="P0", category="elec", message="Backfeed `SW`\nline2", designator="U1", net="USB_VBUS")],
            )
        ],
    )
    md_out = render_markdown_report(rep_md)
    assert "![pcb_3d_iso](<" in md_out and "(iso).png>)" in md_out
    assert "EDA Bridge Doctor" in md_out
    assert "U1" in md_out and "USB_VBUS" in md_out


def test_p0_15_and_p1_12_case3_strict_41140_format_validate_and_physical_consistency(tmp_path: Path) -> None:
    c3 = CASES_DIR / "case3_defect_injection"
    snap = load_project(c3 / "project")
    # 1. R1, R2, R3 rotation in cpl_raw.csv matches PCB1.epcb2 (0 deg)
    cpl_lines = (c3 / "cpl_raw.csv").read_text(encoding="utf-8").splitlines()
    for row in cpl_lines[1:]:
        cols = row.split(",")
        if cols[0] in {"R1", "R2", "R3"}:
            assert float(cols[4]) == 0.0

    # 2. via_1 in PCB1.epcb2 matches Drill_PTH_Through.DRL & .GTS at (30.0, 20.0) mm and is untented (topSolderExpansion > 0)
    vias = snap.pcb_documents()[0].by_type("VIA")
    assert len(vias) == 1
    vp = vias[0].payload
    assert abs(float(vp["centerX"]) * 0.0254 - 30.0) < 0.01 and abs(float(vp["centerY"]) * 0.0254 - 20.0) < 0.01
    assert float(vp["topSolderExpansion"]) > 0.0

    # 3. Run strict official lceda-pro 4.1.140 format validate (without --lenient) on ALL Case 3 files (.ecfg, .esch2, .epcb2)
    # both BEFORE and AFTER apply_safe_autofix!
    info = detect_eda_client()
    if info.executable and Path(info.executable).is_file():
        fake_home = tmp_path / "lceda_home"
        (fake_home / "Documents" / "LCEDA-Pro").mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["USERPROFILE"] = str(fake_home)
        env["APPDATA"] = str(fake_home / "AppData" / "Roaming")
        env["LOCALAPPDATA"] = str(fake_home / "AppData" / "Local")

        fixed_dir = tmp_path / "c3_autofixed"
        apply_safe_autofix(c3 / "project", fixed_dir)

        for root_dir in (c3 / "project", fixed_dir):
            found_files = [f for f in sorted(root_dir.rglob("*")) if f.suffix.lower() in {".ecfg", ".esch2", ".epcb2"}]
            assert len(found_files) == 3
            for doc_f in found_files:
                proc = subprocess.run(
                    [info.executable, "format", "validate", "--file", doc_f.as_posix(), "--max-problems", "10"],
                    env=env,
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                )
                assert proc.returncode == 0, proc.stderr
                envelope = json.loads(proc.stdout.strip().splitlines()[-1])
                val = envelope["value"]
                assert val["ok"] is True, f"{root_dir.name}/{doc_f.name} failed strict 4.1.140 format validate: {val}"
                assert val["summary"]["error"] == 0 and val["summary"]["warning"] == 0


def test_cam02_missing_paste_on_one_pad_not_masked_by_sibling_fill(tmp_path: Path) -> None:
    proj = tmp_path / "two_pad"
    (proj / "pcb").mkdir(parents=True)
    lines = [
        _rec("DOCHEAD", None, 1, {"docType": "FOOTPRINT", "uuid": "fp"}),
        _rec("META", "META", 2, {"title": "R0603"}),
        _rec("PAD", "p1", 3, {"layerId": 1, "num": "1", "centerX": -20, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}, "topPasteExpansion": -3937.008}),
        _rec("PAD", "p2", 4, {"layerId": 1, "num": "2", "centerX": 20, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}, "topPasteExpansion": -3937.008}),
        _rec("FILL", "f1", 5, {"layerId": 7, "path": [["R", -30, 10, 20, 20, 0, 0]]}),
        _rec("DOCHEAD", None, 10, {"docType": "PCB", "uuid": "pcb"}),
        _rec("COMPONENT", "c1", 11, {"layerId": 1, "x": 500, "y": 500, "footprint": "fp", "attrs": {"Designator": "R1", "Value": "10k", "Add into BOM": "yes"}}),
    ]
    (proj / "pcb" / "a.epcb2").write_text("\n".join(lines) + "\n", encoding="utf-8")
    snap = load_project(proj)
    pads = {p.pad_num: p for p in snap.placed_pads if p.designator == "R1"}
    assert pads["1"].overlapping_paste_fill_count == 1
    assert pads["2"].overlapping_paste_fill_count == 0
    gate = run_cam_dfm_gate(snapshot=snap)
    assert gate.status == "FAIL"
    assert any(f.rule_id == "CAM-02-MISSING-PASTE" and f.designator == "R1" for f in gate.findings)


def test_round3_extra_obb_diagonal_gap_and_llm_missing_verdict_fail_closed() -> None:
    # Diagonal corner-to-corner separation must be Euclidean, not the SAT axis projection gap.
    gap = _oriented_rect_gap_mm(0.0, 0.0, 0.2, 0.2, 0.0, 0.45, 0.45, 0.2, 0.2, 0.0)
    assert abs(gap - (0.25 * (2.0 ** 0.5))) < 1e-9
    assert _oriented_rect_gap_mm(0.0, 0.0, 1.0, 1.0, 0.0, 0.5, 0.5, 1.0, 1.0, 0.0) == 0.0

    snap = load_project(CASES_DIR / "case1_xiao_baseboard_v14_1" / "project")

    def _missing_verdict_post(url: str, headers: dict[str, str], body: dict[str, Any], timeout: int) -> dict[str, Any]:
        return {"choices": [{"message": {"content": '{"findings":[]}'}}]}

    findings, rec = run_llm_stage3_review(
        snap,
        LlmConfig(vendor="openai", api_key="sk-test-12345"),
        http_post=_missing_verdict_post,
    )
    assert rec.verdict_recommendation == "NEEDS_VERIFICATION"
    assert any(f.rule_id == "LLM-VERIFY-01" and f.category == "llm_unverified_risk" for f in findings)


def test_g85_long_npth_slot_does_not_skip_edge_copper_between_samples(tmp_path: Path) -> None:
    gdir = tmp_path / "slot_edge"
    gdir.mkdir()
    # 12 mm long x Ø8 mm NPTH slot along y=30; copper flash sits on the slot edge at x=1.5,
    # halfway between the coarse 3 mm sample points.
    (gdir / "Drill_NPTH_Through.DRL").write_text(
        "M48\nMETRIC,TZ,0000.0000\nT01C8.000\n%\nT01\nX000000Y300000G85X120000Y300000\nM30\n",
        encoding="utf-8",
    )
    (gdir / "Gerber_TopLayer.GTL").write_text(
        "%FSLAX44Y44*MOMM*LPD*%\n%ADD10C,0.1000*%\nD10*\nX015000Y340000D03*\nM02*\n",
        encoding="utf-8",
    )
    gate = run_cam_dfm_gate(snapshot=None, gerber_dir=gdir)
    assert gate.status == "FAIL"
    assert any(f.rule_id == "CAM-07-NPTH" for f in gate.findings)


def test_elec02_named_inductor_designator_is_traversed(tmp_path: Path) -> None:
    proj = tmp_path / "named_inductor"
    (proj / "pcb").mkdir(parents=True)
    lines = [
        _rec("DOCHEAD", None, 1, {"docType": "FOOTPRINT", "uuid": "fp"}),
        _rec("META", "META", 2, {"title": "SOT"}),
        _rec("PAD", "e1", 3, {"layerId": 1, "num": "1", "centerX": -20, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}}),
        _rec("PAD", "e2", 4, {"layerId": 1, "num": "2", "centerX": 20, "centerY": 0, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}}),
        _rec("PAD", "e3", 5, {"layerId": 1, "num": "3", "centerX": 0, "centerY": 20, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}}),
        _rec("PAD", "e4", 6, {"layerId": 1, "num": "4", "centerX": 0, "centerY": -20, "defaultPad": {"padType": "RECT", "width": 20, "height": 20}}),
        _rec("DOCHEAD", None, 10, {"docType": "PCB", "uuid": "pcb"}),
        _rec("COMPONENT", "cu", 11, {"layerId": 1, "x": 100, "y": 100, "footprint": "fp", "attrs": {"Designator": "U1", "Value": "TPS54202DDCR"}}),
        _rec("PAD_NET", '["PAD_NET","cu","1","e1"]', 12, {"padNet": "GND"}),
        _rec("PAD_NET", '["PAD_NET","cu","2","e2"]', 13, {"padNet": "SW_NODE"}),
        _rec("PAD_NET", '["PAD_NET","cu","3","e3"]', 14, {"padNet": "VIN_12V"}),
        _rec("COMPONENT", "cl", 15, {"layerId": 1, "x": 150, "y": 100, "footprint": "fp", "attrs": {"Designator": "L_BUCK1", "Value": "10uH"}}),
        _rec("PAD_NET", '["PAD_NET","cl","1","e1"]', 16, {"padNet": "SW_NODE"}),
        _rec("PAD_NET", '["PAD_NET","cl","2","e2"]', 17, {"padNet": "USB_VBUS"}),
    ]
    (proj / "pcb" / "b.epcb2").write_text("\n".join(lines) + "\n", encoding="utf-8")
    gate = run_elec_mech_gate(load_project(proj))
    assert any(f.rule_id == "ELEC-02" and f.designator == "U1" for f in gate.findings)
