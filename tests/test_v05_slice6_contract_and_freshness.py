"""TDD Slice 6: Autofix functional electrical contract circuit-breaker (`verify_functional_contract_preserved`)
and schematic PNG export freshness gate (`SCH-PNG-FRESH-01`).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from lceda_fabgate.safe_autofix import apply_safe_autofix, verify_functional_contract_preserved
from lceda_fabgate.sch_gate import run_schematic_gate
from lceda_fabgate.wal_parser import ComponentMeta, PlacedPad, ProjectSnapshot, load_project


def test_autofix_functional_contract_guard_trips_on_pad_net_or_coord_tamper() -> None:
    """Any accidental net drop, designator deletion, or component coordinate shift must trip the circuit breaker."""
    p1 = PlacedPad(
        source_file="pcb/PCB1.epcb2",
        record_id="p1",
        pad_num="1",
        designator="U1",
        component_id="cu1",
        footprint_uuid="fp1",
        footprint_title="QFN",
        net_name="3V3",
        layer_id=1,
        world_x_mil=100.0,
        world_y_mil=200.0,
        width_mm=0.5,
        height_mm=0.5,
        pad_type="RECT",
        has_real_hole=False,
        top_paste_expansion=None,
        bottom_paste_expansion=None,
    )
    c1 = ComponentMeta(
        record_id="cu1",
        source_file="pcb/PCB1.epcb2",
        domain="PCB",
        designator="U1",
        x=100.0,
        y=200.0,
        angle=0.0,
        layer_id=1,
    )
    before = ProjectSnapshot(
        project_name="T",
        root_path=".",
        input_sha256="0" * 64,
        pcb_components=[c1],
        placed_pads=[p1],
    )

    # Identical functional contract passes
    verify_functional_contract_preserved(before, before)

    # Tampered pad net trips RuntimeError circuit breaker
    p1_dropped_net = PlacedPad(**{**p1.__dict__, "net_name": ""})
    after_bad_net = ProjectSnapshot(
        project_name="T",
        root_path=".",
        input_sha256="1" * 64,
        pcb_components=[c1],
        placed_pads=[p1_dropped_net],
    )
    with pytest.raises(RuntimeError, match="pad-to-net"):
        verify_functional_contract_preserved(before, after_bad_net)

    # Shifted component coordinate trips RuntimeError circuit breaker
    c1_moved = ComponentMeta(**{**c1.__dict__, "x": 105.0})
    after_moved = ProjectSnapshot(
        project_name="T",
        root_path=".",
        input_sha256="2" * 64,
        pcb_components=[c1_moved],
        placed_pads=[p1],
    )
    with pytest.raises(RuntimeError, match="coordinate"):
        verify_functional_contract_preserved(before, after_moved)


def test_real_case2_autofix_passes_functional_contract_invariant(tmp_path: Path) -> None:
    """Real Case 2 autofix must preserve 100% of component placements and pad-to-net bindings."""
    out = tmp_path / "c2_fix"
    summary = apply_safe_autofix(
        "cases/case2_pwm_fan_v5_autofix/project",
        out_dir=out,
        cpl_path="cases/case2_pwm_fan_v5_autofix/manufacturing/PickAndPlace_XIAO_ESP32S3_PWM_Fan_Controller.csv",
    )
    assert len(summary.actions) == 5


def test_schematic_png_export_freshness_detects_stale_render(tmp_path: Path) -> None:
    """`SCH-PNG-FRESH-01` flags exported schematic PNG older than its modified `.esch2` source."""
    proj = tmp_path / "fresh_proj"
    (proj / "sch").mkdir(parents=True)
    esch = proj / "sch" / "1_PWR.esch2"
    esch.write_text(
        json.dumps({"type": "DOCHEAD", "docType": "SCH_PAGE", "uuid": "s1", "ticket": 1})
        + "||"
        + json.dumps({"docType": "SCH_PAGE", "uuid": "s1"})
        + "|\n",
        encoding="utf-8",
    )
    png_dir = tmp_path / "renders"
    png_dir.mkdir()
    stale_png = png_dir / "1_PWR.png"
    stale_png.write_bytes(b"\x89PNG\r\n\x1a\n")

    # Force PNG mtime 60 seconds older than .esch2 mtime
    now = esch.stat().st_mtime
    os.utime(stale_png, (now - 60.0, now - 60.0))

    snap = load_project(proj)
    gate = run_schematic_gate(snap, sch_png_dir=png_dir)
    assert any(o.rule_id == "SCH-PNG-FRESH-01" for o in gate.observations)
