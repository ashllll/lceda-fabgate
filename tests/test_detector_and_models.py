"""Day-1 unit tests for LCEDA-FabGate models and cross-platform CLI detector."""

from __future__ import annotations

from lceda_fabgate import __version__
from lceda_fabgate.eda_detector import (
    _parse_json_envelope,
    is_version_supported,
    parse_version_tuple,
)
from lceda_fabgate.models import Deviation, FabGateReport, Finding, GateResult


def test_version_parsing_and_gate() -> None:
    assert parse_version_tuple("4.1.140.8cc86230") == (4, 1, 140)
    assert parse_version_tuple("4.1.70") == (4, 1, 70)
    assert parse_version_tuple("invalid") is None
    assert is_version_supported("4.1.140") is True
    assert is_version_supported("4.1.70") is True
    assert is_version_supported("4.1.69") is False
    assert is_version_supported("3.2.217") is False


def test_parse_json_envelope_handles_multiline_noise() -> None:
    raw = 'WARNING: minor notice\n{"ok": true, "value": {"connected": true}}\n'
    parsed = _parse_json_envelope(raw)
    assert parsed is not None
    assert parsed["ok"] is True
    assert parsed["value"]["connected"] is True


def test_report_separates_hard_gates_from_observations_and_deviations() -> None:
    hard_pass = GateResult(
        gate_id="G4-CAM",
        title="CAM Strict DFM",
        status="PASS",
        hard_blocking=True,
        observations=[
            Finding(
                rule_id="OBS-RT-01",
                severity="P2",
                category="routing",
                message="1x same-net pad exit observation near Q1",
                designator="Q1",
            )
        ],
        deviations=[
            Deviation(
                rule_id="RT-33",
                location="(12.4, 28.1) mm",
                net="BAT_NEG",
                measured_geometry="0.339 mm center clearance",
                reason_unfixable="Locked same-net sense pad geometry",
                retest_condition="Re-check if R10 footprint rotates",
            )
        ],
    )
    report = FabGateReport(
        project_name="XIAO Universal Baseboard v14.1",
        project_path="cases/case1",
        fabgate_version=__version__,
        gates=[hard_pass],
    )
    assert report.release_allowed is True
    serialized = report.to_dict()
    assert serialized["release_allowed"] is True
    assert len(serialized["gates"][0]["deviations"]) == 1


def test_p0_blocking_finding_denies_release() -> None:
    hard_fail = GateResult(
        gate_id="G4-CAM",
        title="CAM Strict DFM",
        status="FAIL",
        hard_blocking=True,
        findings=[
            Finding(
                rule_id="CAM-02",
                severity="P0",
                category="paste",
                message="Spring pogo pin PG1 has 0.636 mm2 paste aperture on .GTP",
                designator="PG1",
                autofix_supported=True,
            )
        ],
    )
    report = FabGateReport(
        project_name="Buggy Inject Board",
        project_path="cases/case3",
        fabgate_version=__version__,
        gates=[hard_fail],
    )
    assert report.release_allowed is False
    assert hard_fail.blocking_failure_count == 1
