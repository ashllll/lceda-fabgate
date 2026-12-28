"""Stage 0–5 zero-trust pre-fab pipeline orchestrator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import __version__
from .cam_dfm_gate import run_cam_dfm_gate
from .cli_runner import EdaCliRunner
from .datasheet_gate import run_datasheet_gate
from .eda_detector import detect_eda_client, probe_doctor
from .elec_mech_gate import ZAxisStackupSpec, run_elec_mech_gate
from .firmware_gate import run_firmware_gate
from .llm_reviewer import LlmConfig, run_llm_stage3_review
from .models import Deviation, FabGateReport, GateResult, LlmReviewRecord
from .safe_autofix import apply_safe_autofix
from .sch_gate import run_schematic_gate
from .smt_filter import filter_cpl_to_smt_only
from .wal_parser import SUPPORTED_DOC_SUFFIXES, load_project, resolve_eprj3_root


def load_deviations_file(path: str | Path | None) -> list[Deviation]:
    """Load documented physical deviations from a JSON file if provided."""
    if not path:
        return []
    p = Path(path).resolve()
    if not p.is_file():
        return []
    raw = json.loads(p.read_text(encoding="utf-8"))
    items = raw.get("deviations", raw) if isinstance(raw, dict) else raw
    result: list[Deviation] = []
    for item in items:
        if isinstance(item, dict):
            result.append(
                Deviation(
                    rule_id=str(item.get("rule_id", "DEV-00")),
                    location=str(item.get("location", "")),
                    net=item.get("net"),
                    measured_geometry=str(item.get("measured_geometry", "")),
                    reason_unfixable=str(item.get("reason_unfixable", "")),
                    retest_condition=str(item.get("retest_condition", "")),
                )
            )
    return result


def _collect_format_validate_results(
    project_path: Path,
    runner: EdaCliRunner,
    *,
    lenient: bool = True,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if not runner.available:
        return results
    root, _, _ = resolve_eprj3_root(project_path)
    targets: list[Path] = []
    if root.is_file() and root.suffix.lower() in SUPPORTED_DOC_SUFFIXES:
        targets.append(root)
    elif root.is_dir():
        for sub in ("sch", "pcb"):
            sdir = root / sub
            if sdir.is_dir():
                targets.extend(
                    sorted(f for f in sdir.rglob("*") if f.is_file() and f.suffix.lower() in SUPPORTED_DOC_SUFFIXES)
                )
        if not targets:
            targets.extend(
                sorted(f for f in root.rglob("*") if f.is_file() and f.suffix.lower() in SUPPORTED_DOC_SUFFIXES)
            )
    for t in targets:
        results.append(runner.format_validate(t, lenient=lenient))
    return results


def run_audit(
    project_path: str | Path,
    *,
    datasheets_dir: str | Path | None = None,
    checklist_path: str | Path | None = None,
    manifest_path: str | Path | None = None,
    gerber_dir: str | Path | None = None,
    cpl_path: str | Path | None = None,
    bom_path: str | Path | None = None,
    firmware_path: str | Path | None = None,
    sch_png_dir: str | Path | None = None,
    deviations_path: str | Path | None = None,
    stage3_config_path: str | Path | None = None,
    z_axis_specs: list[ZAxisStackupSpec] | None = None,
    llm_config: LlmConfig | None = None,
    llm_http_post: Any = None,
    references_dir: str | Path | None = None,
    probe_eda: bool = True,
    run_format_validate: bool = False,
    run_cold_reopen: bool = False,
    allow_pcb_auto_nets: bool = False,
    export_previews_dir: str | Path | None = None,
) -> FabGateReport:
    """Execute read-only Stage 0–4 (+ Stage 3 deterministic/LLM + optional Stage 5 CLI) audit."""
    proj = Path(project_path).resolve()
    snapshot = load_project(proj)
    unverified: list[str] = []

    client = detect_eda_client() if probe_eda else None
    doctor = probe_doctor(client) if (probe_eda and client and client.ok) else None
    runner = EdaCliRunner(client=client) if client else None

    if not probe_eda:
        unverified.append("EDA desktop CLI probe was skipped (--no-probe).")
    elif client and not client.ok:
        unverified.append("No supported EasyEDA Pro / JLCEDA Pro CLI (>=4.1.70) detected on this host.")

    fv_results: list[dict[str, Any]] = []
    if run_format_validate and runner and runner.available:
        fv_results = _collect_format_validate_results(proj, runner, lenient=True)
    elif not run_format_validate:
        unverified.append("Official `lceda-pro format validate` was not enabled in this run.")

    gates: list[GateResult] = []
    llm_records: list[LlmReviewRecord] = []

    # Gate 1: Authoritative Source & Datasheet Magic Gate
    g1 = run_datasheet_gate(
        snapshot,
        datasheets_dir=datasheets_dir,
        checklist_path=checklist_path,
        manifest_path=manifest_path,
    )
    gates.append(g1)
    if not datasheets_dir:
        unverified.append("Local datasheet directory not supplied; %PDF- coverage not verified.")

    # Gate 2: Schematic WAL Hygiene & BOM Split Gate
    sch_fv = [r for r in fv_results if str(r.get("file", "")).lower().endswith(".esch2")]
    g2 = run_schematic_gate(
        snapshot,
        format_validate_results=sch_fv,
        allow_pcb_auto_nets=allow_pcb_auto_nets,
        sch_png_dir=sch_png_dir,
    )
    gates.append(g2)

    # Gate 3: Electrical & Mechanical Zero-Trust Gate (Deterministic + optional Multi-Vendor LLM)
    llm_findings = []
    llm_rec: LlmReviewRecord | None = None
    if llm_config is not None:
        llm_findings, llm_rec = run_llm_stage3_review(
            snapshot,
            llm_config,
            existing_gates=gates,
            references_dir=references_dir,
            http_post=llm_http_post,
        )
        llm_records.append(llm_rec)

    g3 = run_elec_mech_gate(
        snapshot,
        stage3_config_path=stage3_config_path,
        z_axis_specs=z_axis_specs,
        llm_findings=llm_findings,
        llm_record=llm_rec,
    )
    gates.append(g3)

    # Optional Gate 3B: Hardware <-> Firmware Pin, I2C & Strapping Alignment Gate
    if firmware_path:
        gates.append(run_firmware_gate(snapshot, firmware_path))

    # Gate 4A: CAM Strict DFM & 4.1.140 Engine Gate
    deviations = load_deviations_file(deviations_path)
    g4_cam = run_cam_dfm_gate(snapshot=snapshot, gerber_dir=gerber_dir, deviations=deviations)
    gates.append(g4_cam)
    if not gerber_dir:
        unverified.append("Gerber/Excellon CAM directory not supplied; only PCB WAL rules checked.")

    # Gate 4B: Pure-SMT CPL Audit
    if cpl_path:
        _, g4_cpl = filter_cpl_to_smt_only(
            cpl_path,
            snapshot=snapshot,
            output_csv=None,
            bom_path=bom_path,
        )
        gates.append(g4_cpl)
    else:
        unverified.append("Raw CPL CSV not supplied; pure-SMT CPL contamination not audited.")

    # Optional Gate 5: Official Cold-Reopen Headless ERC/DRC (fail-closed)
    if run_cold_reopen:
        eff_runner = runner or EdaCliRunner()
        gates.append(eff_runner.run_cold_reopen_drc(proj))
    else:
        unverified.append(
            "Official headless cold-reopen native ERC/DRC was not executed in this offline audit."
        )

    previews: dict[str, str] = {}
    if export_previews_dir:
        eff_runner = runner or EdaCliRunner()
        if eff_runner.available:
            try:
                previews = eff_runner.export_2d_3d_previews(proj, export_previews_dir)
            except Exception as exc:  # noqa: BLE001
                unverified.append(f"2D/3D preview export failed: {exc}")
        else:
            unverified.append("2D/3D preview export skipped (EasyEDA Pro CLI unavailable).")

    return FabGateReport(
        project_name=snapshot.project_name,
        project_path=snapshot.root_path,
        fabgate_version=__version__,
        eda_client=client,
        doctor=doctor,
        input_sha256=snapshot.input_sha256,
        gates=gates,
        llm_reviews=llm_records,
        preview_artifacts=previews,
        unverified_boundaries=unverified,
    )


def run_autofix_pipeline(
    project_path: str | Path,
    out_dir: str | Path,
    *,
    datasheets_dir: str | Path | None = None,
    checklist_path: str | Path | None = None,
    manifest_path: str | Path | None = None,
    gerber_dir: str | Path | None = None,
    cpl_path: str | Path | None = None,
    bom_path: str | Path | None = None,
    firmware_path: str | Path | None = None,
    sch_png_dir: str | Path | None = None,
    deviations_path: str | Path | None = None,
    stage3_config_path: str | Path | None = None,
    z_axis_specs: list[ZAxisStackupSpec] | None = None,
    llm_config: LlmConfig | None = None,
    references_dir: str | Path | None = None,
    probe_eda: bool = True,
    run_format_validate: bool = False,
    run_cold_reopen: bool = False,
    allow_pcb_auto_nets: bool = False,
    export_previews: bool = False,
) -> tuple[FabGateReport, FabGateReport]:
    """Run before-audit -> isolated-copy whitelist autofix -> after-audit on the copy.

    Note: In offline mode (`run_cold_reopen=False`), pre-fix `gerber_dir` is NOT
    re-scored as post-fix truth; instead an explicit unverified boundary requires
    re-exporting Gerber from the fixed copy via `lceda-pro`.
    """
    before_report = run_audit(
        project_path,
        datasheets_dir=datasheets_dir,
        checklist_path=checklist_path,
        manifest_path=manifest_path,
        gerber_dir=gerber_dir,
        cpl_path=cpl_path,
        bom_path=bom_path,
        firmware_path=firmware_path,
        sch_png_dir=sch_png_dir,
        deviations_path=deviations_path,
        stage3_config_path=stage3_config_path,
        z_axis_specs=z_axis_specs,
        llm_config=None,
        probe_eda=probe_eda,
        run_format_validate=run_format_validate,
        run_cold_reopen=False,
        allow_pcb_auto_nets=allow_pcb_auto_nets,
    )

    summary = apply_safe_autofix(
        project_path,
        out_dir=out_dir,
        cpl_path=cpl_path,
        bom_path=bom_path,
    )
    summary.before_p0_count = before_report.total_p0_findings

    out_root = Path(out_dir).resolve()
    purified_cpl = out_root / "CPL_SMT_ONLY.csv"
    after_cpl = purified_cpl if (cpl_path and purified_cpl.is_file()) else None
    after_gerber: str | Path | None = None

    # In online cold-reopen mode, re-export fresh Gerber/CPL from the fixed copy BEFORE 3D previews!
    if run_cold_reopen:
        runner = EdaCliRunner()
        if runner.available:
            try:
                mfg = runner.export_manufacture_artifacts(summary.copy_path, out_root / "mfg_after")
                if mfg.get("gerber_zip"):
                    after_gerber = mfg["gerber_zip"]
                if mfg.get("cpl_csv") and after_cpl is None:
                    filter_cpl_to_smt_only(
                        mfg["cpl_csv"],
                        snapshot=load_project(summary.copy_path),
                        output_csv=purified_cpl,
                    )
                    if purified_cpl.is_file():
                        after_cpl = purified_cpl
            except Exception:  # noqa: BLE001
                after_gerber = None

    preview_dir = (out_root / "previews") if export_previews else None
    after_report = run_audit(
        summary.copy_path,
        datasheets_dir=datasheets_dir,
        checklist_path=checklist_path,
        manifest_path=manifest_path,
        gerber_dir=after_gerber,
        cpl_path=after_cpl,
        bom_path=bom_path,
        firmware_path=firmware_path,
        sch_png_dir=sch_png_dir,
        deviations_path=deviations_path,
        stage3_config_path=stage3_config_path,
        z_axis_specs=z_axis_specs,
        llm_config=llm_config,
        references_dir=references_dir,
        probe_eda=probe_eda,
        run_format_validate=run_format_validate,
        run_cold_reopen=run_cold_reopen,
        allow_pcb_auto_nets=allow_pcb_auto_nets,
        export_previews_dir=preview_dir,
    )
    if gerber_dir and after_gerber is None:
        after_report.unverified_boundaries.append(
            "Pre-fix Gerber directory was intentionally excluded after autofix; re-export Gerber from the fixed copy to close CAM-02/CAM-05."
        )

    summary.after_p0_count = after_report.total_p0_findings
    cold_gate = next((g for g in after_report.gates if g.gate_id == "G5-COLD-REOPEN-DRC"), None)
    if cold_gate is not None:
        summary.cold_reopen_verified = cold_gate.status == "PASS"
        summary.cold_reopen_note = f"G5-COLD-REOPEN-DRC status={cold_gate.status}"
    else:
        summary.cold_reopen_verified = False
        summary.cold_reopen_note = "Cold-reopen headless ERC/DRC not executed (offline mode)."

    after_report.autofix = summary
    return before_report, after_report
