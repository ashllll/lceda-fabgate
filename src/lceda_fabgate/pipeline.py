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
from .models import Deviation, FabGateReport, Finding, GateResult, LlmReviewRecord
from .safe_autofix import apply_safe_autofix
from .sch_gate import run_schematic_gate
from .smt_filter import filter_cpl_to_smt_only
from .wal_parser import (
    SUPPORTED_DOC_SUFFIXES,
    _discover_project_doc_files,
    _is_ignored_path,
    load_project,
    resolve_eprj3_root,
)

EXPECTED_PREVIEW_KEYS = {"pcb_2d_top", "pcb_3d_top", "pcb_3d_iso", "pcb_3d_bottom"}


def load_deviations_file(path: str | Path | None, *, strict: bool = False) -> list[Deviation]:
    """Load documented physical deviations from a JSON file if provided."""
    if not path:
        return []
    p = Path(path).resolve()
    if not p.is_file():
        if strict:
            raise FileNotFoundError(f"Specified deviations file does not exist: {p}")
        return []
    raw = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        if strict and "deviations" not in raw:
            raise ValueError(f"Deviations JSON object missing 'deviations' array: {p}")
        items = raw.get("deviations", [])
    else:
        items = raw
    if not isinstance(items, list):
        if strict:
            raise ValueError(f"Deviations file must contain a JSON list: {p}")
        return []
    result: list[Deviation] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            if strict:
                raise ValueError(f"Deviations entry [{idx}] must be a JSON object: {p}")
            continue
        rule_id = str(item.get("rule_id") or "").strip()
        loc = str(item.get("location") or "").strip()
        reason = str(item.get("reason_unfixable") or "").strip()
        if strict:
            if not rule_id:
                raise ValueError(f"Deviations entry [{idx}] requires non-empty 'rule_id': {p}")
            if not loc:
                raise ValueError(
                    f"Deviations entry [{idx}] for '{rule_id}' requires non-empty 'location' (blank wildcard waivers are forbidden): {p}"
                )
            if not reason:
                raise ValueError(f"Deviations entry [{idx}] for '{rule_id}' requires non-empty 'reason_unfixable': {p}")
        result.append(
            Deviation(
                rule_id=rule_id or "DEV-00",
                location=loc,
                net=item.get("net"),
                measured_geometry=str(item.get("measured_geometry", "")),
                reason_unfixable=reason,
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
    if root.is_file() and root.suffix.lower() in (SUPPORTED_DOC_SUFFIXES | {".ecfg"}):
        targets.append(root)
    elif root.is_dir():
        targets.extend(_discover_project_doc_files(root))
        for ecfg in sorted(root.rglob("*.ecfg")):
            if ecfg.is_file() and not _is_ignored_path(ecfg.relative_to(root).parts):
                targets.append(ecfg)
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

    need_cli = probe_eda or run_format_validate or run_cold_reopen or bool(export_previews_dir)
    client = detect_eda_client() if need_cli else None
    doctor = probe_doctor(client) if (probe_eda and client and client.ok) else None
    runner = EdaCliRunner(client=client) if client else None

    if not probe_eda and not run_cold_reopen and not run_format_validate:
        unverified.append("EDA desktop CLI probe was skipped (--no-probe).")
    elif client and not client.ok:
        unverified.append("No supported EasyEDA Pro / JLCEDA Pro CLI (>=4.1.70) detected on this host.")

    fv_results: list[dict[str, Any]] = []
    if run_format_validate:
        if runner and runner.available:
            fv_results = _collect_format_validate_results(proj, runner, lenient=True)
            if not fv_results:
                unverified.append(
                    "Official `lceda-pro format validate` validated 0 files (e.g. .epro2 archive); extract .eprj3 to validate."
                )
        else:
            unverified.append("Official `lceda-pro format validate` requested, but CLI (>=4.1.70) is unavailable.")
    else:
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
    if not datasheets_dir and not manifest_path:
        unverified.append("Local datasheet directory not supplied; %PDF- coverage not verified.")
    elif datasheets_dir and not Path(datasheets_dir).resolve().is_dir():
        unverified.append(f"Specified datasheet directory does not exist: {datasheets_dir}")

    # Gate 2: Schematic WAL Hygiene & BOM Split Gate
    sch_fv = [r for r in fv_results if str(r.get("file", "")).lower().endswith((".esch2", ".ecfg"))]
    pcb_fv = [r for r in fv_results if not str(r.get("file", "")).lower().endswith((".esch2", ".ecfg"))]
    g2 = run_schematic_gate(
        snapshot,
        format_validate_results=sch_fv if sch_fv else None,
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
        if llm_rec.status != "OK":
            unverified.append(
                f"Requested Stage 3 LLM review ({llm_rec.vendor}/{llm_rec.model}) failed: {llm_rec.error}"
            )
        elif llm_rec.verdict_recommendation == "NEEDS_VERIFICATION" or any(
            f.category == "llm_unverified_risk" for f in llm_findings
        ):
            unverified.append(
                f"Stage 3 LLM review ({llm_rec.vendor}/{llm_rec.model}) flagged unverified hardware risks requiring manual verification."
            )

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

    # Gate 4A: CAM Strict DFM & 4.1.140 Engine Gate (now receives .epcb2/.epan2 format_validate results!)
    dev_error: str | None = None
    try:
        deviations = load_deviations_file(deviations_path, strict=True)
    except Exception as exc:  # noqa: BLE001
        deviations = []
        dev_error = str(exc)

    g4_cam = run_cam_dfm_gate(
        snapshot=snapshot,
        gerber_dir=gerber_dir,
        deviations=deviations,
        format_validate_results=pcb_fv if pcb_fv else None,
    )
    if dev_error:
        g4_cam.findings.append(
            Finding(
                rule_id="CAM-00-INVALID-DEVIATIONS",
                severity="P0",
                category="deviations_input",
                message=dev_error,
                location=str(Path(deviations_path).resolve()).replace("\\", "/") if deviations_path else None,
            )
        )
        g4_cam.status = "FAIL"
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
        eff_runner = runner or EdaCliRunner(client=client)
        gates.append(eff_runner.run_cold_reopen_drc(proj))
    else:
        unverified.append(
            "Official headless cold-reopen native ERC/DRC was not executed in this offline audit."
        )

    previews: dict[str, str] = {}
    if export_previews_dir:
        eff_runner = runner or EdaCliRunner(client=client)
        if eff_runner.available:
            try:
                previews = eff_runner.export_2d_3d_previews(proj, export_previews_dir)
                missing_prev = sorted(EXPECTED_PREVIEW_KEYS - set(previews.keys()))
                if missing_prev:
                    unverified.append(f"Incomplete 2D/3D preview export (missing {missing_prev}).")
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
    """Run before-audit -> isolated-copy whitelist autofix -> after-audit on the copy."""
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
        llm_config=llm_config,
        references_dir=references_dir,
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
    purified_xlsx = out_root / "CPL_SMT_ONLY.xlsx"
    after_cpl = purified_cpl if (cpl_path and purified_cpl.is_file()) else None
    after_gerber: str | Path | None = None
    mfg_export_error: str | None = None

    # In online cold-reopen mode, re-export fresh Gerber/CPL from the fixed copy BEFORE 3D previews!
    if run_cold_reopen:
        runner = EdaCliRunner()
        if runner.available:
            try:
                mfg = runner.export_manufacture_artifacts(summary.copy_path, out_root / "mfg_after")
                if mfg.get("gerber_zip"):
                    after_gerber = mfg["gerber_zip"]
                else:
                    mfg_export_error = "Headless manufacture export did not produce a Gerber ZIP."
                if mfg.get("cpl_csv") and after_cpl is None:
                    filter_cpl_to_smt_only(
                        mfg["cpl_csv"],
                        snapshot=load_project(summary.copy_path),
                        output_csv=purified_cpl,
                        output_xlsx=purified_xlsx,
                        bom_path=bom_path,
                    )
                    if purified_cpl.is_file():
                        after_cpl = purified_cpl
            except Exception as exc:  # noqa: BLE001
                after_gerber = None
                mfg_export_error = f"Headless post-fix manufacture export failed: {exc}"
        else:
            mfg_export_error = "Headless post-fix manufacture export skipped (EasyEDA Pro CLI unavailable)."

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

    # Deduplicate / clarify post-fix Gerber unverified boundary & carry forward unfixed non-autofixable Gerber P0s
    if mfg_export_error:
        after_report.unverified_boundaries.append(mfg_export_error)
        g4_cam = next((g for g in after_report.gates if g.gate_id == "G4-CAM-DFM"), None)
        if g4_cam is not None:
            g4_cam.findings.append(
                Finding(
                    rule_id="CAM-00-MFG-EXPORT-FAILED",
                    severity="P0",
                    category="manufacture_export",
                    message=mfg_export_error,
                    location=summary.copy_path,
                )
            )
            g4_cam.status = "FAIL"
    if gerber_dir and after_gerber is None:
        generic_msg = "Gerber/Excellon CAM directory not supplied; only PCB WAL rules checked."
        after_report.unverified_boundaries = [
            b for b in after_report.unverified_boundaries if b != generic_msg
        ]
        # Never silently drop non-autofixable Gerber P0s (e.g. CAM-05 via-in-mask, CAM-07-NPTH, CAM-08-SLOT)
        # when offline autofix skips live Gerber re-export OR when headless re-export fails!
        before_cam = next((g for g in before_report.gates if g.gate_id == "G4-CAM-DFM"), None)
        after_cam = next((g for g in after_report.gates if g.gate_id == "G4-CAM-DFM"), None)
        if before_cam is not None and after_cam is not None:
            gerber_only_rules = {
                "CAM-02-MISSING-PASTE",
                "CAM-05",
                "CAM-07-NPTH",
                "CAM-08-SLOT",
                "CAM-03-HOTROD",
                "CAM-00-MISSING-GERBER",
                "CAM-00-EMPTY-GERBER",
            }
            existing_sigs = {(f.rule_id, f.location, f.message) for f in after_cam.findings}
            carried = 0
            for bf in before_cam.findings:
                if (
                    bf.severity == "P0"
                    and not bf.autofix_supported
                    and (
                        bf.rule_id in gerber_only_rules
                        or (bf.rule_id == "CAM-03" and bf.category.startswith("gerber_"))
                    )
                    and (bf.rule_id, bf.location, bf.message) not in existing_sigs
                ):
                    after_cam.findings.append(bf)
                    existing_sigs.add((bf.rule_id, bf.location, bf.message))
                    carried += 1
            if carried > 0:
                after_cam.status = "FAIL"
        after_report.unverified_boundaries.append(
            "Pre-fix Gerber directory was not re-exported in offline mode; non-autofixable Gerber P0s were carried forward, while CAM-02 paste fixes still require live Gerber re-export."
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
