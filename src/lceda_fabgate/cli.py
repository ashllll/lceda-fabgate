"""Command-line interface for LCEDA-FabGate."""

from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .benchmark import BenchmarkCaseSpec, run_vendor_benchmark, write_vendor_evidence
from .cam_dfm_gate import run_cam_dfm_gate
from .cli_runner import EdaCliError, EdaCliRunner
from .datasheet_gate import run_datasheet_gate
from .eda_detector import detect_eda_client, probe_doctor
from .elec_mech_gate import run_elec_mech_gate
from .firmware_gate import run_firmware_gate
from .llm_reviewer import VENDOR_PRESETS, LlmConfig, run_llm_stage3_review
from .pipeline import EXPECTED_PREVIEW_KEYS, load_deviations_file, run_audit, run_autofix_pipeline
from .reporting import render_markdown_report, write_reports
from .sch_gate import run_schematic_gate
from .smt_filter import filter_cpl_to_smt_only
from .wal_parser import (
    SUPPORTED_DOC_SUFFIXES,
    _discover_project_doc_files,
    _is_ignored_path,
    load_project,
    resolve_eprj3_root,
)

GERBER_EXTS = {
    ".GTP",
    ".GBP",
    ".GTS",
    ".GBS",
    ".GTL",
    ".GBL",
    ".GKO",
    ".GM1",
    ".GML",
    ".GTO",
    ".GBO",
    ".DRL",
    ".XLN",
    ".TAP",
    ".NCD",
    ".DRD",
    ".EXC",
    ".GBR",
}


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8")
            except Exception:  # noqa: BLE001
                pass


def _print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _build_llm_config(args: argparse.Namespace) -> LlmConfig | None:
    raw_vendor = getattr(args, "vendor", None)
    model = getattr(args, "model", None)
    protocol = getattr(args, "protocol", None)
    base_url = getattr(args, "base_url", None)
    api_key = getattr(args, "api_key", None)

    if raw_vendor is not None:
        vendor = str(raw_vendor).strip()
        if not vendor:
            raise ValueError("--vendor cannot be empty or whitespace.")
    elif any(v is not None and str(v).strip() != "" for v in (model, protocol, base_url, api_key)):
        proto_to_vendor = {
            "ollama": "ollama",
            "anthropic": "anthropic",
            "gemini": "gemini",
            "openai_compat": "openai",
        }
        vendor = proto_to_vendor.get(str(protocol or "").strip(), "openai")
    else:
        return None

    return LlmConfig(
        vendor=vendor,
        model=model,
        protocol=protocol,
        base_url=base_url,
        api_key=api_key,
    )


def _is_gerber_ext(ext_upper: str) -> bool:
    return ext_upper in GERBER_EXTS or bool(re.fullmatch(r"\.G\d+", ext_upper))


def _is_gerber_zip(path: Path) -> bool:
    if not (path.is_file() and zipfile.is_zipfile(path)):
        return False
    if path.suffix.lower() == ".epro2":
        return False
    with zipfile.ZipFile(path, "r") as zf:
        names = zf.namelist()
        has_eda = any(Path(n).suffix.lower() in SUPPORTED_DOC_SUFFIXES for n in names)
        has_gerber = any(_is_gerber_ext(Path(n).suffix.upper()) for n in names)
        return has_gerber and not has_eda


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lceda-fabgate",
        description="Zero-trust pre-fab review, safe copy auto-fix & manufacturing gate for EasyEDA Pro / JLCEDA Pro",
    )
    parser.add_argument("--version", action="version", version=f"lceda-fabgate {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # Stage 0: CLI detect & doctor
    sub.add_parser("detect", help="Detect installed lceda-pro / easyeda-pro desktop CLI")
    sub.add_parser("doctor", help="Probe running EDA bridge status and run mode")

    # Stage 2A: WAL inspect
    p_inspect = sub.add_parser("inspect", help="Fold WAL records (.eprj3/.epro2/.esch2/.epcb2) and print counts")
    p_inspect.add_argument("project", help="Path to .eprj3 manifest/folder, .epro2 archive, or .esch2/.epcb2 file")
    p_inspect.add_argument("--format-validate", action="store_true", help="Also run official `lceda-pro format validate --lenient`")

    # Stage 1: Datasheet magic-byte & pre_fab/post_fab gate
    p_docs = sub.add_parser("check-docs", help="Validate local %%PDF- datasheets & pre_fab/post_fab freeze checklist")
    p_docs.add_argument("project", help="Path to EasyEDA Pro project or source file")
    p_docs.add_argument("--datasheets", help="Directory containing local PDF datasheets")
    p_docs.add_argument("--manifest", help="Optional datasheets-manifest.json path")
    p_docs.add_argument("--checklist", help="Optional JSON checklist splitting pre_fab vs post_fab items")
    p_docs.add_argument("--coverage-mode", choices=["key", "all_bom"], default="key")

    # Stage 2B: Schematic gate
    p_sch = sub.add_parser("check-sch", help="Run schematic hygiene ($xN*, SCH-LB-11 BOM split, collisions)")
    p_sch.add_argument("project", help="Path to EasyEDA Pro project or .esch2 file")
    p_sch.add_argument("--sch-png-dir", help="Optional exported schematic sheet PNG folder for mtime freshness check")
    p_sch.add_argument("--allow-pcb-auto-nets", action="store_true", help="Report PCB-only $xN* internal nets as observations")
    p_sch.add_argument("--format-validate", action="store_true", help="Invoke official `lceda-pro format validate --lenient`")

    # Stage 3: Electrical & mechanical zero-trust gate (+ optional multi-vendor LLM)
    p_s3 = sub.add_parser("check-elec-mech", help="Run Stage 3 electrical/mechanical pitfall & Z-axis stackup gate")
    p_s3.add_argument("project", help="Path to EasyEDA Pro project")
    p_s3.add_argument("--stage3-config", help="Optional stage3-signoff.json with Z-axis specs and sign-off items")
    p_s3.add_argument("--vendor", help=f"Optional LLM vendor preset ({', '.join(sorted(VENDOR_PRESETS))})")
    p_s3.add_argument("--model", help="Optional LLM model ID override")
    p_s3.add_argument("--base-url", help="Optional custom LLM API endpoint URL")
    p_s3.add_argument("--protocol", choices=["openai_compat", "anthropic", "gemini", "ollama"])
    p_s3.add_argument("--api-key", help="Optional API key (defaults to vendor env var)")

    # Stage 3B: Hardware <-> Firmware alignment gate
    p_fw = sub.add_parser("check-firmware", help="Verify hardware netlist against ESPHome YAML / C header / JSON pinmap")
    p_fw.add_argument("project", help="Path to EasyEDA Pro project (.eprj3/.epro2/folder)")
    p_fw.add_argument("--firmware", required=True, help="Path to ESPHome .yaml, C/C++ pin header (.h/.cpp), or .json pinmap")

    # Stage 4A: CAM DFM gate
    p_cam = sub.add_parser("check-cam", help="Run CAM strict DFM & 4.1.140 engine audit")
    p_cam.add_argument("target", help="Path to EasyEDA Pro project/PCB file OR Gerber directory/ZIP")
    p_cam.add_argument("--gerber-dir", help="Optional Gerber/Excellon directory or ZIP when target is a project")
    p_cam.add_argument("--deviations", help="Optional JSON file of documented physical deviations")

    # Stage 4B: Pure-SMT CPL filter
    p_cpl = sub.add_parser("filter-cpl", help="Audit raw CPL and output pure-SMT CPL_SMT_ONLY.{csv,xlsx}")
    p_cpl.add_argument("cpl", help="Path to raw Pick-and-Place / CPL CSV or XLSX")
    p_cpl.add_argument("--project", help="Optional project path for authoritative EDA component metadata")
    p_cpl.add_argument("--bom", help="Optional BOM CSV/XLSX path for BOM-vs-CPL SMD reconciliation")
    p_cpl.add_argument("--out", help="Output path for purified CPL_SMT_ONLY.csv")
    p_cpl.add_argument("--out-xlsx", help="Optional output path for purified CPL_SMT_ONLY.xlsx")

    # Full read-only audit (Stage 0-4)
    p_audit = sub.add_parser("audit", help="Run full read-only Stage 0–4 (+ optional Stage 3 LLM & Stage 5 CLI) audit")
    p_audit.add_argument("project", help="Path to EasyEDA Pro project or source file")
    p_audit.add_argument("--datasheets", help="Local PDF datasheets directory")
    p_audit.add_argument("--manifest", help="Optional datasheets-manifest.json path")
    p_audit.add_argument("--checklist", help="Optional pre_fab/post_fab checklist JSON")
    p_audit.add_argument("--stage3-config", help="Optional stage3-signoff.json")
    p_audit.add_argument("--gerber-dir", help="Optional Gerber/Excellon CAM directory or ZIP")
    p_audit.add_argument("--cpl", help="Optional raw CPL CSV/XLSX")
    p_audit.add_argument("--bom", help="Optional BOM CSV/XLSX for BOM-vs-CPL SMD reconciliation")
    p_audit.add_argument("--firmware", help="Optional ESPHome YAML / C header / JSON pinmap for hardware-firmware parity")
    p_audit.add_argument("--sch-png-dir", help="Optional exported schematic sheet PNG folder for mtime freshness check")
    p_audit.add_argument("--deviations", help="Optional deviations JSON")
    p_audit.add_argument("--vendor", help="Optional LLM vendor for Stage 3 hybrid review")
    p_audit.add_argument("--model", help="Optional LLM model override")
    p_audit.add_argument("--base-url", help="Optional custom LLM API endpoint")
    p_audit.add_argument("--protocol", choices=["openai_compat", "anthropic", "gemini", "ollama"])
    p_audit.add_argument("--api-key", help="Optional LLM API key")
    p_audit.add_argument("--out", help="Directory to write fabgate-report.json and fabgate-report.md")
    p_audit.add_argument("--markdown", action="store_true", help="Print Markdown report to stdout instead of JSON")
    p_audit.add_argument("--no-probe", action="store_true", help="Skip desktop EDA CLI detection")
    p_audit.add_argument("--format-validate", action="store_true", help="Run official `lceda-pro format validate --lenient`")
    p_audit.add_argument("--cold-reopen", action="store_true", help="Run fail-closed headless cold-reopen ERC/DRC via CLI")
    p_audit.add_argument("--allow-pcb-auto-nets", action="store_true", help="Report PCB-only $xN* internal nets as observations")
    p_audit.add_argument("--export-previews", help="Directory to export headless 2D & 3D PCB preview PNGs")

    # Full isolated-copy autofix + re-audit (Stage 0-5)
    p_fix = sub.add_parser("autofix", help="Clone to isolated copy, apply whitelist fixes, and re-audit")
    p_fix.add_argument("project", help="Path to source EasyEDA Pro project or file (never modified)")
    p_fix.add_argument("--out", required=True, help="Independent output directory for isolated copy & reports")
    p_fix.add_argument("--datasheets", help="Local PDF datasheets directory")
    p_fix.add_argument("--manifest", help="Optional datasheets-manifest.json path")
    p_fix.add_argument("--checklist", help="Optional pre_fab/post_fab checklist JSON")
    p_fix.add_argument("--stage3-config", help="Optional stage3-signoff.json")
    p_fix.add_argument("--gerber-dir", help="Optional Gerber/Excellon CAM directory or ZIP")
    p_fix.add_argument("--cpl", help="Optional raw CPL CSV/XLSX to purify into CPL_SMT_ONLY.{csv,xlsx}")
    p_fix.add_argument("--bom", help="Optional BOM CSV/XLSX for BOM-vs-CPL SMD reconciliation")
    p_fix.add_argument("--firmware", help="Optional ESPHome YAML / C header / JSON pinmap for hardware-firmware parity")
    p_fix.add_argument("--sch-png-dir", help="Optional exported schematic sheet PNG folder for mtime freshness check")
    p_fix.add_argument("--deviations", help="Optional deviations JSON")
    p_fix.add_argument("--vendor", help="Optional LLM vendor for Stage 3 hybrid review on fixed copy")
    p_fix.add_argument("--model", help="Optional LLM model override")
    p_fix.add_argument("--base-url", help="Optional custom LLM API endpoint")
    p_fix.add_argument("--protocol", choices=["openai_compat", "anthropic", "gemini", "ollama"])
    p_fix.add_argument("--api-key", help="Optional LLM API key")
    p_fix.add_argument("--markdown", action="store_true", help="Print Markdown report to stdout")
    p_fix.add_argument("--no-probe", action="store_true", help="Skip desktop EDA CLI detection")
    p_fix.add_argument("--format-validate", action="store_true", help="Run official `lceda-pro format validate --lenient`")
    p_fix.add_argument("--cold-reopen", action="store_true", help="Verify fixed copy via headless cold-reopen ERC/DRC")
    p_fix.add_argument("--allow-pcb-auto-nets", action="store_true", help="Report PCB-only $xN* internal nets as observations")
    p_fix.add_argument("--export-previews", action="store_true", help="Export 2D & 3D PCB preview PNGs into <out>/previews/")

    # Headless 2D + 3D preview exporter
    p_prev = sub.add_parser("export-previews", help="Export headless 2D & 3D PCB preview PNGs via EasyEDA Pro CLI")
    p_prev.add_argument("project", help="Path to .eprj3 manifest or project folder")
    p_prev.add_argument("--out", required=True, help="Output directory for PNG previews")

    # Multi-vendor compatibility benchmark runner
    p_bench = sub.add_parser("benchmark", help="Run standardized multi-vendor benchmark suite and emit evidence")
    p_bench.add_argument("--vendor", required=True, help=f"Vendor key ({', '.join(sorted(VENDOR_PRESETS))})")
    p_bench.add_argument("--model", help="Exact model name/version override")
    p_bench.add_argument("--base-url", help="Custom API base URL")
    p_bench.add_argument("--protocol", choices=["openai_compat", "anthropic", "gemini", "ollama"])
    p_bench.add_argument("--api-key", help="API key override (defaults to env var)")
    p_bench.add_argument("--suite", required=True, help="Path to benchmark-suite.json defining test cases")
    p_bench.add_argument("--evidence-dir", default="evidence/models", help="Directory for vendor evidence output")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        return _dispatch_command(args, parser)
    except (FileNotFoundError, ValueError, EdaCliError) as exc:
        _print_json({"ok": False, "error": str(exc)})
        return 1


def _dispatch_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.command == "detect":
        info = detect_eda_client()
        _print_json(info.to_dict())
        return 0 if info.ok else 1

    if args.command == "doctor":
        client = detect_eda_client()
        doc = probe_doctor(client)
        _print_json({"client": client.to_dict(), "doctor": doc.to_dict()})
        return 0 if doc.ok else 1

    if args.command == "inspect":
        snap = load_project(args.project)
        payload: dict[str, Any] = {
            "project_name": snap.project_name,
            "root_path": snap.root_path,
            "manifest_path": snap.manifest_path,
            "input_sha256": snap.input_sha256,
            "summary": snap.summary,
            "documents": [
                {
                    "source_file": d.source_file,
                    "doc_kind": d.doc_kind,
                    "subdoc_count": len(d.subdocs),
                    "active_main_records": len(d.records),
                    "max_ticket": d.max_ticket,
                    "tombstones_dropped": d.tombstones_dropped,
                    "superseded_records": d.superseded_records,
                    "malformed_lines": len(d.malformed_lines),
                }
                for d in snap.documents
            ],
        }
        fv_ok = not bool(snap.input_validation_errors())
        if snap.input_validation_errors():
            payload["input_errors"] = snap.input_validation_errors()
        if args.format_validate:
            runner = EdaCliRunner()
            root, _, _ = resolve_eprj3_root(args.project)
            if root.is_file() and root.suffix.lower() in (SUPPORTED_DOC_SUFFIXES | {".ecfg"}):
                files = [root]
            elif root.is_dir():
                files = list(_discover_project_doc_files(root))
                for ecfg in sorted(root.rglob("*.ecfg")):
                    if ecfg.is_file() and not _is_ignored_path(ecfg.relative_to(root).parts):
                        files.append(ecfg)
            else:
                files = []
            if not runner.available or not files:
                payload["format_validate"] = []
                fv_ok = False
            else:
                fv_res = [runner.format_validate(f, lenient=True) for f in files]
                payload["format_validate"] = fv_res
                fv_ok = fv_ok and all(bool(r.get("ok")) for r in fv_res)
        _print_json(payload)
        return 0 if fv_ok else 1

    if args.command == "check-docs":
        snap = load_project(args.project)
        gate = run_datasheet_gate(
            snap,
            datasheets_dir=args.datasheets,
            checklist_path=args.checklist,
            manifest_path=args.manifest,
            coverage_mode=args.coverage_mode,
        )
        _print_json(gate.to_dict())
        return 0 if gate.status == "PASS" else 1

    if args.command == "check-sch":
        snap = load_project(args.project)
        fv: list[dict[str, Any]] | None = None
        if args.format_validate:
            runner = EdaCliRunner()
            root, _, _ = resolve_eprj3_root(args.project)
            if not runner.available:
                fv = [{"file": str(root).replace("\\", "/"), "ok": False, "error_count": 1, "error": "CLI unavailable"}]
            else:
                if root.is_file() and root.suffix.lower() in {".esch2", ".ecfg"}:
                    files = [root]
                elif root.is_dir():
                    files = [f for f in _discover_project_doc_files(root) if f.suffix.lower() == ".esch2"]
                    for ecfg in sorted(root.rglob("*.ecfg")):
                        if ecfg.is_file() and not _is_ignored_path(ecfg.relative_to(root).parts):
                            files.append(ecfg)
                else:
                    files = []
                if not files:
                    fv = [
                        {
                            "file": str(root).replace("\\", "/"),
                            "ok": False,
                            "error_count": 1,
                            "error": "No .esch2 files available for official format validate (extract .epro2 archive first).",
                        }
                    ]
                else:
                    fv = [runner.format_validate(f, lenient=True) for f in files]
        gate = run_schematic_gate(
            snap,
            format_validate_results=fv,
            allow_pcb_auto_nets=args.allow_pcb_auto_nets,
            sch_png_dir=args.sch_png_dir,
        )
        _print_json(gate.to_dict())
        return 0 if gate.status == "PASS" else 1

    if args.command == "check-elec-mech":
        snap = load_project(args.project)
        llm_cfg = _build_llm_config(args)
        llm_findings, llm_rec = ([], None)
        if llm_cfg is not None:
            llm_findings, llm_rec = run_llm_stage3_review(snap, llm_cfg)
        gate = run_elec_mech_gate(
            snap,
            stage3_config_path=args.stage3_config,
            llm_findings=llm_findings,
            llm_record=llm_rec,
        )
        _print_json({"gate": gate.to_dict(), "llm_review": llm_rec.to_dict() if llm_rec else None})
        return 0 if (gate.status == "PASS" and (llm_rec is None or llm_rec.status == "OK")) else 1

    if args.command == "check-firmware":
        snap = load_project(args.project)
        gate = run_firmware_gate(snap, args.firmware)
        _print_json(gate.to_dict())
        return 0 if gate.status == "PASS" else 1

    if args.command == "check-cam":
        target = Path(args.target).resolve()
        try:
            deviations = load_deviations_file(args.deviations, strict=True)
        except Exception as exc:  # noqa: BLE001
            _print_json({"error": f"Failed to load deviations file: {exc}"})
            return 1
        is_pure_gerber_dir = target.is_dir() and not args.gerber_dir and not any(
            f.suffix.lower() in SUPPORTED_DOC_SUFFIXES for f in target.rglob("*") if f.is_file()
        )
        if is_pure_gerber_dir or (not args.gerber_dir and _is_gerber_zip(target)):
            gate = run_cam_dfm_gate(snapshot=None, gerber_dir=target, deviations=deviations)
        else:
            snap = load_project(target)
            gate = run_cam_dfm_gate(snapshot=snap, gerber_dir=args.gerber_dir, deviations=deviations)
        _print_json(gate.to_dict())
        return 0 if gate.status == "PASS" else 1

    if args.command == "filter-cpl":
        snap = load_project(args.project) if args.project else None
        res, gate = filter_cpl_to_smt_only(
            args.cpl,
            snapshot=snap,
            output_csv=args.out,
            output_xlsx=args.out_xlsx,
            bom_path=args.bom,
        )
        _print_json({"gate": gate.to_dict(), "excluded": [e.designator for e in res.excluded_rows]})
        return 0 if gate.status == "PASS" else 1

    if args.command == "audit":
        report = run_audit(
            args.project,
            datasheets_dir=args.datasheets,
            checklist_path=args.checklist,
            manifest_path=args.manifest,
            stage3_config_path=args.stage3_config,
            gerber_dir=args.gerber_dir,
            cpl_path=args.cpl,
            bom_path=args.bom,
            firmware_path=args.firmware,
            sch_png_dir=args.sch_png_dir,
            deviations_path=args.deviations,
            llm_config=_build_llm_config(args),
            probe_eda=not args.no_probe,
            run_format_validate=args.format_validate,
            run_cold_reopen=args.cold_reopen,
            allow_pcb_auto_nets=args.allow_pcb_auto_nets,
            export_previews_dir=args.export_previews,
        )
        if args.out:
            write_reports(report, args.out)
        if args.markdown:
            print(render_markdown_report(report))
        else:
            _print_json(report.to_dict())
        return 0 if report.release_allowed else 1

    if args.command == "autofix":
        before, after = run_autofix_pipeline(
            args.project,
            args.out,
            datasheets_dir=args.datasheets,
            checklist_path=args.checklist,
            manifest_path=args.manifest,
            stage3_config_path=args.stage3_config,
            gerber_dir=args.gerber_dir,
            cpl_path=args.cpl,
            bom_path=args.bom,
            firmware_path=args.firmware,
            sch_png_dir=args.sch_png_dir,
            deviations_path=args.deviations,
            llm_config=_build_llm_config(args),
            probe_eda=not args.no_probe,
            run_format_validate=args.format_validate,
            run_cold_reopen=args.cold_reopen,
            allow_pcb_auto_nets=args.allow_pcb_auto_nets,
            export_previews=args.export_previews,
        )
        json_p, md_p = write_reports(after, args.out, before_report=before)
        if args.markdown:
            print(render_markdown_report(after, before_report=before, base_dir=args.out))
        else:
            payload = after.to_dict()
            payload["report_files"] = {
                "json": str(json_p).replace("\\", "/"),
                "markdown": str(md_p).replace("\\", "/"),
            }
            _print_json(payload)
        return 0 if after.release_allowed else 1

    if args.command == "export-previews":
        runner = EdaCliRunner()
        written = runner.export_2d_3d_previews(args.project, args.out)
        complete = EXPECTED_PREVIEW_KEYS <= set(written.keys())
        _print_json({"ok": complete, "previews": written})
        return 0 if complete else 1

    if args.command == "benchmark":
        suite_data = json.loads(Path(args.suite).read_text(encoding="utf-8"))
        specs = [BenchmarkCaseSpec(**item) for item in suite_data.get("cases", [])]
        llm_cfg = _build_llm_config(args)
        assert llm_cfg is not None
        res = run_vendor_benchmark(llm_cfg, specs, suite_path=args.suite)
        jp, mp = write_vendor_evidence(res, args.evidence_dir)
        out = res.to_dict()
        out["evidence_files"] = {
            "json": str(jp).replace("\\", "/"),
            "markdown": str(mp).replace("\\", "/"),
        }
        _print_json(out)
        return 0 if res.overall_pass else 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
