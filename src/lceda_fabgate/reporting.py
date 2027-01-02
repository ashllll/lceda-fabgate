"""Multi-caliber JSON & Markdown report renderer for LCEDA-FabGate."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .models import FabGateReport, Finding
from .safe_autofix import _atomic_write_bytes

VERDICT_LABELS = {
    "RELEASE_ALLOWED": "PASS — RELEASE ALLOWED (All Hard Gates Verified)",
    "OFFLINE_CLEAN_UNVERIFIED": "WARN — OFFLINE CLEAN / UNVERIFIED BOUNDARIES REMAIN (Release Not Yet Allowed)",
    "RELEASE_BLOCKED": "FAIL — RELEASE BLOCKED (Hard Gate P0 Findings Present)",
}


def _md_inline(val: Any) -> str:
    return str(val if val is not None else "").replace("\r\n", " ").replace("\r", " ").replace("\n", " ")


def _md_code(val: Any) -> str:
    return _md_inline(val).replace("`", "'")


def _md_cell(val: Any) -> str:
    """Escape pipe characters, CR/LF, and backticks for safe Markdown table cells."""
    return _md_code(val).replace("|", "\\|")


def _finding_ctx_tag(f: Finding) -> str:
    parts: list[str] = []
    if f.location:
        parts.append(f"@ `{_md_code(f.location)}`")
    meta: list[str] = []
    if f.designator:
        meta.append(f"des=`{_md_code(f.designator)}`")
    if f.net:
        meta.append(f"net=`{_md_code(f.net)}`")
    if meta:
        parts.append(f"({', '.join(meta)})")
    return (" " + " ".join(parts)) if parts else ""


def _format_preview_path(img_path: str, base_dir: str | Path | None) -> str:
    if base_dir is None:
        return img_path.replace("\\", "/")
    try:
        rel = os.path.relpath(Path(img_path).resolve(), Path(base_dir).resolve())
        return rel.replace("\\", "/")
    except ValueError:
        return img_path.replace("\\", "/")


def render_markdown_report(
    report: FabGateReport,
    before_report: FabGateReport | None = None,
    *,
    base_dir: str | Path | None = None,
) -> str:
    """Render a clear, multi-caliber Markdown release report."""
    verdict = VERDICT_LABELS.get(report.release_verdict, report.release_verdict)
    lines: list[str] = [
        f"# LCEDA-FabGate Pre-Fab Audit Report — `{_md_code(report.project_name)}`",
        "",
        f"- **Release Verdict**: **{verdict}** (`{report.release_verdict}`)",
        f"- **Project Path**: `{_md_code(report.project_path)}`",
        f"- **Input SHA-256**: `{report.input_sha256 or 'N/A'}`",
        f"- **FabGate Version**: `{_md_code(report.fabgate_version)}`",
        f"- **Summary Counts**: Hard Blocking P0 = `{report.total_p0_findings}` | "
        f"Observations = `{report.total_observations}` | Deviations = `{report.total_deviations}`",
    ]
    if report.eda_client:
        cli_str = (
            f"{report.eda_client.distribution} {report.eda_client.version} ({report.eda_client.executable})"
            if report.eda_client.ok
            else "Not detected / unavailable"
        )
        lines.append(f"- **Detected EDA CLI**: `{_md_code(cli_str)}`")
        for w in report.eda_client.warnings:
            lines.append(f"- **EDA CLI Warning**: {_md_inline(w)}")
    if report.doctor:
        doc_str = (
            f"connected={report.doctor.connected}, mode={report.doctor.run_mode or 'N/A'}, versionMatch={report.doctor.version_match}"
            if report.doctor.ok
            else f"disconnected ({report.doctor.error or 'N/A'})"
        )
        lines.append(f"- **EDA Bridge Doctor**: `{_md_code(doc_str)}`")
    lines.append("")

    # Gate matrix
    lines.extend(
        [
            "## 1. Multi-Caliber Gate Summary",
            "",
            "| Gate ID | Title | Hard Blocking | Status | P0 Findings | Observations | Deviations |",
            "|---|---|---|---|---:|---:|---:|",
        ]
    )
    for g in report.gates:
        lines.append(
            f"| `{_md_cell(g.gate_id)}` | {_md_cell(g.title)} | {'Yes' if g.hard_blocking else 'No'} | "
            f"**{g.status}** | {g.blocking_failure_count} | {len(g.observations)} | {len(g.deviations)} |"
        )
    lines.append("")

    # Stage 3 LLM Review Telemetry (if any)
    if report.llm_reviews:
        lines.extend(
            [
                "## 2. Multi-Vendor LLM Stage 3 Review Provenance",
                "",
                "| Vendor | Model | Protocol | Status | Findings | Latency (ms) | Response SHA-256 |",
                "|---|---|---|---|---:|---:|---|",
            ]
        )
        for r in report.llm_reviews:
            sha_short = f"`{r.response_sha256[:12]}...`" if r.response_sha256 else "N/A"
            lines.append(
                f"| `{_md_cell(r.vendor)}` | `{_md_cell(r.model)}` | `{_md_cell(r.protocol)}` | **{r.status}** | "
                f"{r.findings_count} | {r.latency_ms} | {sha_short} |"
            )
        lines.append("")

    # Before vs After autofix comparison
    if report.autofix is not None:
        af = report.autofix
        delta = af.after_p0_count - af.before_p0_count
        delta_str = f"{delta:+d}" if delta != 0 else "0"
        lines.extend(
            [
                "## 3. Isolated-Copy Auto-Fix Before / After Comparison",
                "",
                f"- **Source (untouched)**: `{af.source_path}` (`SHA-256: {af.source_sha256[:16]}...`)",
                f"- **Isolated Copy**: `{af.copy_path}` (`SHA-256 before: {af.copy_before_sha256[:16]}...` → `after: {af.copy_after_sha256[:16]}...`)",
                f"- **P0 Blocking Findings**: `{af.before_p0_count}` → `{af.after_p0_count}` (**Δ = {delta_str}**)",
                f"- **Cold-Reopen Verified**: `{af.cold_reopen_verified}` ({af.cold_reopen_note or 'N/A'})",
                "",
            ]
        )
        if before_report is not None:
            before_map = {g.gate_id: g for g in before_report.gates}
            lines.extend(
                [
                    "| Gate ID | Before P0 | After P0 | Delta |",
                    "|---|---:|---:|---:|",
                ]
            )
            seen_gids: set[str] = set()
            for g in report.gates:
                seen_gids.add(g.gate_id)
                if g.gate_id in before_map:
                    b_cnt = before_map[g.gate_id].blocking_failure_count
                    a_cnt = g.blocking_failure_count
                    lines.append(f"| `{_md_cell(g.gate_id)}` | {b_cnt} | {a_cnt} | {a_cnt - b_cnt:+d} |")
                else:
                    lines.append(f"| `{_md_cell(g.gate_id)}` | N/A | {g.blocking_failure_count} | new |")
            for bg in before_report.gates:
                if bg.gate_id not in seen_gids:
                    lines.append(f"| `{_md_cell(bg.gate_id)}` | {bg.blocking_failure_count} | N/A | omitted |")
            lines.append("")

        if af.actions:
            lines.extend(
                [
                    "### Applied Whitelist Fixes",
                    "",
                    "| Fix ID | Rule | Target | Description |",
                    "|---|---|---|---|",
                ]
            )
            for act in af.actions:
                lines.append(
                    f"| `{_md_cell(act.fix_id)}` | `{_md_cell(act.rule_id)}` | `{_md_cell(act.target_file)}` | {_md_cell(act.description)} |"
                )
            lines.append("")

    # Blocking findings
    all_findings = [(g.gate_id, f) for g in report.gates for f in g.findings]
    lines.append("## 4. Blocking Findings (Hard Gate)")
    lines.append("")
    if not all_findings:
        lines.append("- None (0 hard blocking findings).")
    else:
        for gid, f in all_findings:
            fix_tag = " `[autofixable]`" if f.autofix_supported else ""
            ctx = _finding_ctx_tag(f)
            lines.append(
                f"- **[{f.severity}] `{_md_code(f.rule_id)}`** ({_md_code(gid)}){fix_tag}{ctx}: {_md_inline(f.message)}"
            )
    lines.append("")

    # Observations
    all_obs = [(g.gate_id, o) for g in report.gates for o in g.observations]
    lines.append("## 5. Heuristic Observations (Non-Blocking)")
    lines.append("")
    if not all_obs:
        lines.append("- None.")
    else:
        for gid, o in all_obs:
            ctx = _finding_ctx_tag(o)
            lines.append(f"- **[{o.severity}] `{_md_code(o.rule_id)}`** ({_md_code(gid)}){ctx}: {_md_inline(o.message)}")
    lines.append("")

    # Deviations
    all_dev = [(g.gate_id, d) for g in report.gates for d in g.deviations]
    lines.append("## 6. Documented Physical Deviations (Locked Geometry)")
    lines.append("")
    if not all_dev:
        lines.append("- None.")
    else:
        for gid, d in all_dev:
            lines.append(
                f"- **`{_md_code(d.rule_id)}`** ({_md_code(gid)}) @ `{_md_code(d.location)}` (net=`{_md_code(d.net or 'N/A')}`): "
                f"{_md_inline(d.measured_geometry)} — {_md_inline(d.reason_unfixable)}. Retest: {_md_inline(d.retest_condition)}"
            )
    lines.append("")

    sec_num = 7
    if report.preview_artifacts:
        lines.append(f"## {sec_num}. PCB 2D & 3D Visual Previews")
        lines.append("")
        for key, img_path in sorted(report.preview_artifacts.items()):
            disp_path = _md_inline(_format_preview_path(img_path, base_dir))
            lines.append(f"- **{_md_inline(key)}**: `{_md_code(disp_path)}`")
            lines.append(f"  ![{_md_cell(key)}](<{disp_path}>)")
        lines.append("")
        sec_num += 1

    lines.append(f"## {sec_num}. Explicit Unverified Boundaries")
    lines.append("")
    if not report.unverified_boundaries:
        lines.append("- None — all configured hard gates were verified.")
    else:
        for item in report.unverified_boundaries:
            lines.append(f"- {_md_inline(item)}")
    lines.append("")
    return "\n".join(lines)


def write_reports(
    report: FabGateReport,
    out_dir: str | Path,
    before_report: FabGateReport | None = None,
) -> tuple[Path, Path]:
    """Write `fabgate-report.json` and `fabgate-report.md` into `out_dir`."""
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "fabgate-report.json"
    md_path = out / "fabgate-report.md"

    payload = report.to_dict()
    if before_report is not None:
        payload["before_report"] = before_report.to_dict()

    _atomic_write_bytes(json_path, json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"))
    _atomic_write_bytes(
        md_path,
        render_markdown_report(report, before_report=before_report, base_dir=out).encode("utf-8"),
    )
    return json_path, md_path
