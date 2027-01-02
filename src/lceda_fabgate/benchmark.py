"""Standardized multi-vendor model compatibility benchmark harness.

Implements the official competition counting contract:
- Fixed software version (`git rev-parse --short HEAD`) across all vendors
- Identical test-case suite run per vendor
- One vendor counted at most once (canonical vendor key)
- Reproducible evidence record per vendor: exact model name & version, CLI command,
  case-by-case expected vs actual verdicts, latency/tokens, and raw response SHA-256.
"""

from __future__ import annotations

import json
import subprocess
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .llm_reviewer import VENDOR_ALIASES, LlmConfig
from .models import FabGateReport, LlmReviewRecord
from .pipeline import run_audit
from .safe_autofix import _atomic_write_bytes


@dataclass
class BenchmarkCaseSpec:
    case_id: str
    title: str
    project_path: str
    expected_release_verdict: str  # "RELEASE_BLOCKED" | "OFFLINE_CLEAN_UNVERIFIED" | "RELEASE_ALLOWED"
    datasheets_dir: str | None = None
    manifest_path: str | None = None
    checklist_path: str | None = None
    gerber_dir: str | None = None
    cpl_path: str | None = None
    bom_path: str | None = None
    deviations_path: str | None = None
    stage3_config_path: str | None = None
    firmware_path: str | None = None
    sch_png_dir: str | None = None
    allow_pcb_auto_nets: bool = False


@dataclass
class CaseRunOutcome:
    case_id: str
    title: str
    expected_verdict: str
    actual_verdict: str
    p0_findings: int
    llm_status: str
    llm_findings_count: int
    latency_ms: int
    passed: bool
    notes: str = ""
    response_sha256: str | None = None


@dataclass
class VendorBenchmarkResult:
    vendor: str
    model: str
    protocol: str
    fabgate_version: str
    git_commit: str
    git_dirty: bool
    timestamp_utc: str
    command: str
    cases: list[CaseRunOutcome] = field(default_factory=list)

    @property
    def overall_pass(self) -> bool:
        return bool(self.cases) and all(c.passed for c in self.cases)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["overall_pass"] = self.overall_pass
        return d


def get_git_revision(repo_root: Path) -> tuple[str, bool]:
    """Return `(short_commit_hash, is_dirty)` for version-pinning benchmark runs."""
    try:
        sha = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(repo_root),
            text=True,
            encoding="utf-8",
            stderr=subprocess.DEVNULL,
        ).strip()
        status = subprocess.check_output(
            ["git", "status", "--porcelain"],
            cwd=str(repo_root),
            text=True,
            encoding="utf-8",
            stderr=subprocess.DEVNULL,
        ).strip()
        return sha or "unknown", bool(status)
    except Exception:  # noqa: BLE001
        return "unknown", True


def run_vendor_benchmark(
    config: LlmConfig,
    cases: list[BenchmarkCaseSpec],
    *,
    suite_path: str | Path | None = None,
    repo_root: str | Path | None = None,
    references_dir: str | Path | None = None,
    http_post: Callable[[str, dict[str, str], dict[str, Any], int], dict[str, Any]] | None = None,
) -> VendorBenchmarkResult:
    """Run the identical multi-case benchmark suite against one LLM vendor."""
    if repo_root is not None:
        root = Path(repo_root).resolve()
    elif suite_path is not None:
        sp = Path(suite_path).resolve()
        root = sp.parent.parent if (sp.parent.name.lower() == "cases" and (sp.parent.parent / "src").exists()) else sp.parent
    else:
        root = Path.cwd().resolve()

    def _resolve_case_path(val: str | None) -> str | None:
        if not val:
            return None
        p = Path(val)
        if p.is_absolute() or p.exists():
            return str(p)
        cand = root / p
        return str(cand) if cand.exists() else val

    commit, dirty = get_git_revision(root)
    vendor, model, protocol, _, _ = config.resolved()
    suite_arg = str(suite_path).replace("\\", "/") if suite_path else "cases/benchmark-suite.json"
    cmd = f"python -m lceda_fabgate benchmark --vendor {vendor} --model {model} --suite {suite_arg}"

    outcomes: list[CaseRunOutcome] = []
    for spec in cases:
        eff_proj = _resolve_case_path(spec.project_path) or spec.project_path
        report: FabGateReport = run_audit(
            eff_proj,
            datasheets_dir=_resolve_case_path(spec.datasheets_dir),
            manifest_path=_resolve_case_path(spec.manifest_path),
            checklist_path=_resolve_case_path(spec.checklist_path),
            gerber_dir=_resolve_case_path(spec.gerber_dir),
            cpl_path=_resolve_case_path(spec.cpl_path),
            bom_path=_resolve_case_path(spec.bom_path),
            firmware_path=_resolve_case_path(spec.firmware_path),
            sch_png_dir=_resolve_case_path(spec.sch_png_dir),
            deviations_path=_resolve_case_path(spec.deviations_path),
            stage3_config_path=_resolve_case_path(spec.stage3_config_path),
            llm_config=config,
            llm_http_post=http_post,
            references_dir=references_dir,
            probe_eda=False,
            allow_pcb_auto_nets=spec.allow_pcb_auto_nets,
        )
        rec: LlmReviewRecord = (
            report.llm_reviews[0]
            if report.llm_reviews
            else LlmReviewRecord(
                vendor=vendor,
                model=model,
                protocol=protocol,
                status="ERROR",
                error="LLM review record missing",
            )
        )
        verdict_ok = report.release_verdict == spec.expected_release_verdict
        llm_false_pass = (
            spec.expected_release_verdict == "RELEASE_BLOCKED"
            and rec.verdict_recommendation == "PASS"
        )
        llm_ok = rec.status == "OK" and bool(rec.response_sha256) and not llm_false_pass
        passed = verdict_ok and llm_ok
        notes = ""
        if not verdict_ok:
            notes += f"verdict mismatch (expected={spec.expected_release_verdict}, got={report.release_verdict}); "
        if llm_false_pass:
            notes += "LLM falsely recommended PASS with 0 findings on RELEASE_BLOCKED board; "
        elif rec.status != "OK" or not rec.response_sha256:
            notes += f"llm error: {rec.error}"

        outcomes.append(
            CaseRunOutcome(
                case_id=spec.case_id,
                title=spec.title,
                expected_verdict=spec.expected_release_verdict,
                actual_verdict=report.release_verdict,
                p0_findings=report.total_p0_findings,
                llm_status=rec.status,
                llm_findings_count=rec.findings_count,
                latency_ms=rec.latency_ms,
                passed=passed,
                notes=notes.strip(),
                response_sha256=rec.response_sha256,
            )
        )

    return VendorBenchmarkResult(
        vendor=vendor,
        model=model,
        protocol=protocol,
        fabgate_version=__version__,
        git_commit=commit,
        git_dirty=dirty,
        timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        command=cmd,
        cases=outcomes,
    )


def write_vendor_evidence(result: VendorBenchmarkResult, evidence_dir: str | Path) -> tuple[Path, Path]:
    """Write reproducible JSON and Markdown evidence files for one vendor."""
    out = Path(evidence_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    safe_vendor = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in result.vendor.lower())
    json_path = out / f"{safe_vendor}.json"
    md_path = out / f"{safe_vendor}.md"

    def _esc(s: Any) -> str:
        return str(s if s is not None else "").replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")

    _atomic_write_bytes(json_path, json.dumps(result.to_dict(), ensure_ascii=False, indent=2).encode("utf-8"))

    lines = [
        f"# Multi-Model Benchmark Evidence — `{_esc(result.vendor)}` / `{_esc(result.model)}`",
        "",
        f"- **Overall Verdict**: **{'PASS' if result.overall_pass else 'FAIL'}**",
        f"- **Vendor / Model / Protocol**: `{_esc(result.vendor)}` / `{_esc(result.model)}` / `{_esc(result.protocol)}`",
        f"- **Fixed Software Version**: `lceda-fabgate {_esc(result.fabgate_version)}` (`git {_esc(result.git_commit)}`, dirty=`{result.git_dirty}`)",
        f"- **Timestamp (UTC)**: `{_esc(result.timestamp_utc)}`",
        f"- **Reproducible Command**: `{_esc(result.command)}`",
        "",
        "| Case | Expected Verdict | Actual Verdict | Total P0 | LLM Status | LLM Findings | Latency (ms) | Response SHA-256 | Result |",
        "|---|---|---|---:|---|---:|---:|---|---|",
    ]
    for c in result.cases:
        sha_disp = f"`{c.response_sha256[:12]}...`" if c.response_sha256 else "N/A"
        lines.append(
            f"| `{_esc(c.case_id)}` | `{_esc(c.expected_verdict)}` | `{_esc(c.actual_verdict)}` | {c.p0_findings} | "
            f"`{_esc(c.llm_status)}` | {c.llm_findings_count} | {c.latency_ms} | {sha_disp} | **{'PASS' if c.passed else 'FAIL'}** |"
        )
    lines.append("")
    _atomic_write_bytes(md_path, "\n".join(lines).encode("utf-8"))
    return json_path, md_path


def aggregate_vendor_matrix(
    results: list[VendorBenchmarkResult],
    *,
    expected_git_commit: str | None = None,
    require_clean_git: bool = False,
) -> dict[str, Any]:
    """Deduplicate by canonical vendor (official rule: same version, one vendor counted once)."""
    by_vendor: dict[str, VendorBenchmarkResult] = {}
    commit_counts = Counter(r.git_commit for r in results if r.git_commit and r.git_commit != "unknown")
    commits = set(commit_counts.keys())
    version_warnings: list[str] = []
    if expected_git_commit is not None:
        target_commit: str | None = expected_git_commit
    elif len(commits) == 1:
        target_commit = next(iter(commits))
    elif len(commits) > 1:
        # Pin to the dominant commit (tie-broken deterministically) so mixed commits are NEVER merged!
        target_commit = sorted(commit_counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        version_warnings.append(
            f"Mixed git_commit values in benchmark matrix {sorted(commits)}; pinned to '{target_commit}' and excluded mismatched commits."
        )
    else:
        target_commit = None

    def _rec_rank(rec: VendorBenchmarkResult) -> tuple[int, int, int]:
        commit_ok = int(target_commit is None or rec.git_commit == target_commit)
        clean_ok = int(not rec.git_dirty)
        return (int(rec.overall_pass and commit_ok == 1), commit_ok, clean_ok)

    for r in results:
        raw_k = r.vendor.strip().lower()
        key = VENDOR_ALIASES.get(raw_k, raw_k)
        if key not in by_vendor or _rec_rank(r) > _rec_rank(by_vendor[key]):
            by_vendor[key] = r

    passed_vendors: list[str] = []
    for k, v in sorted(by_vendor.items()):
        if not v.overall_pass:
            continue
        if v.git_dirty:
            if require_clean_git:
                version_warnings.append(f"Excluded vendor '{k}' from passed_vendors because git_dirty=True")
                continue
            version_warnings.append(f"Vendor '{k}' ran on a dirty working tree (git_dirty=True)")
        if target_commit and v.git_commit != target_commit:
            version_warnings.append(
                f"Excluded vendor '{k}' from passed_vendors due to git_commit mismatch ({v.git_commit} != {target_commit})"
            )
            continue
        passed_vendors.append(k)

    return {
        "fixed_git_commit": target_commit,
        "unique_vendors_tested": len(by_vendor),
        "unique_vendors_passed": len(passed_vendors),
        "passed_vendors": passed_vendors,
        "version_warnings": version_warnings,
        "records": [v.to_dict() for _, v in sorted(by_vendor.items())],
    }
