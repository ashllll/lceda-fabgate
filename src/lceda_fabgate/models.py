"""Core structured data models for LCEDA-FabGate reports and pipeline state.

Strictly separates:
- Hard blocking gates (official ERC/DRC, P0 CAM, datasheet magic, Stage 3 P0)
- Heuristic observations (non-blocking)
- Documented physical deviations (locked geometry, never fake-zeroed)
- Explicit 3-state zero-trust release verdict:
  - `RELEASE_ALLOWED`: all hard gates PASS, 0 P0 findings, 0 unverified boundaries
  - `OFFLINE_CLEAN_UNVERIFIED`: 0 P0 findings on executed gates, but mandatory
    boundaries (e.g. cold-reopen native DRC, Gerber, datasheets) remain unverified
  - `RELEASE_BLOCKED`: at least one hard gate FAIL or P0 finding > 0
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["P0", "P1", "P2", "INFO"]
GateStatus = Literal["PASS", "FAIL", "WARN", "SKIPPED"]
ReleaseVerdict = Literal["RELEASE_ALLOWED", "OFFLINE_CLEAN_UNVERIFIED", "RELEASE_BLOCKED"]


@dataclass
class EdaClientInfo:
    """Detected EasyEDA Pro / JLCEDA Pro desktop CLI installation."""

    ok: bool
    distribution: str | None = None  # "lceda-pro" | "easyeda-pro"
    edition: str | None = None  # "mainland" | "international"
    executable: str | None = None
    install_dir: str | None = None
    version: str | None = None
    on_path: bool = False
    cli_capable: bool = False
    min_version_ok: bool = False
    warnings: list[str] = field(default_factory=list)
    candidates: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DoctorResult:
    """Live runtime probe returned by `<cli> doctor` and `<cli> mode query`."""

    ok: bool
    connected: bool = False
    endpoint: str | None = None
    bridge_version: str | None = None
    version_match: bool | None = None
    run_mode: str | None = None
    error: str | None = None
    raw_doctor: dict[str, Any] | None = None
    raw_mode: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """Single deterministic or LLM-assisted audit finding with concrete evidence."""

    rule_id: str
    severity: Severity
    category: str
    message: str
    location: str | None = None
    net: str | None = None
    designator: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    autofix_supported: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Deviation:
    """Documented non-zero residual item that cannot be eliminated due to locked geometry."""

    rule_id: str
    location: str
    net: str | None
    measured_geometry: str
    reason_unfixable: str
    retest_condition: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GateResult:
    """Result of one pipeline gate with strict hard-vs-observation separation."""

    gate_id: str
    title: str
    status: GateStatus
    hard_blocking: bool = True
    findings: list[Finding] = field(default_factory=list)
    observations: list[Finding] = field(default_factory=list)
    deviations: list[Deviation] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)

    @property
    def blocking_failure_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "P0")

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["blocking_failure_count"] = self.blocking_failure_count
        return data


@dataclass
class LlmReviewRecord:
    """Provenance record for a Stage 3 LLM vendor review execution."""

    vendor: str
    model: str
    protocol: str
    status: Literal["OK", "ERROR", "SKIPPED"]
    latency_ms: int = 0
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    findings_count: int = 0
    response_sha256: str | None = None
    summary: str | None = None
    error: str | None = None
    verdict_recommendation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AutofixAction:
    """Record of one deterministic whitelist fix applied to an isolated project copy."""

    fix_id: str
    rule_id: str
    target_file: str
    description: str
    record_id: str | None = None
    designator: str | None = None
    before: Any = None
    after: Any = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AutofixSummary:
    """Audit trail of an isolated-copy auto-fix run and before/after deltas."""

    source_path: str
    copy_path: str
    source_sha256: str
    copy_before_sha256: str
    copy_after_sha256: str
    actions: list[AutofixAction] = field(default_factory=list)
    generated_files: list[str] = field(default_factory=list)
    before_p0_count: int = 0
    after_p0_count: int = 0
    cold_reopen_verified: bool = False
    cold_reopen_note: str | None = None

    @property
    def fixed_p0_delta(self) -> int:
        return self.before_p0_count - self.after_p0_count

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["fixed_p0_delta"] = self.fixed_p0_delta
        return data


@dataclass
class FabGateReport:
    """Top-level multi-caliber zero-trust release report."""

    project_name: str
    project_path: str
    fabgate_version: str
    eda_client: EdaClientInfo | None = None
    doctor: DoctorResult | None = None
    input_sha256: str | None = None
    gates: list[GateResult] = field(default_factory=list)
    autofix: AutofixSummary | None = None
    llm_reviews: list[LlmReviewRecord] = field(default_factory=list)
    preview_artifacts: dict[str, str] = field(default_factory=dict)
    unverified_boundaries: list[str] = field(default_factory=list)

    @property
    def release_verdict(self) -> ReleaseVerdict:
        if not self.gates:
            return "RELEASE_BLOCKED"

        for g in self.gates:
            if g.hard_blocking and (g.status == "FAIL" or g.blocking_failure_count > 0):
                return "RELEASE_BLOCKED"

        has_incomplete_hard_gate = any(
            g.hard_blocking and g.status in ("WARN", "SKIPPED") for g in self.gates
        )
        if has_incomplete_hard_gate or bool(self.unverified_boundaries):
            return "OFFLINE_CLEAN_UNVERIFIED"

        return "RELEASE_ALLOWED"

    @property
    def release_allowed(self) -> bool:
        return self.release_verdict == "RELEASE_ALLOWED"

    @property
    def total_p0_findings(self) -> int:
        return sum(g.blocking_failure_count for g in self.gates)

    @property
    def total_observations(self) -> int:
        return sum(len(g.observations) for g in self.gates)

    @property
    def total_deviations(self) -> int:
        return sum(len(g.deviations) for g in self.gates)

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_name": self.project_name,
            "project_path": self.project_path,
            "fabgate_version": self.fabgate_version,
            "input_sha256": self.input_sha256,
            "release_verdict": self.release_verdict,
            "release_allowed": self.release_allowed,
            "total_p0_findings": self.total_p0_findings,
            "total_observations": self.total_observations,
            "total_deviations": self.total_deviations,
            "eda_client": self.eda_client.to_dict() if self.eda_client else None,
            "doctor": self.doctor.to_dict() if self.doctor else None,
            "gates": [g.to_dict() for g in self.gates],
            "autofix": self.autofix.to_dict() if self.autofix else None,
            "llm_reviews": [r.to_dict() for r in self.llm_reviews],
            "preview_artifacts": dict(self.preview_artifacts),
            "unverified_boundaries": list(self.unverified_boundaries),
        }
