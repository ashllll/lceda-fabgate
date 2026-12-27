"""Core structured data models for LCEDA-FabGate reports.

Strictly separates hard blocking gates (official ERC/DRC, P0 CAM, datasheet magic)
from heuristic observations and documented physical deviations.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["P0", "P1", "P2", "INFO"]
GateStatus = Literal["PASS", "FAIL", "WARN", "SKIPPED"]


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
    """Single deterministic audit finding with concrete location and evidence."""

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
class FabGateReport:
    """Top-level multi-caliber release report."""

    project_name: str
    project_path: str
    fabgate_version: str
    eda_client: EdaClientInfo | None = None
    gates: list[GateResult] = field(default_factory=list)

    @property
    def release_allowed(self) -> bool:
        if not self.gates:
            return False
        return all(
            (not g.hard_blocking) or (g.status == "PASS" and g.blocking_failure_count == 0)
            for g in self.gates
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_name": self.project_name,
            "project_path": self.project_path,
            "fabgate_version": self.fabgate_version,
            "release_allowed": self.release_allowed,
            "eda_client": self.eda_client.to_dict() if self.eda_client else None,
            "gates": [g.to_dict() for g in self.gates],
        }
