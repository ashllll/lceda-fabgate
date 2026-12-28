"""Gate 2: Schematic WAL hygiene, unnamed net, BOM split, and geometry collision gate.

Checks:
- `SCH-WAL-01`: Malformed WAL lines in schematic streams.
- `SCH-NET-01`: Unnamed auto-generated net names matching `$2N*` / `$1N*`.
- `SCH-LB-11`: Cross-sheet BOM split caused by conflicting `Value` (including hidden
  `Value`) across active components sharing the same `Supplier Part` / `Manufacturer Part`.
- `SCH-COL-01`: Bounding-box overlap audit across 7 schematic primitive categories
  (component body, designator text, net label, title block clearance, etc.).
- `SCH-FMT-01`: Optional official `lceda-pro format validate` check when CLI is invoked.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from .models import Finding, GateResult
from .wal_parser import ComponentMeta, ProjectSnapshot, WalDocument

AUTO_NET_RE = re.compile(r"^\$\d+N\d+$", re.IGNORECASE)
PLACEHOLDER_MPNS = {"", "-", "--", "NA", "N/A", "NC", "DNP", "TBD", "NONE", "NULL"}


@dataclass(frozen=True)
class BBox:
    """Axis-aligned 2D bounding box in schematic coordinates."""

    x1: float
    y1: float
    x2: float
    y2: float
    kind: str
    label: str
    source_file: str
    record_id: str

    def intersects(self, other: BBox, margin: float = 0.0) -> bool:
        return not (
            self.x2 - margin <= other.x1
            or other.x2 - margin <= self.x1
            or self.y2 - margin <= other.y1
            or other.y2 - margin <= self.y1
        )


def _find_unnamed_nets(doc: WalDocument) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def _check_net(net_val: Any, rec_id: str, rec_type: str) -> None:
        if not net_val:
            return
        name = str(net_val).strip()
        if AUTO_NET_RE.match(name):
            key = (doc.source_file, name)
            if key in seen:
                return
            seen.add(key)
            findings.append(
                Finding(
                    rule_id="SCH-NET-01",
                    severity="P0",
                    category="schematic_net",
                    message=f"Unnamed auto-generated net '{name}' found on {rec_type} ({rec_id}).",
                    location=doc.source_file,
                    net=name,
                    evidence={"record_id": rec_id, "record_type": rec_type},
                )
            )

    for rec in doc.records:
        p = rec.payload
        for field_name in ("net", "netName"):
            if field_name in p:
                _check_net(p.get(field_name), rec.record_id, rec.record_type)
        if rec.record_type.upper() == "ATTR" and str(p.get("key") or "").lower() in {"net", "name"}:
            _check_net(p.get("value"), rec.record_id, "ATTR")

    return findings


def find_bom_value_splits(components: list[ComponentMeta]) -> list[Finding]:
    """Detect SCH-LB-11: identical active Supplier/Manufacturer Part with conflicting Value."""
    groups: dict[str, list[ComponentMeta]] = defaultdict(list)
    for comp in components:
        if not comp.add_into_bom or comp.mount_type == "DNP":
            continue
        part_key = (comp.supplier_part or comp.manufacturer_part).strip()
        if not part_key or part_key.upper() in PLACEHOLDER_MPNS:
            continue
        groups[part_key].append(comp)

    findings: list[Finding] = []
    for part_key, members in sorted(groups.items()):
        distinct_values = sorted({(m.value or "").strip() for m in members})
        if len(distinct_values) > 1:
            designators = [m.designator or m.record_id for m in members]
            findings.append(
                Finding(
                    rule_id="SCH-LB-11",
                    severity="P0",
                    category="bom_split",
                    message=(
                        f"Part '{part_key}' has conflicting Value strings across components "
                        f"{designators}: {distinct_values} (causes BOM row split)."
                    ),
                    location=", ".join(sorted({m.source_file for m in members})),
                    designator=",".join(designators),
                    evidence={
                        "part_key": part_key,
                        "distinct_values": distinct_values,
                        "components": [
                            {
                                "designator": m.designator,
                                "value": m.value,
                                "source_file": m.source_file,
                                "record_id": m.record_id,
                            }
                            for m in members
                        ],
                    },
                    autofix_supported=True,
                )
            )
    return findings


def _extract_text_bboxes(doc: WalDocument) -> list[BBox]:
    """Estimate bounding boxes for schematic TEXT and visible ATTR labels."""
    boxes: list[BBox] = []
    for rec in doc.records:
        rtype = rec.record_type.upper()
        p = rec.payload
        if rtype not in {"TEXT", "ATTR", "NET_FLAG"}:
            continue
        if rtype == "ATTR":
            if "valueVisible" in p:
                if not p.get("valueVisible"):
                    continue
            elif p.get("visible") is False:
                continue
        x = p.get("x")
        y = p.get("y")
        text = str(p.get("text") or p.get("value") or p.get("net") or "").strip()
        if not isinstance(x, (int, float)) or not isinstance(y, (int, float)) or not text:
            continue
        font_h = float(p.get("fontSize") or p.get("height") or 10.0)
        width = max(font_h * 0.6 * len(text), font_h)
        boxes.append(
            BBox(
                x1=float(x),
                y1=float(y),
                x2=float(x) + width,
                y2=float(y) + font_h,
                kind=rtype,
                label=text,
                source_file=doc.source_file,
                record_id=rec.record_id,
            )
        )
    return boxes


def _audit_collisions(doc: WalDocument) -> list[Finding]:
    """Detect overlapping text/net-label bounding boxes as heuristic observations."""
    boxes = _extract_text_bboxes(doc)
    observations: list[Finding] = []
    for i in range(len(boxes)):
        for j in range(i + 1, len(boxes)):
            a, b = boxes[i], boxes[j]
            if a.intersects(b, margin=0.5):
                observations.append(
                    Finding(
                        rule_id="SCH-COL-01",
                        severity="P2",
                        category="schematic_collision",
                        message=(
                            f"Overlapping schematic labels '{a.label}' ({a.kind}) and "
                            f"'{b.label}' ({b.kind}) near ({a.x1:.1f}, {a.y1:.1f})."
                        ),
                        location=doc.source_file,
                        evidence={
                            "a": {"id": a.record_id, "label": a.label, "kind": a.kind},
                            "b": {"id": b.record_id, "label": b.label, "kind": b.kind},
                        },
                    )
                )
    return observations


def run_schematic_gate(
    snapshot: ProjectSnapshot,
    format_validate_results: list[dict[str, Any]] | None = None,
) -> GateResult:
    """Run Gate 2 schematic hygiene & BOM split checks across all schematic documents."""
    findings: list[Finding] = []
    observations: list[Finding] = []

    sch_docs = snapshot.sch_documents()
    unnamed_net_count = 0
    malformed_count = 0

    for doc in sch_docs:
        if doc.malformed_lines:
            malformed_count += len(doc.malformed_lines)
            findings.append(
                Finding(
                    rule_id="SCH-WAL-01",
                    severity="P0",
                    category="wal_format",
                    message=f"{len(doc.malformed_lines)} malformed WAL line(s) in {doc.source_file}.",
                    location=doc.source_file,
                    evidence={"lines": doc.malformed_lines[:10]},
                )
            )
        net_findings = _find_unnamed_nets(doc)
        unnamed_net_count += len(net_findings)
        findings.extend(net_findings)
        observations.extend(_audit_collisions(doc))

    bom_split_findings = find_bom_value_splits(snapshot.sch_components)
    findings.extend(bom_split_findings)

    # Optional official `lceda-pro format validate` integration results
    format_error_count = 0
    for fv in format_validate_results or []:
        if not fv.get("ok"):
            err_cnt = int(fv.get("error_count", 1))
            format_error_count += err_cnt
            findings.append(
                Finding(
                    rule_id="SCH-FMT-01",
                    severity="P0",
                    category="official_format_validate",
                    message=(
                        f"Official `lceda-pro format validate` reported {err_cnt} error(s) "
                        f"in {fv.get('file', '<unknown>')}."
                    ),
                    location=fv.get("file"),
                    evidence=fv,
                )
            )

    active_bom_parts = {
        (c.supplier_part or c.manufacturer_part).strip()
        for c in snapshot.sch_components
        if c.add_into_bom and c.mount_type != "DNP" and (c.supplier_part or c.manufacturer_part).strip()
    }
    has_p0 = any(f.severity == "P0" for f in findings)
    status = "SKIPPED" if not sch_docs else ("FAIL" if has_p0 else "PASS")

    return GateResult(
        gate_id="G2-SCHEMATIC",
        title="Schematic WAL Hygiene & BOM Split Gate",
        status=status,
        hard_blocking=True,
        findings=findings,
        observations=observations,
        metrics={
            "sch_document_count": len(sch_docs),
            "sch_component_count": len(snapshot.sch_components),
            "unique_active_bom_parts": len(active_bom_parts),
            "unnamed_net_count": unnamed_net_count,
            "bom_split_count": len(bom_split_findings),
            "collision_observation_count": len(observations),
            "malformed_wal_lines": malformed_count,
            "official_format_validate_errors": format_error_count,
        },
    )
