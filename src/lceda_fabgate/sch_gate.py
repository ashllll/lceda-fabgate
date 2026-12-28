"""Gate 2: Schematic WAL hygiene, unnamed net, BOM split, grid, parity & collision gate.

Checks:
- `SCH-WAL-01`: Malformed WAL lines in schematic streams.
- `SCH-NET-01`: Unnamed auto-generated net names matching `$<sheet>N<num>` across
  both schematic records AND synthesized PCB nets (`snapshot.pcb_nets`).
- `SCH-LB-11`: Cross-sheet BOM split caused by conflicting `Value` (including hidden
  `Value`) across active components sharing the same `Supplier Part` / `Manufacturer Part`
  (filtering placeholder MPNs like `-`, `N/A`, `TBD`).
- `SCH-SYNC-01`: Schematic ↔ PCB active component designator synchronization parity
  (when both SCH and PCB documents are present in the project).
- `SCH-GRID-01`: 5-unit schematic grid alignment check (`NETOBJECTONGRID` prevention).
- `SCH-COL-01`: Bounding-box overlap audit across visible `SCH_PAGE` labels/text
  (respecting `valueVisible`, `rotation`, and ignoring embedded library sub-documents).
- `SCH-FMT-01`: Optional official `lceda-pro format validate` check when CLI is invoked.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import Finding, GateResult
from .wal_parser import ComponentMeta, ProjectSnapshot, WalDocument, WalSubDocument

AUTO_NET_RE = re.compile(r"^\$\d+N\d+$", re.IGNORECASE)
PLACEHOLDER_MPNS = {"", "-", "--", "NA", "N/A", "NC", "DNP", "TBD", "NONE", "NULL"}
PROBE_ONLY_PREFIXES = ("TP", "FID", "MH", "MARK")
SPLIT_GROUND_NETS = {"GND", "PGND", "AGND"}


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


def _find_unnamed_nets_in_doc(doc: WalDocument) -> list[Finding]:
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


def _extract_symbol_pins(sym_doc: WalSubDocument) -> tuple[set[str], int, int]:
    """Return `(pin_numbers, total_pins, undefined_type_pins)` from an embedded SYMBOL subdoc."""
    pins = sym_doc.by_type("PIN")
    if not pins:
        return set(), 0, 0
    pin_ids = {p.record_id for p in pins}
    pin_nums: set[str] = set()
    undefined_cnt = 0
    for attr in sym_doc.by_type("ATTR"):
        ap = attr.payload
        parent = str(ap.get("parentId") or "")
        if parent not in pin_ids:
            continue
        key = str(ap.get("key") or ap.get("name") or "").strip().lower()
        val = str(ap.get("value") or "").strip()
        if key == "pin number" and val and val.upper() != "NC":
            pin_nums.add(val)
        elif key == "pin type" and val.lower() in {"", "undefined", "unspecified"}:
            undefined_cnt += 1
    return pin_nums, len(pins), undefined_cnt


def _audit_symbol_to_footprint_pin2pad(snapshot: ProjectSnapshot) -> tuple[list[Finding], int]:
    """Detect `SCH-PIN2PAD-01`: schematic SYMBOL pins missing from bound FOOTPRINT pads."""
    symbols: dict[str, WalSubDocument] = {}
    footprints: dict[str, WalSubDocument] = {}
    for doc in snapshot.documents:
        symbols.update(doc.subdocs_by_type("SYMBOL"))
        footprints.update(doc.subdocs_by_type("FOOTPRINT"))

    findings: list[Finding] = []
    undefined_ic_pins = 0
    for comp in snapshot.sch_components:
        if not comp.add_into_pcb or not comp.symbol_uuid:
            continue
        sym_doc = symbols.get(comp.symbol_uuid)
        if sym_doc is None:
            continue
        sym_pins, _, undef_cnt = _extract_symbol_pins(sym_doc)
        if (comp.designator or "").upper().startswith("U"):
            undefined_ic_pins += undef_cnt
        if not sym_pins or not comp.footprint_uuid:
            continue
        fp_doc = footprints.get(comp.footprint_uuid)
        if fp_doc is None:
            continue
        fp_pads = {
            str(p.payload.get("num") or "").strip()
            for p in fp_doc.by_type("PAD")
            if str(p.payload.get("num") or "").strip()
        }
        if not fp_pads:
            continue
        missing_on_fp = sorted(sym_pins - fp_pads)
        if missing_on_fp:
            findings.append(
                Finding(
                    rule_id="SCH-PIN2PAD-01",
                    severity="P0",
                    category="symbol_footprint_parity",
                    message=(
                        f"Component {comp.designator or comp.record_id} ({comp.value}) has SYMBOL pin(s) "
                        f"{missing_on_fp} missing from bound FOOTPRINT '{comp.footprint}' pads {sorted(fp_pads)} "
                        "(causes PIN2PAD ERC error)."
                    ),
                    location=comp.source_file,
                    designator=comp.designator or None,
                    evidence={
                        "symbol_uuid": comp.symbol_uuid,
                        "footprint_uuid": comp.footprint_uuid,
                        "symbol_pins": sorted(sym_pins),
                        "footprint_pads": sorted(fp_pads),
                        "missing_on_footprint": missing_on_fp,
                    },
                )
            )
    return findings, undefined_ic_pins


def _audit_5unit_grid(doc: WalDocument, comps: list[ComponentMeta]) -> list[Finding]:
    """Check 5-unit schematic grid alignment on placed components and wire endpoints."""
    obs: list[Finding] = []
    for c in comps:
        if c.source_file != doc.source_file:
            continue
        if c.x is not None and c.y is not None:
            if round(c.x % 5.0, 2) not in (0.0, 5.0) or round(c.y % 5.0, 2) not in (0.0, 5.0):
                obs.append(
                    Finding(
                        rule_id="SCH-GRID-01",
                        severity="P2",
                        category="schematic_grid",
                        message=f"Component {c.designator or c.record_id} at ({c.x}, {c.y}) is off 5-unit schematic grid.",
                        location=doc.source_file,
                        designator=c.designator or None,
                    )
                )

    for rec in doc.by_type("LINE"):
        pl = rec.payload
        if "startX" not in pl or "endX" not in pl or "startY" not in pl or "endY" not in pl:
            continue
        try:
            sx, sy = float(pl["startX"]), float(pl["startY"])
            ex, ey = float(pl["endX"]), float(pl["endY"])
        except (TypeError, ValueError):
            continue
        if abs(sx - ex) > 1e-4 and abs(sy - ey) > 1e-4:
            obs.append(
                Finding(
                    rule_id="SCH-WR-03",
                    severity="P2",
                    category="schematic_wiring",
                    message=f"Non-orthogonal diagonal schematic wire segment ({sx}, {sy}) -> ({ex}, {ey}).",
                    location=doc.source_file,
                    evidence={"record_id": rec.record_id, "start": [sx, sy], "end": [ex, ey]},
                )
            )
        if any(round(v % 5.0, 2) not in (0.0, 5.0) for v in (sx, sy, ex, ey)):
            obs.append(
                Finding(
                    rule_id="SCH-GRID-WIRE-01",
                    severity="P2",
                    category="schematic_grid",
                    message=(
                        f"Wire segment {rec.record_id} has off-5-unit-grid vertex "
                        f"({sx}, {sy}) -> ({ex}, {ey}) (causes NETOBJECTONGRID)."
                    ),
                    location=doc.source_file,
                    evidence={"record_id": rec.record_id, "start": [sx, sy], "end": [ex, ey]},
                )
            )
    return obs


def _audit_drafting_conventions(
    doc: WalDocument,
    net_objects: list[ComponentMeta],
    sheet_frames: list[ComponentMeta],
) -> list[Finding]:
    """Check split-ground symbol domain (`SCH-NF-04`) and A4 title-block intrusion (`SCH-SH-03`)."""
    obs: list[Finding] = []
    symbols = doc.subdocs_by_type("SYMBOL")

    # 1. Split-ground symbol domain binding: GND->Ground-GND, PGND->Ground-PGND, AGND->Ground-AGND
    for nobj in net_objects:
        if nobj.source_file != doc.source_file or not nobj.symbol_uuid:
            continue
        sdoc = symbols.get(nobj.symbol_uuid)
        title = str((sdoc.meta().get("title") if sdoc else "") or "").strip()
        if not title.startswith("Ground-"):
            continue
        expected_net = title.split("Ground-", 1)[1].strip().upper()
        actual_net = (nobj.value or "").strip().upper()
        if actual_net in SPLIT_GROUND_NETS and expected_net in SPLIT_GROUND_NETS and actual_net != expected_net:
            obs.append(
                Finding(
                    rule_id="SCH-NF-04",
                    severity="P1",
                    category="schematic_ground_domain",
                    message=(
                        f"Split-ground symbol mismatch: net '{actual_net}' is attached to symbol "
                        f"'{title}' (expected 'Ground-{actual_net}')."
                    ),
                    location=doc.source_file,
                    net=actual_net,
                    evidence={"record_id": nobj.record_id, "symbol_title": title, "net": actual_net},
                )
            )

    # 2. A4 bottom-right title-block clearance (`SCH-SH-03`: X in [460, 1160], Y in [10, 190])
    has_a4_frame = any(
        f.source_file == doc.source_file and "A4" in (f.device_name or f.value or "").upper()
        for f in sheet_frames
    ) or any(
        "A4" in str(s.meta().get("title") or "").upper()
        for s in symbols.values()
        if s.meta().get("docType") == 20
    )
    if has_a4_frame:
        for rect in doc.by_type("RECT"):
            pl = rect.payload
            try:
                if "dotX1" in pl and "dotX2" in pl and "dotY1" in pl and "dotY2" in pl:
                    x1, x2 = sorted((float(pl["dotX1"]), float(pl["dotX2"])))
                    y1, y2 = sorted((float(pl["dotY1"]), float(pl["dotY2"])))
                elif "x" in pl and "y" in pl and "width" in pl and "height" in pl:
                    rx, ry = float(pl["x"]), float(pl["y"])
                    rw, rh = float(pl["width"]), float(pl["height"])
                    x1, x2 = sorted((rx, rx + rw))
                    y1, y2 = sorted((ry, ry + rh))
                else:
                    continue
            except (TypeError, ValueError):
                continue
            if y1 < 230.0 and x2 > 445.0:
                obs.append(
                    Finding(
                        rule_id="SCH-SH-03",
                        severity="P2",
                        category="schematic_layout",
                        message=(
                            f"Partition box [{x1:.0f}, {x2:.0f}] × [{y1:.0f}, {y2:.0f}] intrudes into "
                            "A4 title-block keepout (Y < 230 requires X_right <= 445)."
                        ),
                        location=doc.source_file,
                        evidence={"record_id": rect.record_id, "bbox": [x1, y1, x2, y2]},
                    )
                )
    return obs


def _find_single_pin_named_nets(snapshot: ProjectSnapshot) -> list[Finding]:
    """Detect `SCH-NET-SINGLE-01`: named electrical nets connected to only 1 component pad."""
    if len(snapshot.pcb_documents()) != 1 or not snapshot.placed_pads:
        return []
    pads_by_net: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for pad in snapshot.placed_pads:
        if pad.is_free_pad:
            continue
        net = (pad.net_name or "").strip()
        if not net or AUTO_NET_RE.match(net):
            continue
        des = (pad.designator or "").strip()
        if not des:
            continue
        pads_by_net[net].append((des, pad.pad_num))

    findings: list[Finding] = []
    for net, endpoints in sorted(pads_by_net.items()):
        unique_endpoints = sorted(set(endpoints))
        if len(unique_endpoints) == 1:
            des, pnum = unique_endpoints[0]
            if des.upper().startswith(PROBE_ONLY_PREFIXES):
                continue
            findings.append(
                Finding(
                    rule_id="SCH-NET-SINGLE-01",
                    severity="P0",
                    category="schematic_net",
                    message=(
                        f"Single-pin dead-end named net '{net}' connects only to {des}.{pnum} "
                        "(likely cross-sheet net label typo or broken wire)."
                    ),
                    designator=des or None,
                    net=net,
                    evidence={"endpoints": [f"{des}.{pnum}"]},
                )
            )
    return findings


def _extract_text_bboxes(doc: WalDocument) -> list[BBox]:
    """Estimate bounding boxes for visible `SCH_PAGE` TEXT and ATTR labels."""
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
        if not isinstance(x, (int, float)) or not isinstance(y, (int, float)) or not text or text.startswith("={"):
            continue
        font_h = float(p.get("fontSize") or p.get("height") or 10.0)
        span = max(font_h * 0.55 * len(text), font_h)
        rot = int(round(float(p.get("rotation") or 0.0))) % 360
        w, h = (font_h, span) if rot in (90, 270) else (span, font_h)
        boxes.append(
            BBox(
                x1=float(x),
                y1=float(y),
                x2=float(x) + w,
                y2=float(y) + h,
                kind=rtype,
                label=text,
                source_file=doc.source_file,
                record_id=rec.record_id,
            )
        )
    return boxes


def _audit_collisions(doc: WalDocument) -> list[Finding]:
    """Detect overlapping visible schematic text/attribute bounding boxes."""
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


def _audit_png_freshness(
    snapshot: ProjectSnapshot,
    sch_png_dir: str | Path | None,
) -> list[Finding]:
    """Check `SCH-PNG-FRESH-01`: exported schematic sheet PNGs must have `mtime >= mtime(.esch2)`."""
    if not sch_png_dir:
        return []
    pdir = Path(sch_png_dir).resolve()
    if not pdir.is_dir():
        return []
    pngs_by_stem = {p.stem.lower(): p for p in pdir.rglob("*.png") if p.is_file()}
    if not pngs_by_stem:
        return []
    root = Path(snapshot.root_path)
    obs: list[Finding] = []
    for doc in snapshot.sch_documents():
        esch_file = root if root.is_file() else (root / doc.source_file)
        if not esch_file.is_file():
            continue
        png_match = pngs_by_stem.get(Path(doc.source_file).stem.lower())
        if png_match is not None and png_match.stat().st_mtime + 0.5 < esch_file.stat().st_mtime:
            obs.append(
                Finding(
                    rule_id="SCH-PNG-FRESH-01",
                    severity="P1",
                    category="schematic_render_freshness",
                    message=(
                        f"Stale schematic PNG '{png_match.name}' is older than modified source "
                        f"'{doc.source_file}' (re-export sheet PNG after saving .esch2)."
                    ),
                    location=str(png_match).replace("\\", "/"),
                )
            )
    return obs


def run_schematic_gate(
    snapshot: ProjectSnapshot,
    format_validate_results: list[dict[str, Any]] | None = None,
    *,
    allow_pcb_auto_nets: bool = False,
    sch_png_dir: str | Path | None = None,
) -> GateResult:
    """Run Gate 2 schematic hygiene, BOM split, 5-unit grid, and SCH↔PCB sync checks."""
    findings: list[Finding] = []
    observations: list[Finding] = []

    sch_docs = snapshot.sch_documents()
    unnamed_net_count = 0
    malformed_count = 0
    seen_auto_nets: set[str] = set()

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
        net_findings = _find_unnamed_nets_in_doc(doc)
        for nf in net_findings:
            if nf.net:
                seen_auto_nets.add(nf.net)
        unnamed_net_count += len(net_findings)
        findings.extend(net_findings)
        observations.extend(_audit_collisions(doc))
        observations.extend(_audit_5unit_grid(doc, snapshot.sch_components))
        observations.extend(_audit_drafting_conventions(doc, snapshot.sch_net_objects, snapshot.sch_sheet_frames))

    # Also check synthesized `$<sheet>N<num>` auto-nets present on the synced PCB!
    for net in sorted(snapshot.pcb_nets):
        if AUTO_NET_RE.match(net) and net not in seen_auto_nets:
            seen_auto_nets.add(net)
            unnamed_net_count += 1
            item = Finding(
                rule_id="SCH-NET-01",
                severity="P2" if allow_pcb_auto_nets else "P0",
                category="schematic_net",
                message=f"Synthesized unnamed auto-net '{net}' present in synced PCB netlist.",
                location="pcb",
                net=net,
            )
            if allow_pcb_auto_nets:
                observations.append(item)
            else:
                findings.append(item)

    # Multiple active PCB documents ambiguity guard (prevents stale PCB backups from merging)
    pcb_docs = snapshot.pcb_documents()
    if len(pcb_docs) > 1:
        pcb_files = [d.source_file for d in pcb_docs]
        findings.append(
            Finding(
                rule_id="SCH-MULTI-PCB-01",
                severity="P0",
                category="project_structure",
                message=(
                    f"Project contains {len(pcb_docs)} active PCB documents {pcb_files}; "
                    "isolate or remove historical PCB copies to prevent ambiguous BOM/CAM merging."
                ),
                evidence={"pcb_files": pcb_files},
            )
        )

    pin2pad_findings, undefined_ic_pins = _audit_symbol_to_footprint_pin2pad(snapshot)
    findings.extend(pin2pad_findings)
    if undefined_ic_pins > 0:
        observations.append(
            Finding(
                rule_id="SCH-ERC-MATRIX-01",
                severity="INFO",
                category="erc_coverage",
                message=(
                    f"{undefined_ic_pins} active IC symbol pin(s) have Pin Type = 'Undefined'; "
                    "native ERC=0 does not prove pin-direction conflict safety without datasheet review."
                ),
                evidence={"undefined_ic_pin_count": undefined_ic_pins},
            )
        )

    single_pin_findings = _find_single_pin_named_nets(snapshot)
    findings.extend(single_pin_findings)
    observations.extend(_audit_png_freshness(snapshot, sch_png_dir))

    # SCH <-> PCB component designator synchronization parity
    sync_diff_count = 0
    if sch_docs and len(pcb_docs) == 1:
        sch_des = {
            c.designator
            for c in snapshot.sch_components
            if c.designator and c.add_into_pcb
        }
        pcb_des = {c.designator for c in snapshot.pcb_components if c.designator}
        sch_only = sorted(sch_des - pcb_des)
        pcb_only = sorted(pcb_des - sch_des)
        if sch_only or pcb_only:
            sync_diff_count = len(sch_only) + len(pcb_only)
            findings.append(
                Finding(
                    rule_id="SCH-SYNC-01",
                    severity="P0",
                    category="sch_pcb_sync",
                    message=(
                        f"Schematic ↔ PCB component desynchronization: sch_only={sch_only[:10]}, "
                        f"pcb_only={pcb_only[:10]}."
                    ),
                    evidence={"sch_only": sch_only, "pcb_only": pcb_only},
                )
            )

    bom_split_findings = find_bom_value_splits(snapshot.sch_components)
    findings.extend(bom_split_findings)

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
        if c.add_into_bom
        and c.mount_type != "DNP"
        and (c.supplier_part or c.manufacturer_part).strip()
        and (c.supplier_part or c.manufacturer_part).strip().upper() not in PLACEHOLDER_MPNS
    }
    has_p0 = any(f.severity == "P0" for f in findings)
    status = "SKIPPED" if not sch_docs else ("FAIL" if has_p0 else "PASS")

    return GateResult(
        gate_id="G2-SCHEMATIC",
        title="Schematic WAL Hygiene, Parity & BOM Split Gate",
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
            "sch_pcb_sync_diff_count": sync_diff_count,
            "collision_observation_count": sum(1 for o in observations if o.rule_id == "SCH-COL-01"),
            "off_grid_observation_count": sum(1 for o in observations if o.rule_id == "SCH-GRID-01"),
            "malformed_wal_lines": malformed_count,
            "official_format_validate_errors": format_error_count,
        },
    )
