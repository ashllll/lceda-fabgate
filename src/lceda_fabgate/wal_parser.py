"""EasyEDA Pro / JLCEDA Pro 4.1.x WAL transaction-log folding parser.

Supports:
- `.eprj3` JSON manifest files & project folders (resolves `sch/` and `pcb/`,
  ignoring stray backup/evidence directories)
- `.epro2` ZIP archives (read-only in-memory extraction)
- Standalone `.esch2` / `.epcb2` / `.epan2` record stream files

Ground-truth EasyEDA Pro 4.1.140 semantics implemented:
- Deletion tombstones: both empty payload (`HEADER|||`) and `HEADER||null|`.
- Multi-`DOCHEAD` isolation: separates embedded `SYMBOL` / `FOOTPRINT` / `DEVICE` /
  `BLOB` library sub-documents from the main `SCH_PAGE` / `PCB` / `PANEL` sub-document.
- Monotonic ticket tracking: tracks `max_ticket` across ALL lines (including `DOCHEAD`,
  tombstones, and superseded records) per sub-document.
- Schematic classification: uses `SYMBOL.META.docType` (`2` = real component,
  `18`/`19` = NetFlag/NetPort, `20` = Sheet Frame) so GND/power symbols and A4 borders
  are never miscounted as BOM components.
- PCB pad instantiation: joins `PCB` `COMPONENT` + `Footprint` UUID -> embedded
  `FOOTPRINT` `PAD`s & `layerId=7/8` paste `FILL`s + `PAD_NET` net mappings.
- Zero-width SMD hole guard: `pad_has_real_hole()` checks `width/height/diameter > 0`
  so LCSC SMD pads storing `{"holeType": "ROUND", "width": 0, "height": 0}` are never
  misclassified as THT.
"""

from __future__ import annotations

import hashlib
import json
import math
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SUPPORTED_DOC_SUFFIXES = {".esch2", ".epcb2", ".epan2", ".epru"}
MANIFEST_SUFFIXES = {".eprj3", ".eprj2", ".eprj"}
IGNORED_DIR_TOKENS = {"backup", "backups", "evidence", ".work", ".git", "__pycache__"}
MIL_TO_MM = 0.0254
LIBRARY_DOC_TYPES = {"SYMBOL", "FOOTPRINT", "DEVICE", "BLOB", "PANEL_LIB"}


def pad_has_real_hole(pad_payload: dict[str, Any]) -> bool:
    """Return True only when a PAD has a real non-zero drill hole.

    Real LCSC SMD footprints (e.g. C0402, SOT-23-3) frequently store
    `"hole": {"holeType": "ROUND", "width": 0, "height": 0}` which is truthy
    in Python. Checking `if pad.get("hole"):` causes catastrophic SMD paste loss.
    """
    hole = pad_payload.get("hole")
    if hole is None or hole is False:
        return False
    if isinstance(hole, dict):
        dims = (
            hole.get("width"),
            hole.get("height"),
            hole.get("diameter"),
            hole.get("holeDiameter"),
        )
        for d in dims:
            try:
                if d is not None and float(d) > 0.0:
                    return True
            except (TypeError, ValueError):
                continue
        return False
    if isinstance(hole, (int, float)):
        return float(hole) > 0.0
    return False


def pad_dimensions_mm(pad_payload: dict[str, Any]) -> tuple[float, float, str]:
    """Extract `(width_mm, height_mm, pad_type)` from an EasyEDA Pro PAD payload."""
    default_pad = pad_payload.get("defaultPad")
    if isinstance(default_pad, dict):
        ptype = str(default_pad.get("padType") or "").upper()
        w_mil = float(default_pad.get("width") or default_pad.get("diameter") or 0.0)
        h_mil = float(default_pad.get("height") or default_pad.get("diameter") or w_mil)
        return w_mil * MIL_TO_MM, h_mil * MIL_TO_MM, ptype
    w_mil = float(pad_payload.get("width") or 0.0)
    h_mil = float(pad_payload.get("height") or w_mil)
    return w_mil * MIL_TO_MM, h_mil * MIL_TO_MM, str(pad_payload.get("padType") or "").upper()


def is_copper_layer(layer_id: Any) -> bool:
    """Return True if EasyEDA Pro layerId is a copper layer (Top=1, Bottom=2, Inner=15..46)."""
    try:
        lid = int(layer_id)
    except (TypeError, ValueError):
        return False
    return lid in (1, 2) or (15 <= lid <= 46)


@dataclass
class WalRecord:
    """Single folded active record from an EasyEDA Pro WAL stream."""

    doc_index: int
    record_type: str
    record_id: str
    ticket: int
    seq: int
    line_number: int
    header: dict[str, Any]
    payload: dict[str, Any]
    source_file: str


@dataclass
class WalSubDocument:
    """Single `DOCHEAD`-scoped sub-document inside a `.esch2`/`.epcb2` stream."""

    doc_index: int
    doc_type: str
    uuid: str
    head: dict[str, Any]
    line_start: int
    line_end: int
    max_ticket: int = 0
    tombstones_dropped: int = 0
    superseded_records: int = 0
    records: list[WalRecord] = field(default_factory=list)

    def by_type(self, record_type: str) -> list[WalRecord]:
        target = record_type.upper()
        return [r for r in self.records if r.record_type.upper() == target]

    def meta(self) -> dict[str, Any]:
        for r in self.records:
            if r.record_type.upper() == "META":
                return r.payload
        return {}


@dataclass
class WalDocument:
    """Folded multi-`DOCHEAD` EasyEDA Pro file container."""

    source_file: str
    doc_kind: str  # "SCH" | "PCB" | "PANEL" | "UNKNOWN"
    total_lines: int = 0
    parsed_lines: int = 0
    tombstones_dropped: int = 0
    superseded_records: int = 0
    max_ticket: int = 0
    malformed_lines: list[tuple[int, str]] = field(default_factory=list)
    subdocs: list[WalSubDocument] = field(default_factory=list)

    @property
    def doc_heads(self) -> list[dict[str, Any]]:
        return [s.head for s in self.subdocs]

    @property
    def main_subdoc(self) -> WalSubDocument | None:
        preferred = {"SCH_PAGE", "SCH", "PCB", "PANEL"}
        for s in reversed(self.subdocs):
            if s.doc_type.upper() in preferred:
                return s
        for s in reversed(self.subdocs):
            if s.doc_type.upper() not in LIBRARY_DOC_TYPES:
                return s
        return self.subdocs[-1] if self.subdocs else None

    @property
    def records(self) -> list[WalRecord]:
        """Active records of the main SCH_PAGE/PCB sub-document (isolated from embedded libs)."""
        main = self.main_subdoc
        return main.records if main is not None else []

    @property
    def all_records(self) -> list[WalRecord]:
        out: list[WalRecord] = []
        for s in self.subdocs:
            out.extend(s.records)
        return out

    def by_type(self, record_type: str, *, include_libraries: bool = False) -> list[WalRecord]:
        if include_libraries:
            target = record_type.upper()
            return [r for r in self.all_records if r.record_type.upper() == target]
        main = self.main_subdoc
        return main.by_type(record_type) if main is not None else []

    def subdocs_by_type(self, doc_type: str) -> dict[str, WalSubDocument]:
        target = doc_type.upper()
        result: dict[str, WalSubDocument] = {}
        for s in self.subdocs:
            if s.doc_type.upper() == target:
                key = s.uuid or str(s.doc_index)
                result[key] = s
        return result


@dataclass
class ComponentMeta:
    """Authoritative component metadata joined across SCH, PCB, DEVICE, and FOOTPRINT."""

    record_id: str
    source_file: str
    domain: str  # "SCH" | "PCB"
    designator: str = ""
    value: str = ""
    supplier_part: str = ""
    manufacturer_part: str = ""
    footprint: str = ""
    footprint_uuid: str = ""
    device_name: str = ""
    device_uuid: str = ""
    symbol_uuid: str = ""
    symbol_doc_type: int | None = None
    add_into_bom: bool = True
    add_into_pcb: bool = True
    mount_type: str = "SMD"  # "SMD" | "THT" | "DNP" | "UNKNOWN"
    x: float | None = None
    y: float | None = None
    angle: float = 0.0
    layer_id: int | None = None
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class PlacedPad:
    """Concrete PCB pad (either free PCB pad or instantiated via COMPONENT -> FOOTPRINT)."""

    source_file: str
    record_id: str
    pad_num: str
    designator: str
    component_id: str | None
    footprint_uuid: str | None
    footprint_title: str
    net_name: str
    layer_id: int
    world_x_mil: float
    world_y_mil: float
    width_mm: float
    height_mm: float
    pad_type: str
    has_real_hole: bool
    top_paste_expansion: float | None
    bottom_paste_expansion: float | None
    is_free_pad: bool = False
    footprint_paste_fill_count: int = 0
    raw_payload: dict[str, Any] = field(default_factory=dict)


@dataclass
class ProjectSnapshot:
    """Complete folded snapshot of an EasyEDA Pro project or design file."""

    project_name: str
    root_path: str
    input_sha256: str
    manifest_path: str | None = None
    documents: list[WalDocument] = field(default_factory=list)
    sch_components: list[ComponentMeta] = field(default_factory=list)
    sch_net_objects: list[ComponentMeta] = field(default_factory=list)
    sch_sheet_frames: list[ComponentMeta] = field(default_factory=list)
    pcb_components: list[ComponentMeta] = field(default_factory=list)
    placed_pads: list[PlacedPad] = field(default_factory=list)
    pcb_nets: set[str] = field(default_factory=set)
    summary: dict[str, Any] = field(default_factory=dict)

    def sch_documents(self) -> list[WalDocument]:
        return [d for d in self.documents if d.doc_kind == "SCH"]

    def pcb_documents(self) -> list[WalDocument]:
        return [d for d in self.documents if d.doc_kind == "PCB"]

    def authoritative_components(self) -> list[ComponentMeta]:
        """Return authoritative component list enriched with real PCB pad-hole mount types."""
        if not self.sch_components:
            return list(self.pcb_components)

        pcb_by_des = {c.designator: c for c in self.pcb_components if c.designator}
        pads_by_des: dict[str, list[PlacedPad]] = {}
        for pad in self.placed_pads:
            if pad.designator:
                pads_by_des.setdefault(pad.designator, []).append(pad)

        enriched: list[ComponentMeta] = []
        for comp in self.sch_components:
            pcb = pcb_by_des.get(comp.designator)
            pads = pads_by_des.get(comp.designator, [])
            mount = comp.mount_type
            if not comp.add_into_bom or mount == "DNP":
                mount = "DNP"
            elif pads:
                if any(p.layer_id == 12 or p.has_real_hole for p in pads):
                    mount = "THT"
                elif comp.mount_type != "THT":
                    mount = "SMD"
            elif pcb is not None and pcb.mount_type in {"THT", "SMD", "DNP"}:
                mount = pcb.mount_type

            enriched.append(
                ComponentMeta(
                    record_id=comp.record_id,
                    source_file=comp.source_file,
                    domain=comp.domain,
                    designator=comp.designator,
                    value=comp.value,
                    supplier_part=comp.supplier_part,
                    manufacturer_part=comp.manufacturer_part,
                    footprint=pcb.footprint if (pcb and pcb.footprint) else comp.footprint,
                    footprint_uuid=pcb.footprint_uuid if (pcb and pcb.footprint_uuid) else comp.footprint_uuid,
                    device_name=comp.device_name or (pcb.device_name if pcb else ""),
                    device_uuid=comp.device_uuid or (pcb.device_uuid if pcb else ""),
                    symbol_uuid=comp.symbol_uuid,
                    symbol_doc_type=comp.symbol_doc_type,
                    add_into_bom=comp.add_into_bom,
                    add_into_pcb=comp.add_into_pcb,
                    mount_type=mount,
                    x=pcb.x if (pcb and pcb.x is not None) else comp.x,
                    y=pcb.y if (pcb and pcb.y is not None) else comp.y,
                    angle=pcb.angle if pcb else comp.angle,
                    layer_id=pcb.layer_id if pcb else comp.layer_id,
                    attrs=dict(comp.attrs),
                )
            )
        return enriched


def compute_path_sha256(path: Path) -> str:
    """Compute a deterministic SHA-256 over a single file or directory tree."""
    h = hashlib.sha256()
    if path.is_file():
        h.update(path.read_bytes())
        return h.hexdigest()

    files = sorted(
        (
            p
            for p in path.rglob("*")
            if p.is_file()
            and ".git" not in p.relative_to(path).parts
            and ".work" not in p.relative_to(path).parts
        ),
        key=lambda p: str(p.relative_to(path)).replace("\\", "/"),
    )
    for f in files:
        rel = str(f.relative_to(path)).replace("\\", "/")
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(f.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def parse_wal_line(raw_line: str) -> tuple[dict[str, Any], Any] | None:
    """Parse one pipe-delimited EasyEDA Pro WAL line.

    Supports real EasyEDA Pro 4.1.x framing:
    - `HEADER||PAYLOAD|` and `HEADER||PAYLOAD`
    - Empty-payload deletion tombstones: `HEADER|||` and `HEADER||`
    - Explicit null deletion tombstones: `HEADER||null|` and `HEADER||null`
    Returns `(header_dict, payload_obj_or_none)` or `None` for empty lines.
    """
    line = raw_line.strip()
    if not line:
        return None
    if "||" not in line:
        raise ValueError("Missing '||' delimiter")

    header_str, rest = line.split("||", 1)
    header = json.loads(header_str)
    if not isinstance(header, dict):
        raise ValueError("WAL header is not a JSON object")

    payload_str = rest
    if payload_str.endswith("|"):
        payload_str = payload_str[:-1]
    elif "|" in payload_str:
        if payload_str.startswith("|") or payload_str.startswith("null|"):
            payload_str = payload_str.split("|", 1)[0]
        elif payload_str.startswith("{") or payload_str.startswith("["):
            last_brace = max(payload_str.rfind("}"), payload_str.rfind("]"))
            if last_brace != -1 and payload_str[last_brace + 1 :].startswith("|"):
                payload_str = payload_str[: last_brace + 1]

    cleaned = payload_str.strip()
    if cleaned == "" or cleaned == "null":
        return header, None

    payload = json.loads(cleaned)
    return header, payload


def _infer_doc_kind(source_file: str, subdocs: list[WalSubDocument]) -> str:
    lower = source_file.lower()
    if lower.endswith(".esch2"):
        return "SCH"
    if lower.endswith(".epcb2"):
        return "PCB"
    if lower.endswith(".epan2"):
        return "PANEL"
    for s in reversed(subdocs):
        dt = s.doc_type.upper()
        if dt in {"SCH_PAGE", "SCH", "SIM_SCH"}:
            return "SCH"
        if dt == "PCB":
            return "PCB"
        if dt == "PANEL":
            return "PANEL"
    return "UNKNOWN"


def fold_wal_stream(text: str, source_file: str) -> WalDocument:
    """Fold a raw EasyEDA Pro WAL text stream into isolated `DOCHEAD` sub-documents."""
    doc = WalDocument(source_file=source_file, doc_kind="UNKNOWN")
    subdocs: list[WalSubDocument] = []
    active_by_subdoc: list[dict[tuple[str, str], WalRecord]] = []
    seq = 0

    def _ensure_subdoc(line_no: int) -> WalSubDocument:
        if not subdocs:
            sd = WalSubDocument(
                doc_index=0,
                doc_type="UNKNOWN",
                uuid="",
                head={},
                line_start=line_no,
                line_end=line_no,
            )
            subdocs.append(sd)
            active_by_subdoc.append({})
        return subdocs[-1]

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        doc.total_lines += 1
        stripped = raw_line.strip()
        if not stripped:
            continue

        try:
            parsed = parse_wal_line(stripped)
        except Exception as exc:  # noqa: BLE001
            doc.malformed_lines.append((line_no, str(exc)))
            continue

        if parsed is None:
            continue

        header, payload = parsed
        doc.parsed_lines += 1
        seq += 1

        rec_type = str(header.get("type") or "").strip()
        if not rec_type:
            doc.malformed_lines.append((line_no, "Header missing 'type'"))
            continue

        ticket = int(header.get("ticket", 0) or 0)
        if ticket > doc.max_ticket:
            doc.max_ticket = ticket

        if rec_type == "DOCHEAD":
            head_obj = payload if isinstance(payload, dict) else {}
            sd = WalSubDocument(
                doc_index=len(subdocs),
                doc_type=str(head_obj.get("docType") or head_obj.get("type") or "UNKNOWN"),
                uuid=str(head_obj.get("uuid") or ""),
                head=head_obj,
                line_start=line_no,
                line_end=line_no,
                max_ticket=ticket,
            )
            subdocs.append(sd)
            active_by_subdoc.append({})
            continue

        sd = _ensure_subdoc(line_no)
        sd.line_end = line_no
        if ticket > sd.max_ticket:
            sd.max_ticket = ticket

        active = active_by_subdoc[-1]
        raw_id = header.get("id")
        rec_id = (
            raw_id
            if isinstance(raw_id, str)
            else json.dumps(raw_id, ensure_ascii=False, separators=(",", ":"))
            if raw_id is not None
            else rec_type
        )
        key = (rec_type, rec_id)

        if payload is None:
            prev = active.get(key)
            if prev is not None and (ticket, seq) >= (prev.ticket, prev.seq):
                del active[key]
            sd.tombstones_dropped += 1
            doc.tombstones_dropped += 1
            continue

        if not isinstance(payload, dict):
            payload = {"value": payload}

        new_rec = WalRecord(
            doc_index=sd.doc_index,
            record_type=rec_type,
            record_id=rec_id,
            ticket=ticket,
            seq=seq,
            line_number=line_no,
            header=header,
            payload=payload,
            source_file=source_file,
        )
        prev = active.get(key)
        if prev is None:
            active[key] = new_rec
        elif (new_rec.ticket, new_rec.seq) >= (prev.ticket, prev.seq):
            active[key] = new_rec
            sd.superseded_records += 1
            doc.superseded_records += 1

    for sd, active in zip(subdocs, active_by_subdoc):
        sd.records = sorted(active.values(), key=lambda r: r.seq)

    doc.subdocs = subdocs
    doc.doc_kind = _infer_doc_kind(source_file, subdocs)
    return doc


def _decode_possible_json(value: Any) -> Any:
    if isinstance(value, str):
        s = value.strip()
        if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                return json.loads(s)
            except json.JSONDecodeError:
                return value
    return value


def _extract_attr_str(attrs: dict[str, Any], *keys: str) -> str:
    for k in keys:
        if k in attrs and attrs[k] not in (None, ""):
            val = _decode_possible_json(attrs[k])
            if isinstance(val, dict):
                for sub in ("value", "name", "title", "code"):
                    if val.get(sub):
                        return str(val[sub]).strip()
            return str(val).strip()
    return ""


def _extract_uuid_field(attrs: dict[str, Any], *keys: str) -> str:
    for k in keys:
        if k in attrs and attrs[k] not in (None, ""):
            val = _decode_possible_json(attrs[k])
            if isinstance(val, dict) and val.get("uuid"):
                return str(val["uuid"]).strip()
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def _parse_bool(val: Any, default: bool = True) -> bool:
    if val is None or val == "":
        return default
    if isinstance(val, bool):
        return val
    s = str(val).strip().lower()
    if s in {"false", "0", "no", "off", "dnp", "否"}:
        return False
    if s in {"true", "1", "yes", "on", "是"}:
        return True
    return default


def _infer_mount_type_heuristic(
    footprint: str,
    designator: str,
    value: str,
    add_into_bom: bool,
    attrs: dict[str, Any],
) -> str:
    if not add_into_bom or "DNP" in value.upper() or "DNP" in str(attrs.get("Comment", "")).upper():
        return "DNP"
    explicit = str(attrs.get("MountType") or attrs.get("mountType") or "").strip().upper()
    if explicit in {"SMD", "THT", "DNP"}:
        return explicit

    fp_u = footprint.upper()
    tht_tokens = ("HDR-TH", "CONN-TH", "POGO", "DIP-", "-TH_", "THT", "PINHEADER", "CAP-TH", "RES-TH")
    if any(tok in fp_u for tok in tht_tokens):
        return "THT"
    return "SMD"


def _extract_sch_components(
    doc: WalDocument,
) -> tuple[list[ComponentMeta], list[ComponentMeta], list[ComponentMeta]]:
    """Extract real components, net objects (NetFlag/NetPort), and sheet frames from SCH_PAGE."""
    main = doc.main_subdoc
    if main is None:
        return [], [], []

    symbols = doc.subdocs_by_type("SYMBOL")
    devices = doc.subdocs_by_type("DEVICE")
    footprints = doc.subdocs_by_type("FOOTPRINT")

    attrs_by_parent: dict[str, dict[str, Any]] = {}
    for rec in main.by_type("ATTR"):
        p = rec.payload
        parent_id = str(p.get("parentId") or "")
        key = str(p.get("key") or p.get("name") or "")
        if parent_id and key:
            attrs_by_parent.setdefault(parent_id, {})[key] = p.get("value")

    real_comps: list[ComponentMeta] = []
    net_objs: list[ComponentMeta] = []
    frames: list[ComponentMeta] = []

    for rec in main.by_type("COMPONENT"):
        p = rec.payload
        merged: dict[str, Any] = {}
        raw_attrs = p.get("attrs")
        if isinstance(raw_attrs, dict):
            merged.update(raw_attrs)
        if rec.record_id in attrs_by_parent:
            merged.update(attrs_by_parent[rec.record_id])

        sym_uuid = _extract_uuid_field(merged, "Symbol", "SymbolName")
        dev_uuid = _extract_uuid_field(merged, "Device", "DeviceName")
        fp_uuid = _extract_uuid_field(merged, "Footprint", "FootprintName")

        sym_doc_type: int | None = None
        if sym_uuid and sym_uuid in symbols:
            dt_raw = symbols[sym_uuid].meta().get("docType")
            if dt_raw is not None:
                try:
                    sym_doc_type = int(dt_raw)
                except (TypeError, ValueError):
                    sym_doc_type = None

        # Merge fallback attributes from embedded DEVICE META if absent on instance
        dev_attrs: dict[str, Any] = {}
        if dev_uuid and dev_uuid in devices:
            raw_dev_attrs = devices[dev_uuid].meta().get("attributes")
            if isinstance(raw_dev_attrs, dict):
                dev_attrs = raw_dev_attrs

        def _get_str(*keys: str) -> str:
            val = _extract_attr_str(merged, *keys)
            if val:
                return val
            return _extract_attr_str(dev_attrs, *keys)

        designator = _get_str("Designator", "designator") or str(p.get("designator") or "")
        # Evaluate EasyEDA Pro `={AttrName}` template expressions (e.g. `={Manufacturer Part}`, `={Value}`)
        raw_val = _get_str("Value", "value")
        if not raw_val:
            fallback_name = _get_str("Comment", "Name")
            if fallback_name:
                tmpl = None
                if fallback_name.startswith("={") and fallback_name.endswith("}"):
                    tmpl = fallback_name[2:-1].strip()
                if tmpl:
                    raw_val = _get_str(tmpl) if tmpl not in ("Comment", "Name") else ""
                else:
                    raw_val = fallback_name

        supplier_part = _get_str("Supplier Part", "LCSC Part", "LCSC", "supplierPart")
        mfg_part = _get_str("Manufacturer Part", "MPN", "manufacturerPart")
        footprint = _get_str("FootprintName", "Supplier Footprint", "Footprint", "footprint")
        if fp_uuid and fp_uuid in footprints:
            fp_title = str(footprints[fp_uuid].meta().get("title") or "").strip()
            if fp_title:
                footprint = fp_title
        device_name = _get_str("DeviceName", "Device", "deviceName")

        # Identify NetFlag/NetPort (18/19) and Sheet Frames (20) cleanly
        is_net_obj = sym_doc_type in (18, 19) or (
            sym_doc_type is None and not designator and bool(merged.get("Global Net Name"))
        )
        is_frame = sym_doc_type == 20 or "Drawing-Symbol_" in device_name

        add_into_bom = _parse_bool(
            merged.get("Add into BOM", p.get("addIntoBom")), default=True
        )
        add_into_pcb = _parse_bool(
            merged.get("Convert to PCB", merged.get("Add into PCB", p.get("addIntoPcb"))),
            default=True,
        )
        mount_type = _infer_mount_type_heuristic(footprint, designator, raw_val, add_into_bom, merged)

        meta = ComponentMeta(
            record_id=rec.record_id,
            source_file=doc.source_file,
            domain="SCH",
            designator=designator,
            value=raw_val,
            supplier_part=supplier_part,
            manufacturer_part=mfg_part,
            footprint=footprint,
            footprint_uuid=fp_uuid,
            device_name=device_name,
            device_uuid=dev_uuid,
            symbol_uuid=sym_uuid,
            symbol_doc_type=sym_doc_type,
            add_into_bom=add_into_bom,
            add_into_pcb=add_into_pcb,
            mount_type=mount_type,
            x=float(p["x"]) if isinstance(p.get("x"), (int, float)) else None,
            y=float(p["y"]) if isinstance(p.get("y"), (int, float)) else None,
            angle=float(p.get("rotation") or 0.0),
            attrs=merged,
        )
        if is_frame:
            frames.append(meta)
        elif is_net_obj:
            net_objs.append(meta)
        else:
            real_comps.append(meta)

    return real_comps, net_objs, frames


def _transform_local_pad(
    comp_x: float,
    comp_y: float,
    comp_angle_deg: float,
    comp_layer_id: int,
    local_x: float,
    local_y: float,
) -> tuple[float, float]:
    lx = -local_x if comp_layer_id == 2 else local_x
    rad = math.radians(comp_angle_deg)
    cos_a = math.cos(rad)
    sin_a = math.sin(rad)
    wx = comp_x + (lx * cos_a - local_y * sin_a)
    wy = comp_y + (lx * sin_a + local_y * cos_a)
    return wx, wy


def _extract_pcb_entities(
    doc: WalDocument,
) -> tuple[list[ComponentMeta], list[PlacedPad], set[str]]:
    """Extract placed PCB components, instantiated pads (with PAD_NET), and active nets."""
    main = doc.main_subdoc
    if main is None:
        return [], [], set()

    footprints = doc.subdocs_by_type("FOOTPRINT")
    devices = doc.subdocs_by_type("DEVICE")

    # 1. Index child ATTRs on PCB sub-document only
    attrs_by_parent: dict[str, dict[str, Any]] = {}
    for rec in main.by_type("ATTR"):
        p = rec.payload
        parent_id = str(p.get("parentId") or "")
        key = str(p.get("key") or p.get("name") or "")
        if parent_id and key:
            attrs_by_parent.setdefault(parent_id, {})[key] = p.get("value")

    # 2. Index PAD_NET: id == '["PAD_NET", compId, padNum, padLocalId]'
    pad_nets: dict[tuple[str, str, str], str] = {}
    pad_nets_by_num: dict[tuple[str, str], str] = {}
    nets: set[str] = set()

    for rec in main.by_type("NET"):
        raw_id = _decode_possible_json(rec.record_id)
        if isinstance(raw_id, list) and len(raw_id) >= 2 and raw_id[1]:
            nets.add(str(raw_id[1]).strip())

    for rec in main.by_type("PAD_NET"):
        net = str(rec.payload.get("padNet") or "").strip()
        if net:
            nets.add(net)
        raw_id = _decode_possible_json(rec.record_id)
        if isinstance(raw_id, list) and len(raw_id) >= 3:
            cid = str(raw_id[1])
            pnum = str(raw_id[2])
            plocal = str(raw_id[3]) if len(raw_id) >= 4 else ""
            pad_nets[(cid, pnum, plocal)] = net
            pad_nets_by_num[(cid, pnum)] = net

    for rtype in ("LINE", "VIA", "POUR", "COPPER_AREA"):
        for rec in main.by_type(rtype):
            n = str(rec.payload.get("netName") or rec.payload.get("net") or "").strip()
            if n:
                nets.add(n)

    # 3. Precompute embedded FOOTPRINT paste FILL count (layerId 7 or 8)
    fp_paste_fill_counts: dict[str, int] = {}
    for fp_uuid, fp_sub in footprints.items():
        cnt = sum(
            1
            for f in fp_sub.by_type("FILL") + fp_sub.by_type("POLY")
            if f.payload.get("layerId") in (7, 8)
        )
        fp_paste_fill_counts[fp_uuid] = cnt

    # 4. Extract PCB components and instantiate their footprint pads
    pcb_comps: list[ComponentMeta] = []
    placed_pads: list[PlacedPad] = []

    for rec in main.by_type("COMPONENT"):
        p = rec.payload
        merged: dict[str, Any] = {}
        if isinstance(p.get("attrs"), dict):
            merged.update(p["attrs"])
        if rec.record_id in attrs_by_parent:
            merged.update(attrs_by_parent[rec.record_id])

        fp_uuid = _extract_uuid_field(merged, "Footprint", "FootprintName")
        dev_uuid = _extract_uuid_field(merged, "Device", "DeviceName")
        fp_sub = footprints.get(fp_uuid) if fp_uuid else None
        fp_title = str(fp_sub.meta().get("title") or "").strip() if fp_sub else ""

        dev_attrs: dict[str, Any] = {}
        if dev_uuid and dev_uuid in devices:
            raw_da = devices[dev_uuid].meta().get("attributes")
            if isinstance(raw_da, dict):
                dev_attrs = raw_da

        designator = _extract_attr_str(merged, "Designator", "designator") or str(p.get("designator") or "")
        value = _extract_attr_str(merged, "Value", "value", "Name") or _extract_attr_str(dev_attrs, "Value")
        supplier_part = _extract_attr_str(merged, "Supplier Part", "LCSC Part") or _extract_attr_str(
            dev_attrs, "Supplier Part", "LCSC Part"
        )
        mfg_part = _extract_attr_str(merged, "Manufacturer Part", "MPN") or _extract_attr_str(
            dev_attrs, "Manufacturer Part", "MPN"
        )
        footprint = fp_title or _extract_attr_str(merged, "FootprintName", "Footprint")
        device_name = _extract_attr_str(merged, "DeviceName", "Device")
        add_into_bom = _parse_bool(merged.get("Add into BOM", p.get("addIntoBom")), default=True)

        cx = float(p.get("x") or 0.0)
        cy = float(p.get("y") or 0.0)
        angle = float(p.get("angle") or p.get("rotation") or 0.0)
        comp_layer = int(p.get("layerId") or 1)

        comp_has_tht_pad = False
        if fp_sub is not None:
            fill_cnt = fp_paste_fill_counts.get(fp_uuid, 0)
            for pad_rec in fp_sub.by_type("PAD"):
                pp = pad_rec.payload
                w_mm, h_mm, ptype = pad_dimensions_mm(pp)
                has_hole = pad_has_real_hole(pp)
                raw_lid = int(pp.get("layerId") or 1)
                if comp_layer == 2 and raw_lid in (1, 2):
                    eff_lid = 2 if raw_lid == 1 else 1
                else:
                    eff_lid = raw_lid
                if eff_lid == 12 or has_hole:
                    comp_has_tht_pad = True

                wx, wy = _transform_local_pad(
                    cx,
                    cy,
                    angle,
                    comp_layer,
                    float(pp.get("centerX") or 0.0),
                    float(pp.get("centerY") or 0.0),
                )
                pnum = str(pp.get("num") or "")
                net = (
                    pad_nets.get((rec.record_id, pnum, pad_rec.record_id))
                    or pad_nets_by_num.get((rec.record_id, pnum))
                    or str(pp.get("netName") or "")
                )
                top_exp = pp.get("topPasteExpansion", pp.get("pasteMaskExpansion"))
                bot_exp = pp.get("bottomPasteExpansion")
                placed_pads.append(
                    PlacedPad(
                        source_file=doc.source_file,
                        record_id=pad_rec.record_id,
                        pad_num=pnum,
                        designator=designator,
                        component_id=rec.record_id,
                        footprint_uuid=fp_uuid,
                        footprint_title=fp_title,
                        net_name=net,
                        layer_id=eff_lid,
                        world_x_mil=wx,
                        world_y_mil=wy,
                        width_mm=w_mm,
                        height_mm=h_mm,
                        pad_type=ptype,
                        has_real_hole=has_hole,
                        top_paste_expansion=float(top_exp) if isinstance(top_exp, (int, float)) else None,
                        bottom_paste_expansion=float(bot_exp) if isinstance(bot_exp, (int, float)) else None,
                        is_free_pad=False,
                        footprint_paste_fill_count=fill_cnt,
                        raw_payload=pp,
                    )
                )

        if not add_into_bom or "DNP" in value.upper():
            mount_type = "DNP"
        elif fp_sub is not None:
            mount_type = "THT" if comp_has_tht_pad else "SMD"
        else:
            mount_type = _infer_mount_type_heuristic(footprint, designator, value, add_into_bom, merged)

        pcb_comps.append(
            ComponentMeta(
                record_id=rec.record_id,
                source_file=doc.source_file,
                domain="PCB",
                designator=designator,
                value=value,
                supplier_part=supplier_part,
                manufacturer_part=mfg_part,
                footprint=footprint,
                footprint_uuid=fp_uuid,
                device_name=device_name,
                device_uuid=dev_uuid,
                add_into_bom=add_into_bom,
                mount_type=mount_type,
                x=cx,
                y=cy,
                angle=angle,
                layer_id=comp_layer,
                attrs=merged,
            )
        )

    # 5. Also capture free top-level PAD records inside the PCB sub-document
    for pad_rec in main.by_type("PAD"):
        pp = pad_rec.payload
        w_mm, h_mm, ptype = pad_dimensions_mm(pp)
        top_exp = pp.get("topPasteExpansion", pp.get("pasteMaskExpansion"))
        bot_exp = pp.get("bottomPasteExpansion")
        placed_pads.append(
            PlacedPad(
                source_file=doc.source_file,
                record_id=pad_rec.record_id,
                pad_num=str(pp.get("num") or ""),
                designator=str(pp.get("designator") or pp.get("parentDesignator") or "").strip(),
                component_id=None,
                footprint_uuid=None,
                footprint_title="",
                net_name=str(pp.get("netName") or "").strip(),
                layer_id=int(pp.get("layerId") or 1),
                world_x_mil=float(pp.get("centerX") or 0.0),
                world_y_mil=float(pp.get("centerY") or 0.0),
                width_mm=w_mm,
                height_mm=h_mm,
                pad_type=ptype,
                has_real_hole=pad_has_real_hole(pp),
                top_paste_expansion=float(top_exp) if isinstance(top_exp, (int, float)) else None,
                bottom_paste_expansion=float(bot_exp) if isinstance(bot_exp, (int, float)) else None,
                is_free_pad=True,
                footprint_paste_fill_count=0,
                raw_payload=pp,
            )
        )

    return pcb_comps, placed_pads, nets


def _is_ignored_path(rel_parts: tuple[str, ...]) -> bool:
    for part in rel_parts[:-1]:
        low = part.lower()
        if any(tok in low for tok in IGNORED_DIR_TOKENS):
            return True
    return False


def _discover_project_doc_files(root_dir: Path) -> list[Path]:
    """Discover active `.esch2`/`.epcb2`/`.epan2` files inside a project directory."""
    # Prefer standard EasyEDA Pro `.eprj3` layout: `sch/` and `pcb/`
    preferred: list[Path] = []
    for sub in ("sch", "pcb", "panel"):
        sub_dir = root_dir / sub
        if sub_dir.is_dir():
            for f in sorted(sub_dir.rglob("*")):
                if f.is_file() and f.suffix.lower() in SUPPORTED_DOC_SUFFIXES:
                    rel = f.relative_to(root_dir)
                    if not _is_ignored_path(rel.parts):
                        preferred.append(f)
    if preferred:
        return preferred

    # Fallback: scan directory excluding backup/evidence folders
    found: list[Path] = []
    for f in sorted(root_dir.rglob("*")):
        if f.is_file() and f.suffix.lower() in SUPPORTED_DOC_SUFFIXES:
            rel = f.relative_to(root_dir)
            if not _is_ignored_path(rel.parts):
                found.append(f)
    return found


def resolve_eprj3_root(target_path: str | Path) -> tuple[Path, Path | None, str]:
    """Resolve a project path (`.eprj3` file or directory) into `(root_path, manifest_path, name)`."""
    path = Path(target_path).resolve()
    if path.is_file() and path.suffix.lower() in MANIFEST_SUFFIXES:
        name = path.stem
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(manifest, dict) and manifest.get("name"):
                name = str(manifest["name"])
        except Exception:  # noqa: BLE001
            pass
        return path.parent, path, name

    if path.is_dir():
        manifests = sorted(
            f for f in path.iterdir() if f.is_file() and f.suffix.lower() in MANIFEST_SUFFIXES
        )
        if manifests:
            m = manifests[0]
            name = m.stem
            try:
                data = json.loads(m.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("name"):
                    name = str(data["name"])
            except Exception:  # noqa: BLE001
                pass
            return path, m, name
        return path, None, path.name

    return path, None, path.stem


def load_project(target_path: str | Path) -> ProjectSnapshot:
    """Load and WAL-fold an EasyEDA Pro `.eprj3` project, `.epro2` archive, or source file."""
    raw_path = Path(target_path).resolve()
    if not raw_path.exists():
        raise FileNotFoundError(f"Project path does not exist: {raw_path}")

    root_path, manifest_path, project_name = resolve_eprj3_root(raw_path)
    input_sha = compute_path_sha256(root_path)
    documents: list[WalDocument] = []

    if root_path.is_file():
        if root_path.suffix.lower() == ".epro2" or zipfile.is_zipfile(root_path):
            with zipfile.ZipFile(root_path, "r") as zf:
                names = sorted(zf.namelist())
                for name in names:
                    p_entry = Path(name)
                    if _is_ignored_path(p_entry.parts):
                        continue
                    if p_entry.suffix.lower() in MANIFEST_SUFFIXES or p_entry.name.lower() == "project2.json":
                        try:
                            mf_obj = json.loads(zf.read(name).decode("utf-8", errors="replace"))
                            if isinstance(mf_obj, dict) and mf_obj.get("name"):
                                project_name = str(mf_obj["name"]).strip() or project_name
                        except Exception:  # noqa: BLE001
                            pass
                for name in names:
                    p_entry = Path(name)
                    if _is_ignored_path(p_entry.parts):
                        continue
                    if p_entry.suffix.lower() in SUPPORTED_DOC_SUFFIXES:
                        raw = zf.read(name).decode("utf-8", errors="replace")
                        documents.append(fold_wal_stream(raw, source_file=name))
        else:
            raw = root_path.read_text(encoding="utf-8", errors="replace")
            documents.append(fold_wal_stream(raw, source_file=root_path.name))
    else:
        for f in _discover_project_doc_files(root_path):
            rel = str(f.relative_to(root_path)).replace("\\", "/")
            raw = f.read_text(encoding="utf-8", errors="replace")
            documents.append(fold_wal_stream(raw, source_file=rel))

    sch_comps: list[ComponentMeta] = []
    sch_nets: list[ComponentMeta] = []
    sch_frames: list[ComponentMeta] = []
    pcb_comps: list[ComponentMeta] = []
    placed_pads: list[PlacedPad] = []
    pcb_nets: set[str] = set()

    total_vias = 0
    total_copper_tracks = 0
    total_free_pads = 0
    total_pours = 0
    total_tombstones = 0
    total_superseded = 0

    for doc in documents:
        total_tombstones += doc.tombstones_dropped
        total_superseded += doc.superseded_records
        if doc.doc_kind == "SCH":
            comps, nobjs, frames = _extract_sch_components(doc)
            sch_comps.extend(comps)
            sch_nets.extend(nobjs)
            sch_frames.extend(frames)
        elif doc.doc_kind == "PCB":
            pcomps, ppads, pnets = _extract_pcb_entities(doc)
            pcb_comps.extend(pcomps)
            placed_pads.extend(ppads)
            pcb_nets.update(pnets)
            total_vias += len(doc.by_type("VIA"))
            total_copper_tracks += sum(
                1
                for r in doc.by_type("LINE") + doc.by_type("TRACK")
                if is_copper_layer(r.payload.get("layerId"))
            )
            total_free_pads += len(doc.by_type("PAD"))
            total_pours += len(doc.by_type("POUR")) + len(doc.by_type("COPPER_AREA"))

    summary = {
        "document_count": len(documents),
        "sch_document_count": sum(1 for d in documents if d.doc_kind == "SCH"),
        "pcb_document_count": sum(1 for d in documents if d.doc_kind == "PCB"),
        "sch_component_count": len(sch_comps),
        "sch_net_object_count": len(sch_nets),
        "sch_sheet_frame_count": len(sch_frames),
        "pcb_component_count": len(pcb_comps),
        "placed_pad_count": len(placed_pads),
        "free_pcb_pad_count": total_free_pads,
        "via_count": total_vias,
        "track_count": total_copper_tracks,
        "pour_count": total_pours,
        "pcb_net_count": len(pcb_nets),
        "tombstones_dropped": total_tombstones,
        "superseded_records": total_superseded,
        "malformed_line_count": sum(len(d.malformed_lines) for d in documents),
    }

    return ProjectSnapshot(
        project_name=project_name,
        root_path=str(root_path).replace("\\", "/"),
        manifest_path=str(manifest_path).replace("\\", "/") if manifest_path else None,
        input_sha256=input_sha,
        documents=documents,
        sch_components=sch_comps,
        sch_net_objects=sch_nets,
        sch_sheet_frames=sch_frames,
        pcb_components=pcb_comps,
        placed_pads=placed_pads,
        pcb_nets=pcb_nets,
        summary=summary,
    )
