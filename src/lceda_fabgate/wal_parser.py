"""EasyEDA Pro / JLCEDA Pro 4.1.x WAL transaction-log folding parser.

Supports:
- `.eprj3` JSON manifest files & project folders (resolves `sch/` and `pcb/`,
  ignoring stray backup/evidence directories)
- `.epro2` ZIP archives (read-only in-memory extraction)
- Standalone `.esch2` / `.epcb2` / `.epan2` / `.epru` record stream files

Ground-truth EasyEDA Pro 4.1.140 semantics implemented:
- Deletion tombstones: both empty payload (`HEADER|||`) and `HEADER||null|`, with
  per-key `(ticket, seq)` tombstone watermarks preventing out-of-order resurrection.
- Multi-`DOCHEAD` isolation: separates embedded `SYMBOL` / `FOOTPRINT` / `DEVICE` /
  `BLOB` library sub-documents from the main `SCH_PAGE` / `PCB` / `PANEL` sub-document.
- Monotonic ticket tracking: tracks `max_ticket` across ALL lines (including `DOCHEAD`,
  tombstones, and superseded records) per sub-document.
- Schematic classification: uses `SYMBOL.META.docType` (`2` = real component,
  `18`/`19` = NetFlag/NetPort, `20` = Sheet Frame) and falls back to embedded
  `DEVICE.META.attributes` for `Footprint`/`Symbol` UUIDs and `={...}` templates.
- PCB pad instantiation: joins `PCB` `COMPONENT` + `Footprint` UUID -> embedded
  `FOOTPRINT` `PAD`s (preserving `padAngle`, Bottom-layer paste swap, per-pad paste
  `FILL` overlap, and hybrid SMD+THT connector classification) + `PAD_NET` mappings.
- Zero-width SMD hole guard: `pad_has_real_hole()` checks `width/height/diameter > 0`
  so LCSC SMD pads storing `{"holeType": "ROUND", "width": 0, "height": 0}` are never
  misclassified as THT.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

SUPPORTED_DOC_SUFFIXES = {".esch2", ".epcb2", ".epan2", ".epru"}
MANIFEST_SUFFIXES = {".eprj3", ".eprj2", ".eprj"}
IGNORED_DIR_EXACT = {"backup", "backups", "evidence", ".work", ".git", "__pycache__"}
MIL_TO_MM = 0.0254
LIBRARY_DOC_TYPES = {"SYMBOL", "FOOTPRINT", "DEVICE", "BLOB", "PANEL_LIB"}
TEMPLATE_TOKEN_RE = re.compile(r"=\{([^{}]+)\}")
MULTIPART_DES_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*?\d+)(?:\.\d+|[A-Za-z])$")
DNP_TEXT_RE = re.compile(
    r"(?:(?:^|[^A-Z0-9_])(?:DNP|DNI|NO_?POP|DO\s+NOT\s+POPULATE)(?:$|[^A-Z0-9_])|不贴|空贴)",
    re.IGNORECASE,
)
_JSON_DECODER = json.JSONDecoder()


def is_dnp_component_attrs(add_into_bom: bool, value: str, attrs: dict[str, Any]) -> bool:
    """Return True when BOM flag, MountType, Value, Comment, or Name marks component DNP."""
    if not add_into_bom:
        return True
    explicit = str(attrs.get("MountType") or attrs.get("mountType") or "").strip().upper()
    if explicit == "DNP":
        return True
    for text in (value, str(attrs.get("Comment") or ""), str(attrs.get("Name") or "")):
        if text and DNP_TEXT_RE.search(text):
            return True
    return False


def _safe_float(val: Any, default: float = 0.0) -> float:
    if val is None:
        return default
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _polygon_path_bbox_mil(path_obj: Any) -> tuple[float, float, float, float] | None:
    """Extract `(min_x, min_y, max_x, max_y)` in mil from an EasyEDA Pro polygon `path` list."""
    if not isinstance(path_obj, list) or not path_obj:
        return None
    xs: list[float] = []
    ys: list[float] = []

    def _collect(seq: list[Any]) -> None:
        if seq and isinstance(seq[0], str):
            op = seq[0].upper()
            if op == "R" and len(seq) >= 5:
                rx = _safe_float(seq[1])
                ry = _safe_float(seq[2])
                rw = _safe_float(seq[3])
                rh = _safe_float(seq[4])
                # EasyEDA Pro Y-up rectangle: top-left (rx, ry), width rw (+X), height rh (-Y)
                xs.extend((rx, rx + rw))
                ys.extend((ry, ry - rh))
                return
            if op in {"CIRCLE", "C"} and len(seq) >= 4:
                cx = _safe_float(seq[1])
                cy = _safe_float(seq[2])
                r = abs(_safe_float(seq[3]))
                xs.extend((cx - r, cx + r))
                ys.extend((cy - r, cy + r))
                return

        i = 0
        n = len(seq)
        nums: list[float] = []
        last_pt: tuple[float, float] | None = None

        def _flush_nums() -> None:
            nonlocal last_pt
            for j in range(0, len(nums) - 1, 2):
                px, py = nums[j], nums[j + 1]
                xs.append(px)
                ys.append(py)
                last_pt = (px, py)
            nums.clear()

        while i < n:
            item = seq[i]
            if isinstance(item, list):
                _flush_nums()
                _collect(item)
                i += 1
            elif isinstance(item, str):
                _flush_nums()
                op = item.upper()
                if op == "ARC" and i + 3 < n:
                    sweep_deg = _safe_float(seq[i + 1])
                    ex = _safe_float(seq[i + 2])
                    ey = _safe_float(seq[i + 3])
                    xs.append(ex)
                    ys.append(ey)
                    if last_pt is not None and abs(sweep_deg) > 1e-6:
                        sx, sy = last_pt
                        dx, dy = ex - sx, ey - sy
                        chord = math.hypot(dx, dy)
                        if chord > 1e-9:
                            rad = math.radians(sweep_deg)
                            half_s = math.sin(rad / 2.0)
                            if abs(half_s) > 1e-6:
                                radius = abs(chord / (2.0 * half_s))
                                mx, my = (sx + ex) / 2.0, (sy + ey) / 2.0
                                # Perpendicular offset from chord midpoint to arc center
                                d_center = math.sqrt(max(0.0, radius * radius - (chord / 2.0) ** 2))
                                nx, ny = -dy / chord, dx / chord
                                sign = 1.0 if sweep_deg > 0 else -1.0
                                # If |sweep| > 180, center lies on opposite side of midpoint
                                if abs(sweep_deg) > 180.0:
                                    sign = -sign
                                acx = mx + sign * nx * d_center
                                acy = my + sign * ny * d_center
                                a0 = math.atan2(sy - acy, sx - acx)
                                steps = max(4, int(math.ceil(abs(sweep_deg) / 30.0)))
                                for st in range(1, steps):
                                    ang = a0 + rad * (st / steps)
                                    xs.append(acx + radius * math.cos(ang))
                                    ys.append(acy + radius * math.sin(ang))
                    last_pt = (ex, ey)
                    i += 4
                elif op in {"R"} and i + 4 < n:
                    rx = _safe_float(seq[i + 1])
                    ry = _safe_float(seq[i + 2])
                    rw = _safe_float(seq[i + 3])
                    rh = _safe_float(seq[i + 4])
                    xs.extend((rx, rx + rw))
                    ys.extend((ry, ry - rh))
                    step = 5
                    while i + step < n and step < 7 and isinstance(seq[i + step], (int, float)) and not isinstance(seq[i + step], bool):
                        step += 1
                    i += step
                elif op in {"CIRCLE", "C"} and i + 3 < n:
                    cx = _safe_float(seq[i + 1])
                    cy = _safe_float(seq[i + 2])
                    r = abs(_safe_float(seq[i + 3]))
                    xs.extend((cx - r, cx + r))
                    ys.extend((cy - r, cy + r))
                    i += 4
                else:
                    i += 1
            elif isinstance(item, (int, float)) and not isinstance(item, bool):
                nums.append(float(item))
                i += 1
            else:
                i += 1
        _flush_nums()

    _collect(path_obj)
    if not xs or not ys:
        return None
    return (min(xs), min(ys), max(xs), max(ys))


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
    if isinstance(hole, (int, float)) and not isinstance(hole, bool):
        return float(hole) > 0.0
    return False


def pad_hole_diameter_mm(pad_payload: dict[str, Any]) -> float:
    """Return positive drill diameter/span in mm for a PAD hole, or 0.0 when none."""
    hole = pad_payload.get("hole")
    if isinstance(hole, dict):
        best = 0.0
        for k in ("width", "height", "diameter", "holeDiameter"):
            v = _safe_float(hole.get(k), 0.0)
            if v > best:
                best = v
        return best * MIL_TO_MM
    if isinstance(hole, (int, float)) and not isinstance(hole, bool):
        return max(0.0, float(hole)) * MIL_TO_MM
    return 0.0


def _polygon_path_points_mil(path_obj: Any) -> list[tuple[float, float]] | None:
    """Approximate an EasyEDA Pro `FILL`/`POLY` path as a closed 2D polygon in mil."""
    if not isinstance(path_obj, list) or not path_obj:
        return None
    if isinstance(path_obj[0], str):
        op0 = path_obj[0].upper()
        if op0 == "R" and len(path_obj) >= 5:
            rx, ry = _safe_float(path_obj[1]), _safe_float(path_obj[2])
            rw, rh = _safe_float(path_obj[3]), _safe_float(path_obj[4])
            return [(rx, ry), (rx + rw, ry), (rx + rw, ry - rh), (rx, ry - rh)]
        if op0 in {"CIRCLE", "C"} and len(path_obj) >= 4:
            cx, cy, r = _safe_float(path_obj[1]), _safe_float(path_obj[2]), abs(_safe_float(path_obj[3]))
            if r <= 0.0:
                return None
            return [
                (cx + r * math.cos(2.0 * math.pi * k / 16.0), cy + r * math.sin(2.0 * math.pi * k / 16.0))
                for k in range(16)
            ]

    pts: list[tuple[float, float]] = []

    def _walk(seq: list[Any]) -> None:
        i = 0
        n = len(seq)
        nums: list[float] = []

        def _flush() -> None:
            for j in range(0, len(nums) - 1, 2):
                pts.append((nums[j], nums[j + 1]))
            nums.clear()

        while i < n:
            item = seq[i]
            if isinstance(item, list):
                _flush()
                _walk(item)
                i += 1
            elif isinstance(item, str):
                _flush()
                op = item.upper()
                if op == "ARC" and i + 3 < n:
                    sweep_deg = _safe_float(seq[i + 1])
                    ex, ey = _safe_float(seq[i + 2]), _safe_float(seq[i + 3])
                    if pts and abs(sweep_deg) > 1e-6:
                        sx, sy = pts[-1]
                        dx, dy = ex - sx, ey - sy
                        chord = math.hypot(dx, dy)
                        rad = math.radians(sweep_deg)
                        half_s = math.sin(rad / 2.0)
                        if chord > 1e-9 and abs(half_s) > 1e-6:
                            radius = abs(chord / (2.0 * half_s))
                            mx, my = (sx + ex) / 2.0, (sy + ey) / 2.0
                            d_c = math.sqrt(max(0.0, radius * radius - (chord / 2.0) ** 2))
                            nx, ny = -dy / chord, dx / chord
                            sign = 1.0 if sweep_deg > 0 else -1.0
                            if abs(sweep_deg) > 180.0:
                                sign = -sign
                            acx, acy = mx + sign * nx * d_c, my + sign * ny * d_c
                            a0 = math.atan2(sy - acy, sx - acx)
                            steps = max(4, int(math.ceil(abs(sweep_deg) / 30.0)))
                            for st in range(1, steps):
                                ang = a0 + rad * (st / steps)
                                pts.append((acx + radius * math.cos(ang), acy + radius * math.sin(ang)))
                    pts.append((ex, ey))
                    i += 4
                elif op == "R" and i + 4 < n:
                    rx, ry = _safe_float(seq[i + 1]), _safe_float(seq[i + 2])
                    rw, rh = _safe_float(seq[i + 3]), _safe_float(seq[i + 4])
                    pts.extend([(rx, ry), (rx + rw, ry), (rx + rw, ry - rh), (rx, ry - rh)])
                    step = 5
                    while i + step < n and step < 7 and isinstance(seq[i + step], (int, float)) and not isinstance(seq[i + step], bool):
                        step += 1
                    i += step
                elif op in {"CIRCLE", "C"} and i + 3 < n:
                    cx, cy, r = _safe_float(seq[i + 1]), _safe_float(seq[i + 2]), abs(_safe_float(seq[i + 3]))
                    if r > 0.0:
                        pts.extend(
                            (cx + r * math.cos(2.0 * math.pi * k / 16.0), cy + r * math.sin(2.0 * math.pi * k / 16.0))
                            for k in range(16)
                        )
                    i += 4
                else:
                    i += 1
            elif isinstance(item, (int, float)) and not isinstance(item, bool):
                nums.append(float(item))
                i += 1
            else:
                i += 1
        _flush()

    _walk(path_obj)
    if len(pts) >= 3:
        return pts
    bbox = _polygon_path_bbox_mil(path_obj)
    if bbox is not None and bbox[2] > bbox[0] and bbox[3] > bbox[1]:
        return [(bbox[0], bbox[1]), (bbox[2], bbox[1]), (bbox[2], bbox[3]), (bbox[0], bbox[3])]
    return None


def _clip_poly_to_oriented_rect_area_mil2(
    poly: list[tuple[float, float]],
    cx: float,
    cy: float,
    w_mil: float,
    h_mil: float,
    angle_deg: float,
) -> float:
    """Return clipped intersection area (in mil²) of `poly` inside an oriented rectangle."""
    if len(poly) < 3 or w_mil <= 0.0 or h_mil <= 0.0:
        return 0.0
    rad = math.radians(-angle_deg)
    cos_a, sin_a = math.cos(rad), math.sin(rad)
    pts = [((px - cx) * cos_a - (py - cy) * sin_a, (px - cx) * sin_a + (py - cy) * cos_a) for px, py in poly]
    hw, hh = w_mil / 2.0, h_mil / 2.0

    def _clip_edge(
        in_pts: list[tuple[float, float]],
        inside_fn: Callable[[tuple[float, float]], bool],
        intersect_fn: Callable[[tuple[float, float], tuple[float, float]], tuple[float, float]],
    ) -> list[tuple[float, float]]:
        if not in_pts:
            return []
        out: list[tuple[float, float]] = []
        s = in_pts[-1]
        s_in = inside_fn(s)
        for e in in_pts:
            e_in = inside_fn(e)
            if e_in:
                if not s_in:
                    out.append(intersect_fn(s, e))
                out.append(e)
            elif s_in:
                out.append(intersect_fn(s, e))
            s, s_in = e, e_in
        return out

    pts = _clip_edge(
        pts,
        lambda p: p[0] >= -hw,
        lambda a, b: (-hw, a[1] + (b[1] - a[1]) * (-hw - a[0]) / (b[0] - a[0])) if abs(b[0] - a[0]) > 1e-12 else (-hw, a[1]),
    )
    pts = _clip_edge(
        pts,
        lambda p: p[0] <= hw,
        lambda a, b: (hw, a[1] + (b[1] - a[1]) * (hw - a[0]) / (b[0] - a[0])) if abs(b[0] - a[0]) > 1e-12 else (hw, a[1]),
    )
    pts = _clip_edge(
        pts,
        lambda p: p[1] >= -hh,
        lambda a, b: (a[0] + (b[0] - a[0]) * (-hh - a[1]) / (b[1] - a[1]), -hh) if abs(b[1] - a[1]) > 1e-12 else (a[0], -hh),
    )
    pts = _clip_edge(
        pts,
        lambda p: p[1] <= hh,
        lambda a, b: (a[0] + (b[0] - a[0]) * (hh - a[1]) / (b[1] - a[1]), hh) if abs(b[1] - a[1]) > 1e-12 else (a[0], hh),
    )
    if len(pts) < 3:
        return 0.0
    acc = 0.0
    for i in range(len(pts)):
        x1, y1 = pts[i]
        x2, y2 = pts[(i + 1) % len(pts)]
        acc += x1 * y2 - x2 * y1
    return abs(acc) * 0.5


def pad_dimensions_mm(pad_payload: dict[str, Any]) -> tuple[float, float, str]:
    """Extract `(width_mm, height_mm, pad_type)` from an EasyEDA Pro PAD payload."""
    default_pad = pad_payload.get("defaultPad")
    if isinstance(default_pad, dict):
        ptype = str(default_pad.get("padType") or "").upper()
        if default_pad.get("width") is not None:
            w_mil = _safe_float(default_pad.get("width"))
        elif default_pad.get("diameter") is not None:
            w_mil = _safe_float(default_pad.get("diameter"))
        else:
            w_mil = 0.0

        if default_pad.get("height") is not None:
            h_mil = _safe_float(default_pad.get("height"))
        elif default_pad.get("diameter") is not None:
            h_mil = _safe_float(default_pad.get("diameter"))
        else:
            h_mil = w_mil

        if ptype == "POLYGON" and w_mil <= 0.0 and h_mil <= 0.0:
            pb = _polygon_path_bbox_mil(default_pad.get("path"))
            if pb is not None:
                w_mil = max(0.0, pb[2] - pb[0])
                h_mil = max(0.0, pb[3] - pb[1])
        return w_mil * MIL_TO_MM, h_mil * MIL_TO_MM, ptype

    w_mil = _safe_float(pad_payload.get("width"))
    h_mil = (
        _safe_float(pad_payload.get("height"))
        if pad_payload.get("height") is not None
        else w_mil
    )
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
    tombstone_wm: dict[tuple[str, str], tuple[int, int]] = field(default_factory=dict)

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
            if s.doc_type.upper() != target:
                continue
            key = s.uuid or str(s.doc_index)
            if key not in result:
                result[key] = s
            else:
                # Merge duplicate DOCHEAD UUID blocks by (record_type, record_id) ticket/seq + tombstones
                prev_sd = result[key]
                merged_tomb: dict[tuple[str, str], tuple[int, int]] = dict(prev_sd.tombstone_wm)
                for tk, wm in s.tombstone_wm.items():
                    prev_wm = merged_tomb.get(tk)
                    if prev_wm is None or wm >= prev_wm:
                        merged_tomb[tk] = wm

                merged_map: dict[tuple[str, str], WalRecord] = {}
                for r in list(prev_sd.records) + list(s.records):
                    rk = (r.record_type, r.record_id)
                    twm = merged_tomb.get(rk)
                    if twm is not None and (r.ticket, r.seq) <= twm:
                        continue
                    existing = merged_map.get(rk)
                    if existing is None or (r.ticket, r.seq) >= (existing.ticket, existing.seq):
                        merged_map[rk] = r
                combined = copy.copy(s)
                combined.max_ticket = max(prev_sd.max_ticket, s.max_ticket)
                combined.tombstone_wm = merged_tomb
                combined.records = sorted(merged_map.values(), key=lambda rec: rec.seq)
                result[key] = combined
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
    overlapping_paste_fill_count: int = 0
    overlapping_paste_fill_area_mm2: float = 0.0
    pad_angle: float = 0.0
    is_concentric_tht_pad: bool = False
    raw_payload: dict[str, Any] = field(default_factory=dict)


def _mark_concentric_tht_pads_and_infer_mount(pads: list[PlacedPad]) -> str:
    """Mark SMD-layer flange pads concentric with THT holes and classify mount type (`SMD` vs `THT`).

    - Pure THT / pogo pin (e.g. `TP_TCK` with concentric layer-1 flange + layer-12 hole at same pin):
      0 distinct non-hole SMD pads -> `"THT"`.
    - Hybrid reflow SMD connector (e.g. USB-C with 16 SMD signal pads + 4 THT shield legs):
      >=1 distinct non-hole SMD pads -> `"SMD"` (while hole/concentric pads still require 0 paste).
    - Large SMD thermal Exposed Pads (`>= 2.0 mm²`) containing small (`<= 0.50 mm`) embedded
      thermal via `PAD` primitives remain true SMD thermal pads (subject to `CAM-03` segmented paste).
    """
    hole_pads = [p for p in pads if p.layer_id == 12 or p.has_real_hole]
    if not hole_pads:
        return "SMD"

    for p in pads:
        if p.layer_id in (1, 2) and not p.has_real_hole:
            p_area = p.width_mm * p.height_mm
            for hp in hole_pads:
                hp_diam = pad_hole_diameter_mm(hp.raw_payload)
                if p_area >= 2.0 and 0.0 < hp_diam <= 0.50:
                    continue
                dist_mil = math.hypot(p.world_x_mil - hp.world_x_mil, p.world_y_mil - hp.world_y_mil)
                same_num_close = bool(p.pad_num and p.pad_num == hp.pad_num and dist_mil <= 45.0)
                if dist_mil <= 15.0 or same_num_close:
                    p.is_concentric_tht_pad = True
                    break

    distinct_smd_pads = [
        p
        for p in pads
        if p.layer_id in (1, 2) and not p.has_real_hole and not p.is_concentric_tht_pad
    ]
    return "SMD" if distinct_smd_pads else "THT"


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

    def input_validation_errors(self) -> list[str]:
        """Return blocking input errors when loaded from an empty folder or non-EDA file."""
        unknown_docs = [d for d in self.documents if d.doc_kind == "UNKNOWN"]
        if unknown_docs:
            return [
                f"Unrecognized or malformed non-EDA file '{d.source_file}' "
                f"(parsed_lines={d.parsed_lines}, malformed_lines={len(d.malformed_lines)})."
                for d in unknown_docs
            ]
        if (
            not self.documents
            and self.manifest_path is None
            and not (
                self.sch_components
                or self.sch_net_objects
                or self.sch_sheet_frames
                or self.pcb_components
                or self.placed_pads
                or self.pcb_nets
            )
        ):
            return [
                f"No EasyEDA Pro design documents (.esch2/.epcb2/.epan2/.epru) found in '{self.root_path}'."
            ]
        return []

    def authoritative_components(self) -> list[ComponentMeta]:
        """Return authoritative component list enriched with real PCB pad-hole mount types."""
        if not self.sch_components:
            return list(self.pcb_components)

        pcb_by_des = {c.designator: c for c in self.pcb_components if c.designator}
        pads_by_des: dict[str, list[PlacedPad]] = {}
        for pad in self.placed_pads:
            if pad.designator and not pad.is_free_pad:
                pads_by_des.setdefault(pad.designator, []).append(pad)

        enriched: list[ComponentMeta] = []
        seen_sch_des: set[str] = set()
        for comp in self.sch_components:
            eff_des = comp.designator
            if eff_des and eff_des not in pcb_by_des:
                m_mp = MULTIPART_DES_RE.match(eff_des)
                if m_mp and m_mp.group(1) in pcb_by_des:
                    eff_des = m_mp.group(1)
            if eff_des and eff_des in seen_sch_des:
                # Multi-unit symbol sharing one physical PCB package (e.g. U1A + U1B -> U1, or U1 part1 + part2)
                continue
            if eff_des:
                seen_sch_des.add(eff_des)
            pcb = pcb_by_des.get(eff_des)
            pads = pads_by_des.get(eff_des, [])
            mount = comp.mount_type
            pcb_is_dnp = pcb is not None and (not pcb.add_into_bom or pcb.mount_type == "DNP")
            if (
                not comp.add_into_bom
                or mount == "DNP"
                or pcb_is_dnp
                or is_dnp_component_attrs(comp.add_into_bom, comp.value, comp.attrs)
            ):
                mount = "DNP"
            elif pads:
                inferred = _mark_concentric_tht_pads_and_infer_mount(pads)
                if inferred == "THT":
                    mount = "THT"
                elif comp.mount_type != "THT":
                    mount = "SMD"
                else:
                    # Hybrid SMD+THT part whose schematic footprint name had "TH" token
                    mount = "SMD"
            elif pcb is not None and pcb.mount_type in {"THT", "SMD", "DNP"}:
                mount = pcb.mount_type

            merged_attrs = dict(pcb.attrs) if pcb is not None else {}
            merged_attrs.update(comp.attrs)
            enriched.append(
                ComponentMeta(
                    record_id=comp.record_id,
                    source_file=comp.source_file,
                    domain="PCB" if pcb is not None else comp.domain,
                    designator=eff_des,
                    value=comp.value,
                    supplier_part=comp.supplier_part or (pcb.supplier_part if pcb else ""),
                    manufacturer_part=comp.manufacturer_part or (pcb.manufacturer_part if pcb else ""),
                    footprint=pcb.footprint if (pcb and pcb.footprint) else comp.footprint,
                    footprint_uuid=pcb.footprint_uuid if (pcb and pcb.footprint_uuid) else comp.footprint_uuid,
                    device_name=comp.device_name or (pcb.device_name if pcb else ""),
                    device_uuid=comp.device_uuid or (pcb.device_uuid if pcb else ""),
                    symbol_uuid=comp.symbol_uuid,
                    symbol_doc_type=comp.symbol_doc_type,
                    add_into_bom=comp.add_into_bom and (pcb.add_into_bom if pcb is not None else True),
                    add_into_pcb=comp.add_into_pcb,
                    mount_type=mount,
                    x=pcb.x if (pcb and pcb.x is not None) else None,
                    y=pcb.y if (pcb and pcb.y is not None) else None,
                    angle=pcb.angle if pcb else comp.angle,
                    layer_id=pcb.layer_id if pcb else comp.layer_id,
                    attrs=merged_attrs,
                )
            )

        # Preserve PCB-only components (e.g. mechanical shields / PCB-only DNP parts)
        for pcomp in self.pcb_components:
            if pcomp.designator and pcomp.designator not in seen_sch_des:
                enriched.append(pcomp)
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
    - `HEADER||PAYLOAD|`, `HEADER||PAYLOAD|meta|`, and `HEADER||PAYLOAD`
    - Empty-payload deletion tombstones: `HEADER|||`, `HEADER|||meta|`, and `HEADER||`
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

    s = rest.lstrip()
    if not s or s.startswith("|"):
        return header, None
    if s == "null" or s.startswith("null|"):
        return header, None

    payload, end_idx = _JSON_DECODER.raw_decode(s)
    tail = s[end_idx:].strip()
    if tail and not tail.startswith("|"):
        raise ValueError(f"Unexpected trailing characters after WAL payload: {tail[:32]!r}")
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
    tombstone_wm_by_subdoc: list[dict[tuple[str, str], tuple[int, int]]] = []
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
            tombstone_wm_by_subdoc.append({})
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
        rec_type = str(header.get("type") or "").strip()
        if not rec_type:
            doc.malformed_lines.append((line_no, "Header missing 'type'"))
            continue

        raw_ticket = header.get("ticket", 0)
        try:
            ticket = int(raw_ticket if raw_ticket is not None else 0)
        except (TypeError, ValueError) as exc:
            doc.malformed_lines.append((line_no, f"Invalid non-integer ticket {raw_ticket!r}: {exc}"))
            continue

        doc.parsed_lines += 1
        seq += 1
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
            tombstone_wm_by_subdoc.append({})
            continue

        sd = _ensure_subdoc(line_no)
        sd.line_end = line_no
        if ticket > sd.max_ticket:
            sd.max_ticket = ticket

        active = active_by_subdoc[-1]
        tomb_wm = tombstone_wm_by_subdoc[-1]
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
            prev_wm = tomb_wm.get(key)
            if prev_wm is None or (ticket, seq) > prev_wm:
                tomb_wm[key] = (ticket, seq)
            prev = active.get(key)
            if prev is not None and (ticket, seq) >= (prev.ticket, prev.seq):
                del active[key]
            sd.tombstones_dropped += 1
            doc.tombstones_dropped += 1
            continue

        wm = tomb_wm.get(key)
        if wm is not None and (ticket, seq) <= wm:
            sd.superseded_records += 1
            doc.superseded_records += 1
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
        else:
            sd.superseded_records += 1
            doc.superseded_records += 1

    for sd, active, twm in zip(subdocs, active_by_subdoc, tombstone_wm_by_subdoc):
        sd.records = sorted(active.values(), key=lambda r: r.seq)
        sd.tombstone_wm = twm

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


def _expand_template_str(raw: str, lookup: Callable[[str], str], max_depth: int = 4) -> str:
    """Safely expand EasyEDA Pro `={AttrName}` expressions (including multi-token & chained)."""
    cur = (raw or "").strip()
    if "={" not in cur:
        return cur
    seen: set[str] = {cur}
    for _ in range(max_depth):
        if "={" not in cur:
            break

        def _repl(m: re.Match[str]) -> str:
            attr_key = m.group(1).strip()
            if not attr_key:
                return ""
            resolved = lookup(attr_key).strip()
            if resolved == m.group(0):
                return ""
            return resolved

        nxt = TEMPLATE_TOKEN_RE.sub(_repl, cur).strip()
        if nxt == cur or nxt in seen:
            cur = TEMPLATE_TOKEN_RE.sub("", nxt).strip()
            break
        seen.add(nxt)
        cur = nxt
    return cur


def _merge_child_attrs_non_clobber(base: dict[str, Any], child_attrs: dict[str, Any]) -> None:
    """Merge child `ATTR` overrides without letting empty/null overrides wipe populated base fields."""
    for k, v in child_attrs.items():
        if v not in (None, "") or k not in base:
            base[k] = v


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
    if is_dnp_component_attrs(add_into_bom, value, attrs):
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
            val = p.get("value")
            bucket = attrs_by_parent.setdefault(parent_id, {})
            if val not in (None, "") or key not in bucket:
                bucket[key] = val

    real_comps: list[ComponentMeta] = []
    net_objs: list[ComponentMeta] = []
    frames: list[ComponentMeta] = []

    for rec in main.by_type("COMPONENT"):
        p = rec.payload
        merged: dict[str, Any] = {}
        raw_attrs = p.get("attrs")
        if isinstance(raw_attrs, dict):
            merged.update(raw_attrs)
        if p.get("partId"):
            merged.setdefault("_partId", str(p.get("partId")))
        if rec.record_id in attrs_by_parent:
            _merge_child_attrs_non_clobber(merged, attrs_by_parent[rec.record_id])

        dev_uuid = (
            _extract_uuid_field(merged, "Device")
            or (str(p.get("device") or "").strip() if isinstance(p.get("device"), str) else "")
            or _extract_uuid_field(merged, "DeviceName")
        )
        dev_attrs: dict[str, Any] = {}
        if dev_uuid and dev_uuid in devices:
            raw_dev_attrs = devices[dev_uuid].meta().get("attributes")
            if isinstance(raw_dev_attrs, dict):
                dev_attrs = raw_dev_attrs

        sym_uuid = (
            _extract_uuid_field(merged, "Symbol")
            or _extract_uuid_field(dev_attrs, "Symbol")
            or _extract_uuid_field(merged, "SymbolName")
            or _extract_uuid_field(dev_attrs, "SymbolName")
        )
        fp_uuid = (
            _extract_uuid_field(merged, "Footprint")
            or (str(p.get("footprint") or "").strip() if isinstance(p.get("footprint"), str) else "")
            or _extract_uuid_field(dev_attrs, "Footprint")
            or _extract_uuid_field(merged, "FootprintName")
            or _extract_uuid_field(dev_attrs, "FootprintName")
        )

        sym_doc_type: int | None = None
        if sym_uuid and sym_uuid in symbols:
            dt_raw = symbols[sym_uuid].meta().get("docType")
            if dt_raw is not None:
                try:
                    sym_doc_type = int(dt_raw)
                except (TypeError, ValueError):
                    sym_doc_type = None

        def _get_str(*keys: str) -> str:
            val = _extract_attr_str(merged, *keys)
            if val:
                return val
            return _extract_attr_str(dev_attrs, *keys)

        designator = _get_str("Designator", "designator") or str(p.get("designator") or "")
        raw_val = _expand_template_str(_get_str("Value", "value"), lambda k: _get_str(k))
        if not raw_val:
            fallback_name = _expand_template_str(_get_str("Comment", "Name"), lambda k: _get_str(k))
            raw_val = fallback_name

        supplier_part = _get_str("Supplier Part", "LCSC Part", "LCSC", "supplierPart")
        mfg_part = _get_str("Manufacturer Part", "MPN", "manufacturerPart")
        footprint = _get_str("FootprintName", "Supplier Footprint", "Footprint", "footprint")
        if fp_uuid and fp_uuid in footprints:
            fp_title = str(footprints[fp_uuid].meta().get("title") or "").strip()
            if fp_title:
                footprint = fp_title
        device_name = _get_str("DeviceName", "Device", "deviceName")
        if dev_uuid and dev_uuid in devices:
            dev_title = str(devices[dev_uuid].meta().get("title") or "").strip()
            if dev_title and (not device_name or device_name == dev_uuid):
                device_name = dev_title

        is_net_obj = sym_doc_type in (18, 19) or (
            sym_doc_type is None and not designator and bool(merged.get("Global Net Name"))
        )
        is_frame = sym_doc_type == 20 or "Drawing-Symbol_" in device_name

        def _first_non_empty(*vals: Any) -> Any:
            for v in vals:
                if v is not None and str(v).strip() != "":
                    return v
            return None

        add_into_bom = _parse_bool(
            _first_non_empty(merged.get("Add into BOM"), dev_attrs.get("Add into BOM"), p.get("addIntoBom")),
            default=True,
        )
        add_into_pcb = _parse_bool(
            _first_non_empty(
                merged.get("Convert to PCB"),
                merged.get("Add into PCB"),
                dev_attrs.get("Convert to PCB"),
                dev_attrs.get("Add into PCB"),
                p.get("addIntoPcb"),
            ),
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
            angle=_safe_float(p.get("rotation"), 0.0),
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


def _extract_paste_fill_shapes(
    fp_sub: WalSubDocument,
) -> list[tuple[int, tuple[float, float, float, float] | None, list[tuple[float, float]] | None]]:
    """Extract `(layer_id, local_bbox_mil, local_polygon_pts_mil)` for paste FILL/POLY records."""
    shapes: list[tuple[int, tuple[float, float, float, float] | None, list[tuple[float, float]] | None]] = []
    for f in fp_sub.by_type("FILL") + fp_sub.by_type("POLY"):
        lid = f.payload.get("layerId")
        if lid in (7, 8):
            path_obj = f.payload.get("path")
            bbox = _polygon_path_bbox_mil(path_obj)
            pts = _polygon_path_points_mil(path_obj)
            shapes.append((int(lid), bbox, pts))
    return shapes


def _extract_pcb_entities(
    doc: WalDocument,
) -> tuple[list[ComponentMeta], list[PlacedPad], set[str]]:
    """Extract placed PCB components, instantiated pads (with PAD_NET), and active nets."""
    main = doc.main_subdoc
    if main is None:
        return [], [], set()

    footprints = doc.subdocs_by_type("FOOTPRINT")
    devices = doc.subdocs_by_type("DEVICE")

    attrs_by_parent: dict[str, dict[str, Any]] = {}
    for rec in main.by_type("ATTR"):
        p = rec.payload
        parent_id = str(p.get("parentId") or "")
        key = str(p.get("key") or p.get("name") or "")
        if parent_id and key:
            val = p.get("value")
            bucket = attrs_by_parent.setdefault(parent_id, {})
            if val not in (None, "") or key not in bucket:
                bucket[key] = val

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
            if (cid, pnum) not in pad_nets_by_num or net:
                pad_nets_by_num[(cid, pnum)] = net

    for rtype in ("LINE", "TRACK", "VIA", "POUR", "COPPER_AREA", "PAD"):
        for rec in main.by_type(rtype):
            n = str(rec.payload.get("netName") or rec.payload.get("net") or "").strip()
            if n:
                nets.add(n)

    fp_paste_fills = {
        fp_uuid: _extract_paste_fill_shapes(fp_sub) for fp_uuid, fp_sub in footprints.items()
    }

    pcb_comps: list[ComponentMeta] = []
    placed_pads: list[PlacedPad] = []

    for rec in main.by_type("COMPONENT"):
        p = rec.payload
        merged: dict[str, Any] = {}
        if isinstance(p.get("attrs"), dict):
            merged.update(p["attrs"])
        if rec.record_id in attrs_by_parent:
            _merge_child_attrs_non_clobber(merged, attrs_by_parent[rec.record_id])

        dev_uuid = (
            _extract_uuid_field(merged, "Device")
            or (str(p.get("device") or "").strip() if isinstance(p.get("device"), str) else "")
            or _extract_uuid_field(merged, "DeviceName")
        )
        dev_attrs: dict[str, Any] = {}
        if dev_uuid and dev_uuid in devices:
            raw_da = devices[dev_uuid].meta().get("attributes")
            if isinstance(raw_da, dict):
                dev_attrs = raw_da

        fp_uuid = (
            _extract_uuid_field(merged, "Footprint")
            or (str(p.get("footprint") or "").strip() if isinstance(p.get("footprint"), str) else "")
            or _extract_uuid_field(dev_attrs, "Footprint")
            or _extract_uuid_field(merged, "FootprintName")
            or _extract_uuid_field(dev_attrs, "FootprintName")
        )
        fp_sub = footprints.get(fp_uuid) if fp_uuid else None
        fp_title = str(fp_sub.meta().get("title") or "").strip() if fp_sub else ""

        def _get_pcb_str(*keys: str) -> str:
            v = _extract_attr_str(merged, *keys)
            if v:
                return v
            return _extract_attr_str(dev_attrs, *keys)

        designator = _get_pcb_str("Designator", "designator") or str(p.get("designator") or "")
        raw_val = _expand_template_str(_get_pcb_str("Value", "value"), lambda k: _get_pcb_str(k))
        if not raw_val:
            raw_val = _expand_template_str(_get_pcb_str("Comment", "Name"), lambda k: _get_pcb_str(k))
        value = raw_val
        supplier_part = _get_pcb_str("Supplier Part", "LCSC Part")
        mfg_part = _get_pcb_str("Manufacturer Part", "MPN")
        footprint = fp_title or _get_pcb_str("FootprintName", "Footprint")
        device_name = _get_pcb_str("DeviceName", "Device")
        raw_bom = next(
            (v for v in (merged.get("Add into BOM"), dev_attrs.get("Add into BOM"), p.get("addIntoBom")) if v is not None and str(v).strip() != ""),
            None,
        )
        add_into_bom = _parse_bool(raw_bom, default=True)

        cx = _safe_float(p.get("x"), 0.0)
        cy = _safe_float(p.get("y"), 0.0)
        angle = _safe_float(p.get("angle", p.get("rotation")), 0.0)
        comp_layer = int(_safe_float(p.get("layerId"), 1.0)) or 1

        comp_pads: list[PlacedPad] = []
        if fp_sub is not None:
            fills = fp_paste_fills.get(fp_uuid, [])
            fill_cnt = len(fills)
            for pad_rec in fp_sub.by_type("PAD"):
                pp = pad_rec.payload
                w_mm, h_mm, ptype = pad_dimensions_mm(pp)
                has_hole = pad_has_real_hole(pp)
                raw_lid = int(_safe_float(pp.get("layerId"), 1.0)) or 1
                pad_angle = _safe_float(pp.get("padAngle", pp.get("rotation")), 0.0)

                raw_top_exp = pp.get("topPasteExpansion", pp.get("pasteMaskExpansion"))
                raw_bot_exp = pp.get("bottomPasteExpansion")
                top_f = float(raw_top_exp) if isinstance(raw_top_exp, (int, float)) else None
                bot_f = float(raw_bot_exp) if isinstance(raw_bot_exp, (int, float)) else None

                if comp_layer == 2 and raw_lid in (1, 2):
                    eff_lid = 2 if raw_lid == 1 else 1
                    # Top-authored footprint pad flipped onto Bottom uses its topPasteExpansion on Bottom paste!
                    top_f, bot_f = bot_f, top_f
                else:
                    eff_lid = raw_lid

                lcx = _safe_float(pp.get("centerX"), 0.0)
                lcy = _safe_float(pp.get("centerY"), 0.0)
                wx, wy = _transform_local_pad(cx, cy, angle, comp_layer, lcx, lcy)

                # Count paste FILLs overlapping THIS specific pad (and exact clipped area) in footprint-local space
                target_paste_lid = 7 if raw_lid == 1 else (8 if raw_lid == 2 else None)
                w_mil = w_mm / MIL_TO_MM
                h_mil = h_mm / MIL_TO_MM
                ov_cnt = 0
                ov_area_mm2 = 0.0
                for flid, fbbox, fpts in fills:
                    if target_paste_lid is not None and flid != target_paste_lid:
                        continue
                    if fpts is not None and w_mil > 0.0 and h_mil > 0.0:
                        clipped_mil2 = _clip_poly_to_oriented_rect_area_mil2(
                            fpts, lcx, lcy, w_mil, h_mil, pad_angle
                        )
                        if clipped_mil2 > 1e-4:
                            ov_cnt += 1
                            ov_area_mm2 += clipped_mil2 * (MIL_TO_MM * MIL_TO_MM)
                    elif fbbox is None:
                        ov_cnt += 1

                pnum = str(pp.get("num") or "")
                k_exact = (rec.record_id, pnum, pad_rec.record_id)
                k_num = (rec.record_id, pnum)
                if k_exact in pad_nets:
                    net = pad_nets[k_exact]
                elif k_num in pad_nets_by_num:
                    net = pad_nets_by_num[k_num]
                else:
                    net = str(pp.get("netName") or "")

                cpad = PlacedPad(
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
                    top_paste_expansion=top_f,
                    bottom_paste_expansion=bot_f,
                    is_free_pad=False,
                    footprint_paste_fill_count=fill_cnt,
                    overlapping_paste_fill_count=ov_cnt,
                    overlapping_paste_fill_area_mm2=ov_area_mm2,
                    pad_angle=pad_angle,
                    raw_payload=pp,
                )
                comp_pads.append(cpad)

        inferred_pad_mount = _mark_concentric_tht_pads_and_infer_mount(comp_pads) if comp_pads else None
        placed_pads.extend(comp_pads)

        if is_dnp_component_attrs(add_into_bom, value, merged) or is_dnp_component_attrs(
            add_into_bom, value, dev_attrs
        ):
            mount_type = "DNP"
        elif inferred_pad_mount is not None:
            mount_type = inferred_pad_mount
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
                layer_id=int(_safe_float(pp.get("layerId"), 1.0)) or 1,
                world_x_mil=_safe_float(pp.get("centerX"), 0.0),
                world_y_mil=_safe_float(pp.get("centerY"), 0.0),
                width_mm=w_mm,
                height_mm=h_mm,
                pad_type=ptype,
                has_real_hole=pad_has_real_hole(pp),
                top_paste_expansion=float(top_exp) if isinstance(top_exp, (int, float)) else None,
                bottom_paste_expansion=float(bot_exp) if isinstance(bot_exp, (int, float)) else None,
                is_free_pad=True,
                footprint_paste_fill_count=0,
                overlapping_paste_fill_count=0,
                pad_angle=_safe_float(pp.get("padAngle", pp.get("rotation")), 0.0),
                raw_payload=pp,
            )
        )

    return pcb_comps, placed_pads, nets


def _is_ignored_path(rel_parts: tuple[str, ...]) -> bool:
    for part in rel_parts[:-1]:
        low = part.lower()
        if (
            low in IGNORED_DIR_EXACT
            or low.startswith(("backup_", "backups_"))
            or low.endswith(("_backup", "_backups"))
        ):
            return True
    return False


def _discover_project_doc_files(root_dir: Path) -> list[Path]:
    """Discover active `.esch2`/`.epcb2`/`.epan2` files inside a project directory."""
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
