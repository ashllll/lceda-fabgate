"""Gate 4A: CAM-level strict DFM scanner & EasyEDA Pro 4.1.140 engine pitfall gate.

Dual-source deterministic verification:
1. PCB WAL source checks (`.epcb2` multi-`DOCHEAD` folded records & instantiated `placed_pads`):
   - `CAM-02`: THT / pogo / DNP pads on SMD layers missing `-3937.008 mil` paste closure
     sentinel, OR DNP/THT footprints containing explicit `layerId in (7, 8)` paste `FILL`s.
   - `CAM-03`: Large EP (`>= 2.0 mm²` on `U*`/`Q*`) or HotRod QFN slender power bar
     unsegmented (passes cleanly when pad paste is closed via `-3937.008 mil` and
     `footprint_paste_fill_count >= 2` custom `layerId=7/8` windows exist).
   - `CAM-04`: 4.1.140 `RULE["RULE","COPPER","copperRegion"]` `track` `"NON_CONNECT"`
     0.20 mm moat trap, duplicate `POUR.order` on the same layer, or local power pour
     `order >= max(same-layer GND pour order)` (plus legacy `POUR.trackConnectMode` check).
   - `CAM-06`: Bottom silkscreen (`layerId == 4`) `STRING` or visible `ATTR` with
     `mirror == True` (double-mirror inverted Gerber text).
   - `CAM-07`: Zero-dimension `padType == "NONE"` free zombie mounting pads.
   - `CAM-08`: Asymmetric structural `LAYER_PHYS` dielectric/copper stackup thicknesses.
2. RS-274X Gerber (dir or `.zip`) & Excellon drill (`.DRL`) geometric checks:
   - Supports `%FS[LT][AI]X..Y..*%`, `%AMRoundRect` & primitive `C/R/O/P` apertures,
     `D03` flashes, `G36/G37` region polygons, `D01` (`G01/G02/G03`) draws, `%LPD/%LPC`
     polarity, Excellon `METRIC/INCH` `LZ/TZ` + `G85` slots + file-role split (`Via`/`PTH`/`NPTH`).
   - Bidirectional `.GTP/.GBP` gate:
     * `CAM-02-MISSING-PASTE`: Populated electrical SMD pads with `0.000 mm²` paste overlap.
     * `CAM-02`: THT drills OR DNP SMD pads with `> 0.000 mm²` paste overlap.
   - `CAM-05`: Via drills (`Via.DRL`) falling inside `.GTS`/`.GBS` solder mask openings.
   - `CAM-07-NPTH`: Pure M3/mounting `NPTH` holes (`>= 2.0 mm`) with copper encroachment
     inside `R_hole + 0.22 mm`.
   - `CAM-08-SLOT`: Internal `.GKO` thermal/creepage slots narrower than `1.00 mm`.
"""

from __future__ import annotations

import json
import math
import re
import zipfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import Deviation, Finding, GateResult
from .wal_parser import (
    MIL_TO_MM,
    ComponentMeta,
    PlacedPad,
    ProjectSnapshot,
    WalDocument,
    is_copper_layer,
    pad_dimensions_mm,
    pad_has_real_hole,
)

PASTE_DISABLE_SENTINEL_MIL = -3937.008
POWER_NET_HINTS = ("VIN", "VBUS", "VCC", "VDD", "GND", "PGND", "SW", "VOUT", "5V", "12V", "3V3", "VBAT")
SW_NET_RE = re.compile(r"(?:^|_)(?:SW\d*|LX\d*|PH\d*)(?:$|_)", re.IGNORECASE)


def _effective_pad_size_mm(pad: PlacedPad, pcomp: ComponentMeta | None) -> tuple[float, float]:
    rot90 = pcomp is not None and (int(round(pcomp.angle)) % 180 == 90)
    return (pad.height_mm, pad.width_mm) if rot90 else (pad.width_mm, pad.height_mm)


def _segment_intersects_box(
    sx: float,
    sy: float,
    ex: float,
    ey: float,
    bx1: float,
    by1: float,
    bx2: float,
    by2: float,
) -> bool:
    """Liang-Barsky 2D segment-vs-AABB intersection check."""
    dx = ex - sx
    dy = ey - sy
    p = (-dx, dx, -dy, dy)
    q = (sx - bx1, bx2 - sx, sy - by1, by2 - sy)
    u1, u2 = 0.0, 1.0
    for pi, qi in zip(p, q):
        if abs(pi) < 1e-9:
            if qi < 0.0:
                return False
        else:
            t = qi / pi
            if pi < 0.0:
                if t > u2:
                    return False
                if t > u1:
                    u1 = t
            else:
                if t < u1:
                    return False
                if t < u2:
                    u2 = t
    return u1 <= u2


@dataclass(frozen=True)
class GerberShape:
    """Axis-aligned + polygon geometry primitive extracted from an RS-274X layer."""

    kind: str  # "FLASH_C" | "FLASH_R" | "REGION" | "LOOP"
    x1: float
    y1: float
    x2: float
    y2: float
    cx: float
    cy: float
    area_mm2: float
    layer_file: str
    dark: bool = True

    @property
    def width_mm(self) -> float:
        return max(0.0, self.x2 - self.x1)

    @property
    def height_mm(self) -> float:
        return max(0.0, self.y2 - self.y1)

    def overlaps_box(self, bx1: float, by1: float, bx2: float, by2: float) -> bool:
        return not (self.x2 < bx1 or bx2 < self.x1 or self.y2 < by1 or by2 < self.y1)

    def contains_point(self, px: float, py: float, margin_mm: float = 0.0) -> bool:
        if self.kind == "FLASH_C":
            r = max(self.width_mm, self.height_mm) / 2.0
            return math.hypot(px - self.cx, py - self.cy) <= (r + margin_mm)
        return (self.x1 - margin_mm) <= px <= (self.x2 + margin_mm) and (
            self.y1 - margin_mm
        ) <= py <= (self.y2 + margin_mm)


@dataclass(frozen=True)
class GerberAperture:
    code: str
    shape: str  # "C" | "R"
    w_mm: float
    h_mm: float

    @property
    def area_mm2(self) -> float:
        if self.shape == "C":
            r = self.w_mm / 2.0
            return math.pi * r * r
        return self.w_mm * self.h_mm


@dataclass(frozen=True)
class DrillHit:
    x_mm: float
    y_mm: float
    diameter_mm: float
    role: str  # "VIA" | "PTH" | "NPTH"
    source_file: str
    x2_mm: float | None = None
    y2_mm: float | None = None


def _scale_gerber_coord(raw: str, int_digits: int, dec_digits: int, trailing_omitted: bool, unit_scale: float) -> float:
    s = raw.strip()
    sign = -1.0 if s.startswith("-") else 1.0
    if s.startswith(("+", "-")):
        s = s[1:]
    if not s:
        return 0.0
    if "." in s:
        return sign * float(s) * unit_scale
    if trailing_omitted:
        total = int_digits + dec_digits
        s = s.ljust(total, "0")
    return sign * (int(s) / float(10**dec_digits)) * unit_scale


def parse_gerber_shapes(text: str, layer_file: str) -> tuple[list[GerberShape], list[GerberShape]]:
    """Parse RS-274X flashes, RoundRect macros, G36/G37 regions, and closed D01 loops.

    Returns `(filled_shapes, stroke_loops)` where `stroke_loops` captures `.GKO` outlines/slots.
    """
    unit_scale = 25.4 if "%MOIN*%" in text else 1.0
    x_int, x_dec, y_int, y_dec = 4, 4, 4, 4
    trailing = False

    fs_m = re.search(r"%FS([LT])([AI])X(\d)(\d)Y(\d)(\d)\*%", text)
    if fs_m:
        trailing = fs_m.group(1) == "T"
        x_int, x_dec = int(fs_m.group(3)), int(fs_m.group(4))
        y_int, y_dec = int(fs_m.group(5)), int(fs_m.group(6))

    apertures: dict[str, GerberAperture] = {}
    for m in re.finditer(r"%ADD(\d+)([A-Za-z0-9_]+),([^*]+)\*%", text):
        code = f"D{m.group(1)}"
        atype = m.group(2)
        params_raw = m.group(3)
        parts = [float(x) for x in re.split(r"[Xx]", params_raw) if x.strip()]
        if not parts:
            continue
        if atype == "C":
            d = parts[0] * unit_scale
            apertures[code] = GerberAperture(code=code, shape="C", w_mm=d, h_mm=d)
        elif atype in ("R", "O"):
            w = parts[0] * unit_scale
            h = (parts[1] if len(parts) >= 2 else parts[0]) * unit_scale
            apertures[code] = GerberAperture(code=code, shape="R", w_mm=w, h_mm=h)
        elif atype == "P":
            d = parts[0] * unit_scale
            apertures[code] = GerberAperture(code=code, shape="C", w_mm=d, h_mm=d)
        elif "roundrect" in atype.lower() and len(parts) >= 5:
            # EasyEDA Pro %AMRoundRect: $1=corner_diameter, ($2,$3) & ($4,$5) & (-$2,-$3) & (-$4,-$5)
            cd = abs(parts[0]) * unit_scale
            xs = [parts[1] * unit_scale, parts[3] * unit_scale, -parts[1] * unit_scale, -parts[3] * unit_scale]
            ys = [parts[2] * unit_scale, parts[4] * unit_scale, -parts[2] * unit_scale, -parts[4] * unit_scale]
            w = (max(xs) - min(xs)) + cd
            h = (max(ys) - min(ys)) + cd
            apertures[code] = GerberAperture(code=code, shape="R", w_mm=w, h_mm=h)
        else:
            d = abs(parts[0]) * unit_scale
            apertures[code] = GerberAperture(code=code, shape="R", w_mm=max(d, 0.1), h_mm=max(d, 0.1))

    # Tokenize preserving %LPD*% / %LPC*% polarity markers while dropping other %...% blocks
    def _polar_repl(match: re.Match[str]) -> str:
        blk = match.group(0).upper()
        if blk.startswith("%LPC"):
            return " __POL_CLEAR__* "
        if blk.startswith("%LPD"):
            return " __POL_DARK__* "
        return ""

    body = re.sub(r"%[^%]*%", _polar_repl, text)
    shapes: list[GerberShape] = []
    loops: list[GerberShape] = []

    cur_ap: GerberAperture | None = None
    cur_x = 0.0
    cur_y = 0.0
    cur_op = "01"
    in_region = False
    dark = True
    region_pts: list[tuple[float, float]] = []
    stroke_pts: list[tuple[float, float]] = []

    def _flush_loop(pts: list[tuple[float, float]], target: list[GerberShape], kind: str) -> None:
        if len(pts) < 3:
            return
        xs = [p[0] for p in pts]
        ys = [p[1] for p in pts]
        x1, x2 = min(xs), max(xs)
        y1, y2 = min(ys), max(ys)
        area = max(0.0, (x2 - x1) * (y2 - y1))
        if area > 1e-6:
            target.append(
                GerberShape(
                    kind=kind,
                    x1=x1,
                    y1=y1,
                    x2=x2,
                    y2=y2,
                    cx=(x1 + x2) / 2.0,
                    cy=(y1 + y2) / 2.0,
                    area_mm2=area,
                    layer_file=layer_file,
                    dark=dark,
                )
            )

    coord_re = re.compile(
        r"^(?:G0?[123])?(?:X([+-]?\d+(?:\.\d+)?))?(?:Y([+-]?\d+(?:\.\d+)?))?(?:I[+-]?\d+(?:\.\d+)?)?(?:J[+-]?\d+(?:\.\d+)?)?(?:D0?([123]))?$"
    )

    for raw_stmt in body.replace("\r", "").replace("\n", "").split("*"):
        stmt = raw_stmt.strip()
        if not stmt or stmt.startswith("G04"):
            continue
        if stmt == "__POL_CLEAR__":
            dark = False
            continue
        if stmt == "__POL_DARK__":
            dark = True
            continue
        if stmt == "G36":
            in_region = True
            region_pts = []
            continue
        if stmt == "G37":
            _flush_loop(region_pts, shapes, "REGION")
            in_region = False
            region_pts = []
            continue
        if stmt in ("G74", "G75", "G90", "G91", "M02", "M00"):
            if stmt in ("M02", "M00") and stroke_pts:
                _flush_loop(stroke_pts, loops, "LOOP")
                stroke_pts = []
            continue

        ap_m = re.match(r"^(?:G54)?(D\d{2,})$", stmt)
        if ap_m:
            if stroke_pts:
                _flush_loop(stroke_pts, loops, "LOOP")
                stroke_pts = []
            cur_ap = apertures.get(ap_m.group(1))
            continue

        if stmt in ("G01", "G02", "G03", "G1", "G2", "G3"):
            continue

        cm = coord_re.match(stmt)
        if cm and any(g is not None for g in cm.groups()):
            if cm.group(1) is not None:
                cur_x = _scale_gerber_coord(cm.group(1), x_int, x_dec, trailing, unit_scale)
            if cm.group(2) is not None:
                cur_y = _scale_gerber_coord(cm.group(2), y_int, y_dec, trailing, unit_scale)
            if cm.group(3) is not None:
                cur_op = cm.group(3).zfill(2)

            if in_region:
                if cur_op == "02":
                    if len(region_pts) >= 3:
                        _flush_loop(region_pts, shapes, "REGION")
                    region_pts = [(cur_x, cur_y)]
                elif cur_op == "01":
                    region_pts.append((cur_x, cur_y))
            else:
                if cur_op == "03" and cur_ap is not None:
                    hw = cur_ap.w_mm / 2.0
                    hh = cur_ap.h_mm / 2.0
                    shapes.append(
                        GerberShape(
                            kind="FLASH_C" if cur_ap.shape == "C" else "FLASH_R",
                            x1=cur_x - hw,
                            y1=cur_y - hh,
                            x2=cur_x + hw,
                            y2=cur_y + hh,
                            cx=cur_x,
                            cy=cur_y,
                            area_mm2=cur_ap.area_mm2,
                            layer_file=layer_file,
                            dark=dark,
                        )
                    )
                elif cur_op == "02":
                    if len(stroke_pts) >= 3:
                        _flush_loop(stroke_pts, loops, "LOOP")
                    stroke_pts = [(cur_x, cur_y)]
                elif cur_op == "01":
                    if not stroke_pts:
                        stroke_pts = [(cur_x, cur_y)]
                    else:
                        stroke_pts.append((cur_x, cur_y))
                    if cur_ap is not None and dark:
                        r = max(cur_ap.w_mm, cur_ap.h_mm) / 2.0
                        shapes.append(
                            GerberShape(
                                kind="FLASH_C",
                                x1=cur_x - r,
                                y1=cur_y - r,
                                x2=cur_x + r,
                                y2=cur_y + r,
                                cx=cur_x,
                                cy=cur_y,
                                area_mm2=cur_ap.area_mm2,
                                layer_file=layer_file,
                                dark=True,
                            )
                        )

    if stroke_pts:
        _flush_loop(stroke_pts, loops, "LOOP")
    return [s for s in shapes if s.dark], loops


def parse_excellon_drills_text(text: str, filename: str) -> list[DrillHit]:
    """Parse Excellon drill stream supporting METRIC/INCH, LZ/TZ, FILE_FORMAT, modal X/Y & G85 slots."""
    name_u = filename.upper()
    if "NPTH" in name_u or ";TYPE=NON_PLATED" in text.upper():
        role = "NPTH"
    elif "VIA" in name_u:
        role = "VIA"
    else:
        role = "PTH"

    unit_scale = 1.0
    int_digits, dec_digits = 3, 3
    trailing_zeros = False
    tools: dict[str, float] = {}
    hits: list[DrillHit] = []
    cur_tool: str | None = None
    cur_x = 0.0
    cur_y = 0.0

    def _parse_coord(raw: str) -> float:
        s = raw.strip()
        sign = -1.0 if s.startswith("-") else 1.0
        if s.startswith(("+", "-")):
            s = s[1:]
        if "." in s:
            return sign * float(s) * unit_scale
        if trailing_zeros:
            s = s.ljust(int_digits + dec_digits, "0")
        return sign * (int(s) / float(10**dec_digits)) * unit_scale

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(";"):
            ff = re.search(r"FILE_FORMAT\s*=\s*(\d+)\s*:\s*(\d+)", line, re.IGNORECASE)
            if ff:
                int_digits, dec_digits = int(ff.group(1)), int(ff.group(2))
            continue

        u_m = re.match(r"^(METRIC|INCH)(?:,(LZ|TZ))?(?:,(0+)\.(0+))?", line, re.IGNORECASE)
        if u_m:
            unit_scale = 25.4 if u_m.group(1).upper() == "INCH" else 1.0
            if not u_m.group(3):
                int_digits, dec_digits = (2, 4) if unit_scale == 25.4 else (3, 3)
            else:
                int_digits, dec_digits = len(u_m.group(3)), len(u_m.group(4))
            if u_m.group(2):
                # In Excellon, TZ means trailing zeros KEPT (leading omitted), LZ means leading KEPT (trailing omitted) in some dialects,
                # whereas EasyEDA Pro writes explicit decimal points on coordinates; handle explicit `0000.00000` cleanly.
                trailing_zeros = False
            continue

        tdef = re.match(r"^(T\d+)C([0-9.]+)", line)
        if tdef:
            tools[tdef.group(1)] = float(tdef.group(2)) * unit_scale
            continue
        tsel = re.match(r"^(T\d+)$", line)
        if tsel and tsel.group(1) in tools:
            cur_tool = tsel.group(1)
            continue

        # G85 slot: X1Y1G85X2Y2
        slot_m = re.match(
            r"^X([+-]?[0-9.]+)Y([+-]?[0-9.]+)G85X([+-]?[0-9.]+)Y([+-]?[0-9.]+)$",
            line,
            re.IGNORECASE,
        )
        if slot_m and cur_tool is not None:
            x1, y1 = _parse_coord(slot_m.group(1)), _parse_coord(slot_m.group(2))
            x2, y2 = _parse_coord(slot_m.group(3)), _parse_coord(slot_m.group(4))
            cur_x, cur_y = x2, y2
            hits.append(
                DrillHit(
                    x_mm=x1,
                    y_mm=y1,
                    x2_mm=x2,
                    y2_mm=y2,
                    diameter_mm=tools[cur_tool],
                    role=role,
                    source_file=filename,
                )
            )
            continue

        xy = re.match(r"^(?:X([+-]?[0-9.]+))?(?:Y([+-]?[0-9.]+))?$", line)
        if xy and (xy.group(1) is not None or xy.group(2) is not None) and cur_tool is not None:
            if xy.group(1) is not None:
                cur_x = _parse_coord(xy.group(1))
            if xy.group(2) is not None:
                cur_y = _parse_coord(xy.group(2))
            hits.append(
                DrillHit(
                    x_mm=cur_x,
                    y_mm=cur_y,
                    diameter_mm=tools[cur_tool],
                    role=role,
                    source_file=filename,
                )
            )
    return hits


def _is_paste_disabled(expansion_mil: Any) -> bool:
    if expansion_mil is None:
        return False
    try:
        return float(expansion_mil) <= (PASTE_DISABLE_SENTINEL_MIL + 1.0)
    except (TypeError, ValueError):
        return False


def _audit_pcb_snapshot(
    snapshot: ProjectSnapshot,
) -> tuple[list[Finding], list[Finding], dict[str, int]]:
    findings: list[Finding] = []
    observations: list[Finding] = []
    counts = {
        "zombie_pads": 0,
        "paste_violations": 0,
        "ep_hotrod_violations": 0,
        "pour_connect_violations": 0,
        "bottom_silk_mirror_violations": 0,
        "stackup_asymmetry_violations": 0,
        "via_in_pad_violations": 0,
    }

    comp_by_des = {c.designator: c for c in snapshot.authoritative_components() if c.designator}
    pcb_comp_by_des = {c.designator: c for c in snapshot.pcb_components if c.designator}
    pads_by_des: dict[str, list[PlacedPad]] = defaultdict(list)
    for pad in snapshot.placed_pads:
        if pad.designator and not pad.is_free_pad:
            pads_by_des[pad.designator].append(pad)

    # 1. Audit instantiated + free pads across the board
    reported_dnp_fill_des: set[str] = set()
    for pad in snapshot.placed_pads:
        p = pad.raw_payload
        des = pad.designator
        net = pad.net_name or None
        comp = comp_by_des.get(des)

        # CAM-07: Free zero-dimension padType="NONE" zombie pad
        if pad.pad_type == "NONE" and pad.width_mm <= 0.001 and pad.height_mm <= 0.001:
            counts["zombie_pads"] += 1
            findings.append(
                Finding(
                    rule_id="CAM-07",
                    severity="P0",
                    category="zombie_pad",
                    message=(
                        f"Zero-dimension zombie pad ({pad.record_id}) with padType='NONE' "
                        f"at ({pad.world_x_mil:.1f}, {pad.world_y_mil:.1f}) mil."
                    ),
                    location=pad.source_file,
                    designator=des or None,
                    net=net,
                    evidence={"record_id": pad.record_id, "padType": pad.pad_type},
                    autofix_supported=True,
                )
            )
            continue

        is_dnp_comp = (comp is not None and (not comp.add_into_bom or comp.mount_type == "DNP")) or bool(
            p.get("isDnp")
        )
        is_tht_comp = (comp is not None and comp.mount_type == "THT") or pad.has_real_hole or bool(
            p.get("isPogo")
        )

        # CAM-02A: DNP/THT component whose embedded footprint contains hardcoded layerId=7/8 paste FILLs
        if (is_dnp_comp or is_tht_comp) and pad.footprint_paste_fill_count > 0 and des not in reported_dnp_fill_des:
            reported_dnp_fill_des.add(des)
            counts["paste_violations"] += 1
            findings.append(
                Finding(
                    rule_id="CAM-02",
                    severity="P0",
                    category="paste_fill_leak",
                    message=(
                        f"THT/DNP component {des} ({pad.footprint_title}) has "
                        f"{pad.footprint_paste_fill_count} hardcoded layerId=7/8 paste FILL polygon(s) in footprint."
                    ),
                    location=pad.source_file,
                    designator=des or None,
                    net=net,
                    evidence={
                        "footprint_uuid": pad.footprint_uuid,
                        "footprint_paste_fill_count": pad.footprint_paste_fill_count,
                    },
                    autofix_supported=True,
                )
            )

        # CAM-02B: SMD-layer pad (layerId in 1, 2) belonging to a THT/pogo/DNP component without -3937.008 closure
        if pad.layer_id in (1, 2) and (is_dnp_comp or is_tht_comp):
            exp = pad.top_paste_expansion if pad.layer_id == 1 else pad.bottom_paste_expansion
            paste_open = (p.get("pasteMaskEnabled") is True) or (not _is_paste_disabled(exp))
            if paste_open:
                counts["paste_violations"] += 1
                findings.append(
                    Finding(
                        rule_id="CAM-02",
                        severity="P0",
                        category="paste_aperture",
                        message=(
                            f"THT/Pogo/DNP SMD-layer pad {des or pad.record_id} (pad #{pad.pad_num or '?'}) "
                            "has solder paste open instead of -3937.008 mil closure sentinel."
                        ),
                        location=pad.source_file,
                        designator=des or None,
                        net=net,
                        evidence={
                            "record_id": pad.record_id,
                            "footprint_uuid": pad.footprint_uuid,
                            "topPasteExpansion": pad.top_paste_expansion,
                            "bottomPasteExpansion": pad.bottom_paste_expansion,
                        },
                        autofix_supported=True,
                    )
                )

        # CAM-03: Large EP (>=2.0 mm²) or HotRod slender power bar on U* / Q*
        if (
            pad.layer_id in (1, 2)
            and not is_dnp_comp
            and not is_tht_comp
            and pad.width_mm > 0
            and pad.height_mm > 0
            and des.upper().startswith(("U", "IC", "Q"))
        ):
            area = pad.width_mm * pad.height_mm
            long_side = max(pad.width_mm, pad.height_mm)
            short_side = min(pad.width_mm, pad.height_mm)
            aspect = long_side / short_side if short_side > 0 else 0.0
            exp = pad.top_paste_expansion if pad.layer_id == 1 else pad.bottom_paste_expansion

            # Authentic EasyEDA Pro segmentation: pad paste closed (-3937.008) + >=2 custom layerId=7/8 FILL windows
            segmented_by_fills = _is_paste_disabled(exp) and pad.footprint_paste_fill_count >= 2
            segmented_flag = bool(p.get("pasteSegmented", False)) or segmented_by_fills
            paste_ratio = 0.0 if (_is_paste_disabled(exp) and pad.footprint_paste_fill_count == 0) else float(
                p.get("pasteCoverageRatio", 1.0)
            )

            is_large_ep = area >= 2.0 and not segmented_flag and paste_ratio > 0.80
            is_hotrod_bar = (
                des.upper().startswith("U")
                and long_side >= 2.5
                and 0.15 <= short_side <= 0.65
                and aspect >= 5.5
                and not segmented_flag
                and paste_ratio > 0.90
            )
            if is_large_ep or is_hotrod_bar:
                counts["ep_hotrod_violations"] += 1
                kind = "HotRod slender power bar" if is_hotrod_bar else "Large thermal EP"
                findings.append(
                    Finding(
                        rule_id="CAM-03",
                        severity="P0",
                        category="paste_segmentation",
                        message=(
                            f"{kind} on {des}.{pad.pad_num} ({pad.width_mm:.2f}x{pad.height_mm:.2f} mm, "
                            f"area={area:.2f} mm²) lacks segmented layerId=7/8 paste windows."
                        ),
                        location=pad.source_file,
                        designator=des or None,
                        net=net,
                        evidence={
                            "record_id": pad.record_id,
                            "w_mm": round(pad.width_mm, 3),
                            "h_mm": round(pad.height_mm, 3),
                            "area_mm2": round(area, 3),
                        },
                    )
                )

    # 2. Per-PCB document checks: RULE copperRegion, POUR.order, L4 mirror, LAYER_PHYS symmetry
    for doc in snapshot.pcb_documents():
        # 2a. CAM-04: 4.1.140 RULE["RULE","COPPER","copperRegion"] track NON_CONNECT moat check
        for rule_rec in doc.by_type("RULE"):
            if "copperRegion" not in rule_rec.record_id:
                continue
            rctx = (rule_rec.payload.get("ruleContext") or {})
            track_cfg = rctx.get("track") or {}
            if track_cfg.get("isOpen", True):
                for entry in track_cfg.get("content") or []:
                    if isinstance(entry, dict) and str(entry.get("connType", "")).upper() == "NON_CONNECT":
                        counts["pour_connect_violations"] += 1
                        findings.append(
                            Finding(
                                rule_id="CAM-04",
                                severity="P0",
                                category="copper_pour_rule",
                                message=(
                                    f"RULE copperRegion on layer {entry.get('layerId')} sets track connType='NON_CONNECT' "
                                    "(4.1.140 inverted enum trap: cuts 0.20 mm moats around same-net power traces/pads)."
                                ),
                                location=doc.source_file,
                                evidence={"record_id": rule_rec.record_id, "entry": entry},
                                autofix_supported=True,
                            )
                        )

        # 2b. CAM-04: POUR order/priority uniqueness & local-power-vs-GND order inversion
        pours = doc.by_type("POUR") + doc.by_type("COPPER_AREA")
        seen_orders: dict[tuple[Any, int], str] = {}
        pours_by_layer: dict[Any, list[tuple[int, str, str, str]]] = defaultdict(list)

        for rec in pours:
            p = rec.payload
            net = str(p.get("netName") or p.get("net") or "").strip()
            name = str(p.get("name") or rec.record_id)
            layer_id = p.get("layerId")
            is_power = any(tok in net.upper() or tok in name.upper() for tok in POWER_NET_HINTS)

            # Legacy explicit fields check (backward compatible with synthetic fixtures)
            track_mode = p.get("trackConnectMode")
            pad_mode = p.get("singleLayerPadModel")
            if is_power and (
                (track_mode is not None and int(track_mode) != 0)
                or (pad_mode is not None and int(pad_mode) != 1)
            ):
                counts["pour_connect_violations"] += 1
                findings.append(
                    Finding(
                        rule_id="CAM-04",
                        severity="P0",
                        category="copper_pour",
                        message=(
                            f"Power pour '{name}' ({net}) has trackConnectMode={track_mode}, "
                            f"singleLayerPadModel={pad_mode} (expected 0 / 1)."
                        ),
                        location=doc.source_file,
                        net=net or None,
                        evidence={"record_id": rec.record_id},
                        autofix_supported=True,
                    )
                )

            raw_ord = p.get("order", p.get("priority", p.get("pourPriority")))
            if isinstance(raw_ord, (int, float)):
                ord_int = int(raw_ord)
                pours_by_layer[layer_id].append((ord_int, net, name, rec.record_id))
                okey = (layer_id, ord_int)
                if okey in seen_orders:
                    counts["pour_connect_violations"] += 1
                    findings.append(
                        Finding(
                            rule_id="CAM-04",
                            severity="P0",
                            category="copper_pour_order",
                            message=(
                                f"Duplicate copper pour order/priority {ord_int} on layer {layer_id} "
                                f"between '{seen_orders[okey]}' and '{name}'."
                            ),
                            location=doc.source_file,
                            net=net or None,
                            evidence={"record_id": rec.record_id, "order": ord_int},
                            autofix_supported=True,
                        )
                    )
                else:
                    seen_orders[okey] = name

        for layer_id, plist in pours_by_layer.items():
            gnd_orders = [o for o, net, _, _ in plist if net.upper() == "GND"]
            if not gnd_orders:
                continue
            max_gnd_order = max(gnd_orders)
            for o, net, name, rid in plist:
                if net.upper() != "GND" and o > max_gnd_order:
                    counts["pour_connect_violations"] += 1
                    findings.append(
                        Finding(
                            rule_id="CAM-04",
                            severity="P0",
                            category="copper_pour_order",
                            message=(
                                f"Local pour '{name}' (net='{net}', order={o}) on layer {layer_id} has higher "
                                f"order than board GND flood pour (max_gnd_order={max_gnd_order}) — GND will swallow it."
                            ),
                            location=doc.source_file,
                            net=net or None,
                            evidence={"record_id": rid, "order": o, "max_gnd_order": max_gnd_order},
                            autofix_supported=True,
                        )
                    )

        # 2c. CAM-06: Bottom silkscreen (layerId == 4) STRING + visible ATTR mirror == True
        for rec in doc.by_type("STRING") + doc.by_type("TEXT"):
            p = rec.payload
            if p.get("layerId") == 4 and (p.get("mirror") is True or p.get("isMirror") is True):
                counts["bottom_silk_mirror_violations"] += 1
                findings.append(
                    Finding(
                        rule_id="CAM-06",
                        severity="P0",
                        category="silkscreen",
                        message=(
                            f"Bottom silkscreen text '{p.get('text', '')}' ({rec.record_id}) has "
                            "mirror=true (causes double-mirror inverted Gerber text in EasyEDA Pro)."
                        ),
                        location=doc.source_file,
                        evidence={"record_id": rec.record_id, "text": p.get("text")},
                        autofix_supported=True,
                    )
                )
        for rec in doc.by_type("ATTR"):
            p = rec.payload
            if (
                p.get("layerId") == 4
                and bool(p.get("valueVisible"))
                and (p.get("mirror") is True or p.get("isMirror") is True)
            ):
                counts["bottom_silk_mirror_violations"] += 1
                findings.append(
                    Finding(
                        rule_id="CAM-06",
                        severity="P0",
                        category="silkscreen",
                        message=(
                            f"Bottom silkscreen visible ATTR '{p.get('value', '')}' ({rec.record_id}) has "
                            "mirror=true (causes double-mirror inverted RefDes/value text)."
                        ),
                        location=doc.source_file,
                        evidence={"record_id": rec.record_id, "value": p.get("value")},
                        autofix_supported=True,
                    )
                )

        # 2d. CAM-08: Structural LAYER_PHYS stackup symmetry
        phys_recs = sorted(
            (
                r
                for r in doc.by_type("LAYER_PHYS")
                if float(r.payload.get("thickness") or 0.0) > 0.0
                and str(r.record_id) not in ('["LAYER_PHYS",5]', '["LAYER_PHYS",6]')
            ),
            key=lambda r: float(r.payload.get("zIndex", 0)),
        )
        if len(phys_recs) >= 3:
            thicknesses = [float(r.payload.get("thickness", 0.0)) for r in phys_recs]
            n = len(thicknesses)
            for i in range(n // 2):
                t_top = thicknesses[i]
                t_bot = thicknesses[n - 1 - i]
                if abs(t_top - t_bot) > 0.05:
                    counts["stackup_asymmetry_violations"] += 1
                    findings.append(
                        Finding(
                            rule_id="CAM-08",
                            severity="P0",
                            category="stackup",
                            message=(
                                f"Asymmetric structural LAYER_PHYS pair [{i}] ({t_top:.3f} mil) vs "
                                f"[{n - 1 - i}] ({t_bot:.3f} mil) — risks reflow board warpage."
                            ),
                            location=doc.source_file,
                            evidence={"top_mil": t_top, "bottom_mil": t_bot},
                        )
                    )

        # 2e. Active copper layer count & D3_ATTRIBUTE solder-mask color
        active_cu_layers = sum(
            1
            for lr in doc.by_type("LAYER")
            if is_copper_layer(lr.payload.get("layerId")) and lr.payload.get("use") is True
        )
        if active_cu_layers == 0:
            active_cu_layers = 4 if len(phys_recs) >= 7 else 2

        board_color = "green"
        d3_recs = doc.by_type("D3_ATTRIBUTE")
        if d3_recs:
            board_color = str(d3_recs[0].payload.get("boardColor") or "green").strip().lower()

        # 2f. CAM-13-VIA-IN-PAD (P0 on 2/4-layer non-EP SMD pads) & CAM-14-JLCPCB-ECON via drill check
        min_econ_drill_mm = 0.295 if active_cu_layers <= 2 else 0.195
        smd_signal_pads: list[tuple[PlacedPad, float, float, float, float]] = []
        for pad in snapshot.placed_pads:
            if pad.is_free_pad or pad.has_real_hole or pad.layer_id not in (1, 2):
                continue
            pcomp = pcb_comp_by_des.get(pad.designator) or comp_by_des.get(pad.designator)
            if pcomp is not None and (not pcomp.add_into_bom or pcomp.mount_type != "SMD"):
                continue
            if (pad.width_mm * pad.height_mm) >= 2.0:
                continue
            ew, eh = _effective_pad_size_mm(pad, pcomp)
            smd_signal_pads.append((pad, pad.world_x_mil * MIL_TO_MM, pad.world_y_mil * MIL_TO_MM, ew / 2.0, eh / 2.0))

        econ_via_warned = False
        for vrec in doc.by_type("VIA"):
            vp = vrec.payload
            vx_mm = float(vp.get("centerX") or 0.0) * MIL_TO_MM
            vy_mm = float(vp.get("centerY") or 0.0) * MIL_TO_MM
            hole_mm = float(vp.get("holeDiameter") or 0.0) * MIL_TO_MM
            if 0.01 < hole_mm < min_econ_drill_mm and not econ_via_warned:
                econ_via_warned = True
                observations.append(
                    Finding(
                        rule_id="CAM-14-JLCPCB-ECON",
                        severity="P1",
                        category="jlcpcb_economy",
                        message=(
                            f"{active_cu_layers}-layer board uses via drill Ø{hole_mm:.2f} mm "
                            f"(< {min_econ_drill_mm:.2f} mm JLCPCB standard economy threshold; incurs precision drill surcharge)."
                        ),
                        location=doc.source_file,
                        evidence={"via_id": vrec.record_id, "hole_mm": round(hole_mm, 3), "layers": active_cu_layers},
                    )
                )
            if active_cu_layers < 6:
                for pad, px_mm, py_mm, hw_mm, hh_mm in smd_signal_pads:
                    if abs(vx_mm - px_mm) <= hw_mm and abs(vy_mm - py_mm) <= hh_mm:
                        counts["via_in_pad_violations"] += 1
                        findings.append(
                            Finding(
                                rule_id="CAM-13-VIA-IN-PAD",
                                severity="P0",
                                category="via_in_pad",
                                message=(
                                    f"Via ({vrec.record_id}) drilled inside SMD signal pad {pad.designator}.{pad.pad_num} "
                                    f"on {active_cu_layers}-layer board (causes solder wicking/tombstoning without paid resin-plugged VIPPO)."
                                ),
                                location=doc.source_file,
                                designator=pad.designator or None,
                                net=pad.net_name or None,
                                evidence={"via_id": vrec.record_id, "x_mm": round(vx_mm, 3), "y_mm": round(vy_mm, 3)},
                            )
                        )
                        break

        # 2g. CAM-14-JLCPCB-ECON trace width & CAM-10-SW-BELLY switching trace under IC belly
        min_econ_trace_mil = 4.95 if active_cu_layers <= 2 else 3.45
        econ_trace_warned = False
        ic_bellies: list[tuple[str, int, float, float, float, float, set[str]]] = []
        for des, ic_pads in sorted(pads_by_des.items()):
            if not des.upper().startswith(("U", "IC")) or len(ic_pads) < 6:
                continue
            sw_nets = {pd.net_name for pd in ic_pads if pd.net_name and SW_NET_RE.search(pd.net_name)}
            if not sw_nets:
                continue
            xs = [pd.world_x_mil for pd in ic_pads]
            ys = [pd.world_y_mil for pd in ic_pads]
            span_x = max(xs) - min(xs)
            span_y = max(ys) - min(ys)
            if span_x > 20.0 and span_y > 20.0:
                ic_layer = ic_pads[0].layer_id
                ic_bellies.append(
                    (
                        des,
                        ic_layer,
                        min(xs) + 0.25 * span_x,
                        min(ys) + 0.25 * span_y,
                        max(xs) - 0.25 * span_x,
                        max(ys) - 0.25 * span_y,
                        sw_nets,
                    )
                )

        warned_belly_ics: set[str] = set()
        for lrec in doc.by_type("LINE") + doc.by_type("TRACK"):
            lp = lrec.payload
            lid = lp.get("layerId")
            if not is_copper_layer(lid):
                continue
            sw_mil = float(lp.get("strokeWidth") or lp.get("width") or 0.0)
            if 0.1 < sw_mil < min_econ_trace_mil and not econ_trace_warned:
                econ_trace_warned = True
                observations.append(
                    Finding(
                        rule_id="CAM-14-JLCPCB-ECON",
                        severity="P1",
                        category="jlcpcb_economy",
                        message=(
                            f"{active_cu_layers}-layer board has copper trace width {sw_mil:.2f} mil "
                            f"(< {min_econ_trace_mil:.1f} mil JLCPCB economy threshold)."
                        ),
                        location=doc.source_file,
                        evidence={"track_id": lrec.record_id, "width_mil": round(sw_mil, 2)},
                    )
                )
            tnet = str(lp.get("netName") or lp.get("net") or "").strip()
            if tnet and SW_NET_RE.search(tnet) and "startX" in lp and "endX" in lp and "startY" in lp and "endY" in lp:
                try:
                    sx, sy = float(lp["startX"]), float(lp["startY"])
                    ex, ey = float(lp["endX"]), float(lp["endY"])
                    lid_int = int(lid)
                except (TypeError, ValueError):
                    continue
                for des, ic_lid, bx1, by1, bx2, by2, _ in ic_bellies:
                    if des not in warned_belly_ics and lid_int == ic_lid and _segment_intersects_box(sx, sy, ex, ey, bx1, by1, bx2, by2):
                        warned_belly_ics.add(des)
                        observations.append(
                            Finding(
                                rule_id="CAM-10-SW-BELLY",
                                severity="P1",
                                category="power_integrity",
                                message=(
                                    f"Switching node trace '{tnet}' ({lrec.record_id}) routes underneath "
                                    f"power IC {des} belly — couples dV/dt switching noise into FB/AGND."
                                ),
                                location=doc.source_file,
                                designator=des,
                                net=tnet,
                            )
                        )

        # 2h. CAM-11-SILK-SIZE minimum silkscreen character height / stroke width
        for srec in doc.by_type("STRING") + doc.by_type("TEXT"):
            sp = srec.payload
            if sp.get("layerId") not in (3, 4):
                continue
            fh_mm = float(sp.get("fontSize") or 0.0) * MIL_TO_MM
            sw_mm = float(sp.get("strokeWidth") or 0.0) * MIL_TO_MM
            if (0.01 < fh_mm < 0.78) or (0.01 < sw_mm < 0.145):
                observations.append(
                    Finding(
                        rule_id="CAM-11-SILK-SIZE",
                        severity="P2",
                        category="silkscreen_legibility",
                        message=(
                            f"Silkscreen text '{sp.get('text', '')}' ({srec.record_id}) has height={fh_mm:.2f} mm, "
                            f"stroke={sw_mm:.2f} mm (JLCPCB recommended >= 0.80 mm height & >= 0.15 mm stroke)."
                        ),
                        location=doc.source_file,
                        evidence={"record_id": srec.record_id, "height_mm": round(fh_mm, 3), "stroke_mm": round(sw_mm, 3)},
                    )
                )

        # 2i. CAM-14-GREEN-MASK fine-pitch (<=0.26 mm solder-mask bridge) solder mask color advisory
        fine_pitch_ics: list[str] = []
        for des, ic_pads in sorted(pads_by_des.items()):
            if not des.upper().startswith(("U", "IC")) or len(ic_pads) < 6:
                continue
            pcomp = pcb_comp_by_des.get(des)
            found_fine = False
            for i in range(len(ic_pads)):
                if found_fine:
                    break
                a = ic_pads[i]
                aw, ah = _effective_pad_size_mm(a, pcomp)
                ax, ay = a.world_x_mil * MIL_TO_MM, a.world_y_mil * MIL_TO_MM
                for j in range(i + 1, len(ic_pads)):
                    b = ic_pads[j]
                    if a.pad_num == b.pad_num or a.layer_id != b.layer_id:
                        continue
                    bw, bh = _effective_pad_size_mm(b, pcomp)
                    bx, by = b.world_x_mil * MIL_TO_MM, b.world_y_mil * MIL_TO_MM
                    center_d = math.hypot(ax - bx, ay - by)
                    if 0.30 <= center_d <= 0.60:
                        gap_x = max(0.0, abs(ax - bx) - 0.5 * (aw + bw))
                        gap_y = max(0.0, abs(ay - by) - 0.5 * (ah + bh))
                        edge_gap = max(gap_x, gap_y)
                        if 0.05 <= edge_gap <= 0.26:
                            fine_pitch_ics.append(des)
                            found_fine = True
                            break
        if fine_pitch_ics:
            sev = "P1" if board_color != "green" else "INFO"
            observations.append(
                Finding(
                    rule_id="CAM-14-GREEN-MASK",
                    severity=sev,  # type: ignore[arg-type]
                    category="jlcpcb_solder_mask",
                    message=(
                        f"Fine-pitch SMD package(s) {fine_pitch_ics} require GREEN solder mask at JLCPCB "
                        f"for >=0.10 mm solder-mask bridge retention (current 3D boardColor='{board_color}')."
                    ),
                    location=doc.source_file,
                    evidence={"fine_pitch_components": fine_pitch_ics, "board_color": board_color},
                )
            )

    return findings, observations, counts


def _iter_gerber_streams(gerber_source: Path) -> list[tuple[str, str]]:
    """Read Gerber/Excellon/JSON files from either a directory or a `.zip` bundle."""
    entries: list[tuple[str, str]] = []
    if gerber_source.is_file() and zipfile.is_zipfile(gerber_source):
        with zipfile.ZipFile(gerber_source, "r") as zf:
            for name in sorted(zf.namelist()):
                if not name.endswith("/"):
                    entries.append((Path(name).name, zf.read(name).decode("utf-8", errors="replace")))
    elif gerber_source.is_dir():
        for f in sorted(gerber_source.rglob("*")):
            if f.is_file():
                entries.append((f.name, f.read_text(encoding="utf-8", errors="replace")))
    return entries


def _audit_gerber_source(
    gerber_source: Path,
    snapshot: ProjectSnapshot | None = None,
) -> tuple[list[Finding], list[Finding], dict[str, Any]]:
    """Run geometric CAM checks across RS-274X Gerber + Excellon drill streams."""
    findings: list[Finding] = []
    observations: list[Finding] = []
    top_paste: list[GerberShape] = []
    bot_paste: list[GerberShape] = []
    top_mask: list[GerberShape] = []
    bot_mask: list[GerberShape] = []
    top_silk: list[GerberShape] = []
    bot_silk: list[GerberShape] = []
    copper_shapes: list[GerberShape] = []
    gko_loops: list[GerberShape] = []
    drills: list[DrillHit] = []
    flying_probe_comps: int | None = None

    for fname, content in _iter_gerber_streams(gerber_source):
        ext = Path(fname).suffix.upper()
        name_u = fname.upper()
        if ext == ".GTP" or "TOPPASTE" in name_u:
            sh, _ = parse_gerber_shapes(content, fname)
            top_paste.extend(sh)
        elif ext == ".GBP" or "BOTTOMPASTE" in name_u:
            sh, _ = parse_gerber_shapes(content, fname)
            bot_paste.extend(sh)
        elif ext == ".GTS" or "TOPSOLDERMASK" in name_u:
            sh, _ = parse_gerber_shapes(content, fname)
            top_mask.extend(sh)
        elif ext == ".GBS" or "BOTTOMSOLDERMASK" in name_u:
            sh, _ = parse_gerber_shapes(content, fname)
            bot_mask.extend(sh)
        elif ext == ".GTO" or "TOPSILK" in name_u:
            sh, _ = parse_gerber_shapes(content, fname)
            top_silk.extend(sh)
        elif ext == ".GBO" or "BOTTOMSILK" in name_u:
            sh, _ = parse_gerber_shapes(content, fname)
            bot_silk.extend(sh)
        elif ext == ".GKO" or "BOARDOUTLINE" in name_u:
            _, lp = parse_gerber_shapes(content, fname)
            gko_loops.extend(lp)
        elif ext in {".GTL", ".GBL", ".G1", ".G2", ".G3", ".G4"} or re.fullmatch(r"\.G\d+", ext):
            sh, _ = parse_gerber_shapes(content, fname)
            copper_shapes.extend(sh)
        elif ext in {".DRL", ".XLN"} or ("DRILL" in name_u and ext == ".TXT"):
            drills.extend(parse_excellon_drills_text(content, fname))
        elif name_u == "FLYINGPROBETESTING.JSON":
            try:
                fp_json = json.loads(content)
                if isinstance(fp_json, dict) and isinstance(fp_json.get("components"), dict):
                    flying_probe_comps = len(fp_json["components"])
            except Exception:  # noqa: BLE001
                pass

    via_coords = {(round(d.x_mm, 2), round(d.y_mm, 2)) for d in drills if d.role == "VIA"}
    via_hits = [
        d for d in drills if d.role == "VIA" or (not via_coords and d.role == "PTH" and d.diameter_mm <= 0.45)
    ]
    tht_hits = [
        d
        for d in drills
        if d.role == "PTH"
        and (
            (bool(via_coords) and (round(d.x_mm, 2), round(d.y_mm, 2)) not in via_coords)
            or (not via_coords and d.diameter_mm > 0.45)
        )
    ]
    npth_hits = [d for d in drills if d.role == "NPTH"]

    all_paste = top_paste + bot_paste
    all_mask = top_mask + bot_mask

    # 1. CAM-02 (Drill): THT drill overlapping paste
    tht_paste_hits = 0
    for hit in tht_hits:
        for pf in all_paste:
            if pf.contains_point(hit.x_mm, hit.y_mm, margin_mm=0.04):
                tht_paste_hits += 1
                findings.append(
                    Finding(
                        rule_id="CAM-02",
                        severity="P0",
                        category="gerber_paste",
                        message=(
                            f"Paste shape ({pf.area_mm2:.3f} mm²) on {pf.layer_file} "
                            f"overlaps THT drill Ø{hit.diameter_mm:.2f} mm at ({hit.x_mm:.3f}, {hit.y_mm:.3f}) mm."
                        ),
                        location=pf.layer_file,
                        evidence={"x_mm": round(hit.x_mm, 3), "y_mm": round(hit.y_mm, 3), "drill_mm": round(hit.diameter_mm, 3)},
                        autofix_supported=True,
                    )
                )
                break

    # 2. Bidirectional .GTP/.GBP check against instantiated pads (populated SMD > 0 & DNP/THT == 0 & HotRod bar segmented)
    missing_smd_paste_count = 0
    dnp_paste_leak_count = 0
    hotrod_unsegmented_gerber_count = 0
    if snapshot is not None and (top_paste or bot_paste):
        comp_by_des = {c.designator: c for c in snapshot.authoritative_components() if c.designator}
        pcb_comp_by_des = {c.designator: c for c in snapshot.pcb_components if c.designator}
        pad_count_by_des: dict[str, int] = defaultdict(int)
        for pd in snapshot.placed_pads:
            if pd.designator and not pd.is_free_pad:
                pad_count_by_des[pd.designator] += 1

        for pad in snapshot.placed_pads:
            if pad.is_free_pad or pad.layer_id not in (1, 2):
                continue
            comp = comp_by_des.get(pad.designator)
            if comp is None:
                continue
            layer_paste = top_paste if pad.layer_id == 1 else bot_paste
            if not layer_paste and pad.layer_id == 2:
                if comp.add_into_bom and comp.mount_type == "SMD":
                    pass
                else:
                    continue

            pcomp = pcb_comp_by_des.get(pad.designator) or comp
            eff_w, eff_h = _effective_pad_size_mm(pad, pcomp)

            cx_mm = pad.world_x_mil * MIL_TO_MM
            cy_mm = pad.world_y_mil * MIL_TO_MM
            hw = max(eff_w / 2.0, 0.08)
            hh = max(eff_h / 2.0, 0.08)
            overlapping_paste = [
                ps for ps in layer_paste if ps.overlaps_box(cx_mm - hw, cy_mm - hh, cx_mm + hw, cy_mm + hh)
            ]
            hit_paste = bool(overlapping_paste)

            is_dnp_or_tht = (not comp.add_into_bom) or (comp.mount_type in {"DNP", "THT"}) or pad.has_real_hole
            if is_dnp_or_tht and hit_paste:
                dnp_paste_leak_count += 1
                findings.append(
                    Finding(
                        rule_id="CAM-02",
                        severity="P0",
                        category="gerber_dnp_paste",
                        message=(
                            f"Non-SMT/DNP pad {pad.designator}.{pad.pad_num} at ({cx_mm:.2f}, {cy_mm:.2f}) mm "
                            "has non-zero solder paste in Gerber."
                        ),
                        location="Gerber_TopPasteMaskLayer.GTP" if pad.layer_id == 1 else "Gerber_BottomPasteMaskLayer.GBP",
                        designator=pad.designator,
                        autofix_supported=True,
                    )
                )
            elif (
                not is_dnp_or_tht
                and comp.add_into_pcb
                and comp.mount_type == "SMD"
                and (eff_w * eff_h >= 0.04)
                and not hit_paste
            ):
                missing_smd_paste_count += 1
                findings.append(
                    Finding(
                        rule_id="CAM-02-MISSING-PASTE",
                        severity="P0",
                        category="gerber_missing_paste",
                        message=(
                            f"Populated SMD pad {pad.designator}.{pad.pad_num} ({comp.footprint}) at "
                            f"({cx_mm:.2f}, {cy_mm:.2f}) mm has 0.000 mm² solder paste in Gerber!"
                        ),
                        location="Gerber_TopPasteMaskLayer.GTP" if pad.layer_id == 1 else "Gerber_BottomPasteMaskLayer.GBP",
                        designator=pad.designator,
                    )
                )
            elif (
                not is_dnp_or_tht
                and comp.mount_type == "SMD"
                and pad.designator.upper().startswith("U")
                and pad_count_by_des.get(pad.designator, 0) >= 8
                and hit_paste
            ):
                long_side = max(eff_w, eff_h)
                short_side = min(eff_w, eff_h)
                aspect = long_side / short_side if short_side > 0 else 0.0
                if long_side >= 2.5 and 0.15 <= short_side <= 0.65 and aspect >= 5.5:
                    pad_area = eff_w * eff_h
                    paste_area = sum(ps.area_mm2 for ps in overlapping_paste)
                    max_span = max(
                        (ps.width_mm if eff_w >= eff_h else ps.height_mm) for ps in overlapping_paste
                    )
                    if paste_area > 0.90 * pad_area and max_span > 0.85 * long_side:
                        hotrod_unsegmented_gerber_count += 1
                        findings.append(
                            Finding(
                                rule_id="CAM-03-HOTROD",
                                severity="P0",
                                category="gerber_hotrod_paste",
                                message=(
                                    f"TI HotRod QFN elongated power bar {pad.designator}.{pad.pad_num} "
                                    f"({short_side:.2f}x{long_side:.2f} mm) has unsegmented Gerber paste "
                                    f"(span={max_span:.2f} mm > 85%, ratio={paste_area / pad_area:.0%} > 90%)."
                                ),
                                location="Gerber_TopPasteMaskLayer.GTP" if pad.layer_id == 1 else "Gerber_BottomPasteMaskLayer.GBP",
                                designator=pad.designator,
                            )
                        )

    # 3. CAM-05: Untented/non-plugged via drill falling inside solder mask opening
    via_mask_hits = 0
    for hit in via_hits:
        for mf in all_mask:
            if mf.contains_point(hit.x_mm, hit.y_mm, margin_mm=-0.02):
                via_mask_hits += 1
                findings.append(
                    Finding(
                        rule_id="CAM-05",
                        severity="P0",
                        category="via_in_mask",
                        message=(
                            f"Via drill Ø{hit.diameter_mm:.2f} mm at ({hit.x_mm:.3f}, {hit.y_mm:.3f}) mm "
                            f"falls inside solder mask opening on {mf.layer_file} (solder wicking risk)."
                        ),
                        location=mf.layer_file,
                        evidence={"x_mm": round(hit.x_mm, 3), "y_mm": round(hit.y_mm, 3), "drill_mm": round(hit.diameter_mm, 3)},
                    )
                )
                break

    # 4. CAM-07-NPTH: Mounting NPTH hole (>= 2.0 mm) copper encroachment inside R_hole + 0.22 mm
    npth_copper_encroachments = 0
    for hit in npth_hits:
        if hit.diameter_mm < 2.0:
            continue
        keepout_r = (hit.diameter_mm / 2.0) + 0.22
        for cs in copper_shapes:
            if cs.contains_point(hit.x_mm, hit.y_mm, margin_mm=keepout_r):
                # Exclude whole-board plane bounding boxes unless flash/region center is near the hole
                if cs.kind in ("FLASH_C", "FLASH_R") and math.hypot(cs.cx - hit.x_mm, cs.cy - hit.y_mm) <= (
                    keepout_r + max(cs.width_mm, cs.height_mm) / 2.0
                ):
                    npth_copper_encroachments += 1
                    findings.append(
                        Finding(
                            rule_id="CAM-07-NPTH",
                            severity="P0",
                            category="npth_clearance",
                            message=(
                                f"Copper on {cs.layer_file} encroaches within R+0.22 mm ({keepout_r:.2f} mm) "
                                f"of NPTH mounting hole Ø{hit.diameter_mm:.2f} mm at ({hit.x_mm:.2f}, {hit.y_mm:.2f}) mm."
                            ),
                            location=cs.layer_file,
                            evidence={"x_mm": hit.x_mm, "y_mm": hit.y_mm, "hole_mm": hit.diameter_mm},
                        )
                    )
                    break

    # 5. CAM-08-SLOT: Internal .GKO thermal/creepage slots narrower than 1.00 mm
    narrow_slots = 0
    if len(gko_loops) >= 2:
        outer = max(gko_loops, key=lambda s: s.area_mm2)
        for lp in gko_loops:
            if lp is outer or lp.area_mm2 >= outer.area_mm2 * 0.8:
                continue
            slot_w = min(lp.width_mm, lp.height_mm)
            slot_l = max(lp.width_mm, lp.height_mm)
            if slot_l >= 1.5 and 0.10 < slot_w < 0.98:
                narrow_slots += 1
                findings.append(
                    Finding(
                        rule_id="CAM-08-SLOT",
                        severity="P0",
                        category="gko_slot",
                        message=(
                            f"Internal .GKO cutout at ({lp.cx:.2f}, {lp.cy:.2f}) mm has width {slot_w:.2f} mm "
                            "(< 1.00 mm standard JLCPCB router bit minimum)."
                        ),
                        location=lp.layer_file,
                        evidence={"width_mm": round(slot_w, 3), "length_mm": round(slot_l, 3)},
                    )
                )

    # 6. CAM-11-SILK-ON-MASK: Gerber silkscreen ink falling inside solder-mask openings
    silk_on_mask_hits = 0
    for silk_shapes, mask_shapes in ((top_silk, top_mask), (bot_silk, bot_mask)):
        if not silk_shapes or not mask_shapes:
            continue
        for ss in silk_shapes:
            if any(
                ms.contains_point(ss.cx, ss.cy, margin_mm=-0.03)
                or ms.overlaps_box(ss.x1 + 0.03, ss.y1 + 0.03, max(ss.x1 + 0.03, ss.x2 - 0.03), max(ss.y1 + 0.03, ss.y2 - 0.03))
                for ms in mask_shapes
            ):
                silk_on_mask_hits += 1
                if silk_on_mask_hits <= 10:
                    observations.append(
                        Finding(
                            rule_id="CAM-11-SILK-ON-MASK",
                            severity="P1",
                            category="silkscreen_on_solder_mask",
                            message=(
                                f"Silkscreen feature on {ss.layer_file} at ({ss.cx:.2f}, {ss.cy:.2f}) mm "
                                "overlaps exposed solder-mask opening."
                            ),
                            location=ss.layer_file,
                            evidence={"x_mm": round(ss.cx, 3), "y_mm": round(ss.cy, 3)},
                        )
                    )

    metrics = {
        "gerber_paste_shapes": len(all_paste),
        "gerber_mask_shapes": len(all_mask),
        "excellon_via_drills": len(via_hits),
        "excellon_tht_drills": len(tht_hits),
        "excellon_npth_drills": len(npth_hits),
        "gerber_tht_paste_hits": tht_paste_hits,
        "gerber_dnp_paste_leaks": dnp_paste_leak_count,
        "gerber_missing_smd_paste": missing_smd_paste_count,
        "gerber_hotrod_unsegmented_bars": hotrod_unsegmented_gerber_count,
        "gerber_silk_on_solder_mask_hits": silk_on_mask_hits,
        "via_drill_in_solder_mask_count": via_mask_hits,
        "npth_copper_encroachments": npth_copper_encroachments,
        "narrow_gko_slots": narrow_slots,
        "flying_probe_components": flying_probe_comps,
    }
    return findings, observations, metrics


def run_cam_dfm_gate(
    snapshot: ProjectSnapshot | None = None,
    gerber_dir: str | Path | None = None,
    deviations: list[Deviation] | None = None,
) -> GateResult:
    """Run Gate 4A CAM strict DFM & 4.1.140 engine audit."""
    findings: list[Finding] = []
    observations: list[Finding] = []
    metrics: dict[str, Any] = {}

    if snapshot is not None:
        pcb_docs = snapshot.pcb_documents()
        metrics["pcb_document_count"] = len(pcb_docs)
        f_list, o_list, cnt = _audit_pcb_snapshot(snapshot)
        findings.extend(f_list)
        observations.extend(o_list)
        metrics.update(cnt)

    if gerber_dir:
        gpath = Path(gerber_dir).resolve()
        if gpath.is_dir() or (gpath.is_file() and zipfile.is_zipfile(gpath)):
            g_findings, g_obs, g_metrics = _audit_gerber_source(gpath, snapshot=snapshot)
            findings.extend(g_findings)
            observations.extend(g_obs)
            metrics.update(g_metrics)
        else:
            findings.append(
                Finding(
                    rule_id="CAM-00-MISSING-GERBER",
                    severity="P0",
                    category="gerber_input",
                    message=f"Specified Gerber directory or ZIP bundle does not exist or is invalid: {gpath}",
                    location=str(gpath).replace("\\", "/"),
                )
            )

    has_p0 = any(f.severity == "P0" for f in findings)
    no_inputs = (snapshot is None or not snapshot.pcb_documents()) and not gerber_dir
    status = "SKIPPED" if no_inputs else ("FAIL" if has_p0 else "PASS")

    return GateResult(
        gate_id="G4-CAM-DFM",
        title="CAM Strict DFM & 4.1.140 Engine Gate",
        status=status,
        hard_blocking=True,
        findings=findings,
        observations=observations,
        deviations=list(deviations or []),
        metrics=metrics,
    )
