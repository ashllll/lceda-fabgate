"""Gate 4A: CAM-level strict DFM scanner & EasyEDA Pro 4.1.140 engine pitfall gate.

Dual-source deterministic verification:
1. PCB WAL source checks (`.epcb2` multi-`DOCHEAD` folded records & instantiated `placed_pads`):
   - `CAM-WAL-01` / `CAM-FMT-01`: Malformed `.epcb2` WAL lines or official `format validate` errors.
   - `CAM-02`: THT / pogo / DNP / concentric-hole pads on SMD layers missing `-3937.008 mil`
     paste closure sentinel, OR DNP/THT footprints containing `layerId in (7, 8)` paste `FILL`s.
   - `CAM-03`: Large EP (`>= 2.0 mm²` on `U*`/`Q*`) or HotRod QFN slender power bar
     unsegmented (verified per-pad via `overlapping_paste_fill_count >= 2` or missing paste).
   - `CAM-04`: 4.1.140 `RULE["RULE","COPPER","copperRegion"]` `track` `"NON_CONNECT"`
     0.20 mm moat trap, duplicate `POUR.order` on the same layer, or overlapping local pour
     `order > max(same-layer GND/PGND flood pour order)`.
   - `CAM-06`: Bottom silkscreen (`layerId == 4`) `STRING`/`TEXT`/visible `ATTR` with `mirror == True`.
   - `CAM-07`: Zero-dimension `padType == "NONE"` free zombie mounting pads.
   - `CAM-08`: Asymmetric structural `LAYER_PHYS` dielectric/copper stackup thicknesses.
2. RS-274X Gerber (dir or `.zip`) & Excellon drill (`.DRL`) geometric checks:
   - True 2D polygon/capsule/arc geometry (with optional `shapely` fast-path and exact stdlib
     fallback), standalone `D01/D02/D03`, `G02/G03` arcs, `%LPD/%LPC` clear-polarity cutouts,
     oriented minimum-bounding-box slot width, and Excellon `METRIC/INCH` `LZ/TZ` + `G85` slots.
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
    _decode_possible_json,
    _polygon_path_bbox_mil,
    _safe_float,
    is_copper_layer,
    pad_hole_diameter_mm,
)

try:
    from shapely.geometry import Point as _ShapelyPoint
    from shapely.geometry import Polygon as _ShapelyPolygon
    from shapely.geometry import box as _shapely_box

    _HAS_SHAPELY = True
except Exception:  # noqa: BLE001
    _HAS_SHAPELY = False

PASTE_DISABLE_SENTINEL_MIL = -3937.008
POWER_NET_HINTS = ("VIN", "VBUS", "VCC", "VDD", "GND", "PGND", "SW", "VOUT", "5V", "12V", "3V3", "VBAT")
POWER_POUR_TOKEN_RE = re.compile(
    r"(?:^|[^A-Z0-9])(?:VIN|VBUS|VCC|VDD|GND|PGND|AGND|DGND|VOUT|VBAT|VSYS|\d+V\d*|3V3|5V|12V|SW\d*|LX\d*|PH\d*)(?:$|[^A-Z0-9])",
    re.IGNORECASE,
)
SW_NET_RE = re.compile(r"(?:^|_)(?:SW\d*|LX\d*|PH\d*)(?:$|_)", re.IGNORECASE)
FLOOD_GND_NETS = {"GND", "PGND", "DGND", "AGND"}
PROBE_FIDUCIAL_PREFIXES = ("TP", "FID", "MH", "MARK", "LOGO", "NT")
NON_STRUCTURAL_LAYER_IDS = {3, 4, 5, 6, 7, 8, "3", "4", "5", "6", "7", "8"}
EXCELLON_EXTS = {".DRL", ".XLN", ".TAP", ".NCD", ".DRD", ".EXC"}
NON_GERBER_SKIP_EXTS = {
    ".PNG",
    ".JPG",
    ".JPEG",
    ".GIF",
    ".SVG",
    ".PDF",
    ".DXF",
    ".CSV",
    ".TSV",
    ".XLSX",
    ".MD",
    ".HTML",
    ".DOCX",
    ".ZIP",
}


def _is_power_pour_net(net: str, name: str = "") -> bool:
    u_net = (net or "").strip().upper()
    u_name = (name or "").strip().upper()
    if any(tok in u_net for tok in ("SWDIO", "SWCLK", "SWO", "BTN_SW", "KEY_SW", "DIP_SW")):
        return False
    return bool(POWER_POUR_TOKEN_RE.search(u_net) or POWER_POUR_TOKEN_RE.search(u_name))


def _pad_world_angle_deg(pad: PlacedPad, pcomp: ComponentMeta | None) -> float:
    comp_angle = pcomp.angle if pcomp is not None else 0.0
    comp_layer = (pcomp.layer_id if pcomp and pcomp.layer_id else pad.layer_id) or 1
    local_angle = -pad.pad_angle if comp_layer == 2 else pad.pad_angle
    return (comp_angle + local_angle) % 360.0


def _effective_pad_size_mm(pad: PlacedPad, pcomp: ComponentMeta | None) -> tuple[float, float]:
    """Return world axis-aligned bounding box span `(aabb_w_mm, aabb_h_mm)` of `pad`."""
    total_deg = _pad_world_angle_deg(pad, pcomp)
    rad = math.radians(total_deg)
    cos_t = abs(math.cos(rad))
    sin_t = abs(math.sin(rad))
    ew = pad.width_mm * cos_t + pad.height_mm * sin_t
    eh = pad.width_mm * sin_t + pad.height_mm * cos_t
    return ew, eh


def _dist_point_to_oriented_rect_mm(
    px: float,
    py: float,
    cx: float,
    cy: float,
    w_mm: float,
    h_mm: float,
    angle_deg: float,
) -> float:
    """Exact Euclidean distance from `(px, py)` to an oriented rectangle `(cx, cy, w_mm, h_mm, angle_deg)`."""
    rad = math.radians(-angle_deg)
    cos_a, sin_a = math.cos(rad), math.sin(rad)
    dx, dy = px - cx, py - cy
    lx = dx * cos_a - dy * sin_a
    ly = dx * sin_a + dy * cos_a
    ox = max(0.0, abs(lx) - w_mm / 2.0)
    oy = max(0.0, abs(ly) - h_mm / 2.0)
    return math.hypot(ox, oy)


def _oriented_rect_gap_mm(
    ax: float,
    ay: float,
    aw: float,
    ah: float,
    a_deg: float,
    bx: float,
    by: float,
    bw: float,
    bh: float,
    b_deg: float,
) -> float:
    """2D OBB minimum edge-to-edge Euclidean gap in mm between two oriented rectangular pads."""
    ra, rb = math.radians(a_deg), math.radians(b_deg)
    ca, sa = math.cos(ra), math.sin(ra)
    cb, sb = math.cos(rb), math.sin(rb)
    axes = ((ca, sa), (-sa, ca), (cb, sb), (-sb, cb))
    dx, dy = bx - ax, by - ay
    max_gap = -float("inf")
    for ux, uy in axes:
        proj_a = 0.5 * aw * abs(ca * ux + sa * uy) + 0.5 * ah * abs(-sa * ux + ca * uy)
        proj_b = 0.5 * bw * abs(cb * ux + sb * uy) + 0.5 * bh * abs(-sb * ux + cb * uy)
        gap = abs(dx * ux + dy * uy) - (proj_a + proj_b)
        if gap > max_gap:
            max_gap = gap
    if max_gap <= 0.0:
        return 0.0

    def _corners(cx: float, cy: float, w: float, h: float, c: float, s: float) -> tuple[tuple[float, float], ...]:
        hw, hh = w / 2.0, h / 2.0
        return tuple(
            (cx + lx * c - ly * s, cy + lx * s + ly * c)
            for lx, ly in ((-hw, -hh), (hw, -hh), (hw, hh), (-hw, hh))
        )

    corners_a = _corners(ax, ay, aw, ah, ca, sa)
    corners_b = _corners(bx, by, bw, bh, cb, sb)
    return min(
        *(_dist_point_to_oriented_rect_mm(px, py, bx, by, bw, bh, b_deg) for px, py in corners_a),
        *(_dist_point_to_oriented_rect_mm(px, py, ax, ay, aw, ah, a_deg) for px, py in corners_b),
    )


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


def _point_to_segment_dist(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    seg_len2 = vx * vx + vy * vy
    if seg_len2 <= 1e-12:
        return math.hypot(px - ax, py - ay)
    t = max(0.0, min(1.0, (wx * vx + wy * vy) / seg_len2))
    proj_x = ax + t * vx
    proj_y = ay + t * vy
    return math.hypot(px - proj_x, py - proj_y)


def _polygon_area_mm2(pts: tuple[tuple[float, float], ...] | list[tuple[float, float]]) -> float:
    if len(pts) < 3:
        return 0.0
    acc = 0.0
    n = len(pts)
    for i in range(n):
        x1, y1 = pts[i]
        x2, y2 = pts[(i + 1) % n]
        acc += x1 * y2 - x2 * y1
    return abs(acc) * 0.5


def _point_in_polygon(px: float, py: float, pts: tuple[tuple[float, float], ...]) -> bool:
    inside = False
    n = len(pts)
    if n < 3:
        return False
    j = n - 1
    for i in range(n):
        xi, yi = pts[i]
        xj, yj = pts[j]
        if ((yi > py) != (yj > py)) and (px < (xj - xi) * (py - yi) / ((yj - yi) or 1e-15) + xi):
            inside = not inside
        j = i
    return inside


def _min_dist_to_polygon_edges(px: float, py: float, pts: tuple[tuple[float, float], ...]) -> float:
    n = len(pts)
    if n == 0:
        return float("inf")
    if n == 1:
        return math.hypot(px - pts[0][0], py - pts[0][1])
    edges: list[tuple[float, float, float, float]] = []
    for i in range(n):
        ax, ay = pts[i]
        bx, by = pts[(i + 1) % n]
        if math.hypot(bx - ax, by - ay) > 1e-6:
            edges.append((ax, ay, bx, by))
    best = float("inf")
    used_any = False
    for i, (ax, ay, bx, by) in enumerate(edges):
        # Skip reversed zero-width keyhole bridge seams traversing the interior of a G36/G37 contour
        is_keyhole_seam = any(
            j != i
            and math.hypot(ax - bx2, ay - by2) <= 1e-3
            and math.hypot(bx - ax2, by - ay2) <= 1e-3
            for j, (ax2, ay2, bx2, by2) in enumerate(edges)
        )
        if is_keyhole_seam:
            continue
        used_any = True
        d = _point_to_segment_dist(px, py, ax, ay, bx, by)
        if d < best:
            best = d
    if not used_any:
        for ax, ay, bx, by in edges:
            d = _point_to_segment_dist(px, py, ax, ay, bx, by)
            if d < best:
                best = d
    return best


def _oriented_slot_dims_mm(pts: tuple[tuple[float, float], ...], w_aabb: float, h_aabb: float) -> tuple[float, float]:
    """Compute `(min_width_mm, max_length_mm)` of a polygon/loop using minimum-area edge projections."""
    if len(pts) < 3:
        return min(w_aabb, h_aabb), max(w_aabb, h_aabb)

    axes: list[tuple[float, float]] = [(1.0, 0.0)]
    n = len(pts)
    for i in range(min(n, 64)):
        dx = pts[(i + 1) % n][0] - pts[i][0]
        dy = pts[(i + 1) % n][1] - pts[i][1]
        elen = math.hypot(dx, dy)
        if elen > 1e-4:
            axes.append((dx / elen, dy / elen))

    best_area = float("inf")
    best_dims = (min(w_aabb, h_aabb), max(w_aabb, h_aabb))
    for ux, uy in axes:
        us = [p[0] * ux + p[1] * uy for p in pts]
        vs = [-p[0] * uy + p[1] * ux for p in pts]
        u_span = max(us) - min(us)
        v_span = max(vs) - min(vs)
        area = u_span * v_span
        if area < best_area:
            best_area = area
            best_dims = (min(u_span, v_span), max(u_span, v_span))
    return best_dims


@dataclass(frozen=True)
class GerberShape:
    """2D geometric primitive extracted from an RS-274X Gerber layer."""

    kind: str  # "FLASH_C" | "FLASH_R" | "STROKE" | "REGION" | "LOOP"
    x1: float
    y1: float
    x2: float
    y2: float
    cx: float
    cy: float
    area_mm2: float
    layer_file: str
    dark: bool = True
    stroke_r_mm: float = 0.0
    pts: tuple[tuple[float, float], ...] = ()
    cleared_by: tuple[GerberShape, ...] = ()

    @property
    def width_mm(self) -> float:
        return max(0.0, self.x2 - self.x1)

    @property
    def height_mm(self) -> float:
        return max(0.0, self.y2 - self.y1)

    def _raw_overlaps_box(self, bx1: float, by1: float, bx2: float, by2: float) -> bool:
        if self.x2 < bx1 or bx2 < self.x1 or self.y2 < by1 or by2 < self.y1:
            return False
        if self.kind == "FLASH_C":
            r = max(self.width_mm, self.height_mm) / 2.0
            nx = max(bx1, min(self.cx, bx2))
            ny = max(by1, min(self.cy, by2))
            return math.hypot(self.cx - nx, self.cy - ny) <= r
        if self.kind == "STROKE" and len(self.pts) >= 2:
            r = self.stroke_r_mm
            ex1, ey1, ex2, ey2 = bx1 - r, by1 - r, bx2 + r, by2 + r
            return any(
                _segment_intersects_box(self.pts[i][0], self.pts[i][1], self.pts[i + 1][0], self.pts[i + 1][1], ex1, ey1, ex2, ey2)
                for i in range(len(self.pts) - 1)
            )
        if self.kind in ("REGION", "LOOP") and len(self.pts) >= 3:
            if _HAS_SHAPELY:
                try:
                    poly = _ShapelyPolygon(self.pts)
                    if poly.is_valid and not poly.is_empty:
                        return bool(poly.intersects(_shapely_box(bx1, by1, bx2, by2)))
                except Exception:  # noqa: BLE001
                    pass
            if any(bx1 <= vx <= bx2 and by1 <= vy <= by2 for vx, vy in self.pts):
                return True
            bcx, bcy = (bx1 + bx2) / 2.0, (by1 + by2) / 2.0
            if _point_in_polygon(bcx, bcy, self.pts):
                return True
            for corner_x, corner_y in ((bx1, by1), (bx2, by1), (bx2, by2), (bx1, by2)):
                if _point_in_polygon(corner_x, corner_y, self.pts):
                    return True
            n = len(self.pts)
            return any(
                _segment_intersects_box(
                    self.pts[i][0],
                    self.pts[i][1],
                    self.pts[(i + 1) % n][0],
                    self.pts[(i + 1) % n][1],
                    bx1,
                    by1,
                    bx2,
                    by2,
                )
                for i in range(n)
            )
        return True

    def _clear_covers_box(self, c: GerberShape, bx1: float, by1: float, bx2: float, by2: float) -> bool:
        test_pts = (
            (bx1, by1),
            (bx2, by1),
            (bx2, by2),
            (bx1, by2),
            ((bx1 + bx2) / 2.0, (by1 + by2) / 2.0),
        )
        if not all(c._raw_contains_point(px, py, margin_mm=1e-5) for px, py in test_pts):
            return False
        if c.kind in ("REGION", "LOOP") and len(c.pts) >= 3 and (bx2 - bx1 > 2e-4) and (by2 - by1 > 2e-4):
            sx1, sy1, sx2, sy2 = bx1 + 1e-4, by1 + 1e-4, bx2 - 1e-4, by2 - 1e-4
            m = len(c.pts)
            if any(
                _segment_intersects_box(c.pts[k][0], c.pts[k][1], c.pts[(k + 1) % m][0], c.pts[(k + 1) % m][1], sx1, sy1, sx2, sy2)
                for k in range(m)
            ):
                return False
        return True

    def overlaps_box(self, bx1: float, by1: float, bx2: float, by2: float) -> bool:
        if not self._raw_overlaps_box(bx1, by1, bx2, by2):
            return False
        if self.cleared_by:
            ix1, iy1 = max(self.x1, bx1), max(self.y1, by1)
            ix2, iy2 = min(self.x2, bx2), min(self.y2, by2)
            if ix2 < ix1 or iy2 < iy1:
                return False
            if any(self._clear_covers_box(c, ix1, iy1, ix2, iy2) for c in self.cleared_by):
                return False
        return True

    def overlaps_oriented_rect(
        self,
        cx: float,
        cy: float,
        w_mm: float,
        h_mm: float,
        angle_deg: float,
    ) -> bool:
        mod90 = angle_deg % 90.0
        if mod90 < 1e-3 or (90.0 - mod90) < 1e-3:
            rot90 = int(round(angle_deg)) % 180 == 90
            rw, rh = (h_mm, w_mm) if rot90 else (w_mm, h_mm)
            hw, hh = max(rw / 2.0, 0.04), max(rh / 2.0, 0.04)
            return self.overlaps_box(cx - hw, cy - hh, cx + hw, cy + hh)

        hw, hh = max(w_mm / 2.0, 0.04), max(h_mm / 2.0, 0.04)
        rad = math.radians(angle_deg)
        cos_t, sin_t = math.cos(rad), math.sin(rad)
        aabb_hw = hw * abs(cos_t) + hh * abs(sin_t)
        aabb_hh = hw * abs(sin_t) + hh * abs(cos_t)
        if self.x2 < cx - aabb_hw or cx + aabb_hw < self.x1 or self.y2 < cy - aabb_hh or cy + aabb_hh < self.y1:
            return False

        hit = False
        if self.kind == "FLASH_C":
            hit = _dist_point_to_oriented_rect_mm(self.cx, self.cy, cx, cy, hw * 2.0, hh * 2.0, angle_deg) <= (
                max(self.width_mm, self.height_mm) / 2.0
            )
        elif self.kind == "STROKE" and len(self.pts) >= 2:
            r = self.stroke_r_mm
            lpts = [
                ((px - cx) * cos_t + (py - cy) * sin_t, -(px - cx) * sin_t + (py - cy) * cos_t)
                for px, py in self.pts
            ]
            hit = any(
                _segment_intersects_box(lpts[i][0], lpts[i][1], lpts[i + 1][0], lpts[i + 1][1], -hw - r, -hh - r, hw + r, hh + r)
                for i in range(len(lpts) - 1)
            )
        else:
            vpts = (
                self.pts
                if len(self.pts) >= 3
                else ((self.x1, self.y1), (self.x2, self.y1), (self.x2, self.y2), (self.x1, self.y2))
            )
            lpts_t = tuple(
                ((px - cx) * cos_t + (py - cy) * sin_t, -(px - cx) * sin_t + (py - cy) * cos_t)
                for px, py in vpts
            )
            if any(-hw <= vx <= hw and -hh <= vy <= hh for vx, vy in lpts_t):
                hit = True
            elif _point_in_polygon(0.0, 0.0, lpts_t) or any(
                _point_in_polygon(qx, qy, lpts_t) for qx, qy in ((-hw, -hh), (hw, -hh), (hw, hh), (-hw, hh))
            ):
                hit = True
            else:
                m = len(lpts_t)
                hit = any(
                    _segment_intersects_box(
                        lpts_t[i][0], lpts_t[i][1], lpts_t[(i + 1) % m][0], lpts_t[(i + 1) % m][1], -hw, -hh, hw, hh
                    )
                    for i in range(m)
                )
        if not hit:
            return False
        if self.cleared_by:
            corners_world = [
                (cx + lx * cos_t - ly * sin_t, cy + lx * sin_t + ly * cos_t)
                for lx, ly in ((-hw, -hh), (hw, -hh), (hw, hh), (-hw, hh), (0.0, 0.0))
            ]
            if any(all(c._raw_contains_point(px, py, margin_mm=1e-5) for px, py in corners_world) for c in self.cleared_by):
                return False
        return True

    def projected_span_mm(self, ux: float, uy: float) -> float:
        """Return projected extent in mm of this Gerber shape along unit vector `(ux, uy)`."""
        if self.kind == "FLASH_C":
            return max(self.width_mm, self.height_mm)
        if self.kind == "STROKE" and len(self.pts) >= 2:
            vals = [px * ux + py * uy for px, py in self.pts]
            return (max(vals) - min(vals)) + 2.0 * self.stroke_r_mm
        if self.kind in ("REGION", "LOOP") and len(self.pts) >= 3:
            vals = [px * ux + py * uy for px, py in self.pts]
            return max(vals) - min(vals)
        return self.width_mm * abs(ux) + self.height_mm * abs(uy)

    def _raw_contains_point(self, px: float, py: float, margin_mm: float = 0.0) -> bool:
        if (
            px < self.x1 - margin_mm - 1e-6
            or px > self.x2 + margin_mm + 1e-6
            or py < self.y1 - margin_mm - 1e-6
            or py > self.y2 + margin_mm + 1e-6
        ):
            return False
        if self.kind == "FLASH_C":
            r = max(self.width_mm, self.height_mm) / 2.0
            eff_r = r + margin_mm
            if eff_r < 0.0:
                return False
            return math.hypot(px - self.cx, py - self.cy) <= eff_r
        if self.kind == "STROKE" and len(self.pts) >= 2:
            thresh = self.stroke_r_mm + margin_mm
            if thresh < 0.0:
                return False
            return any(
                _point_to_segment_dist(px, py, self.pts[i][0], self.pts[i][1], self.pts[i + 1][0], self.pts[i + 1][1])
                <= thresh
                for i in range(len(self.pts) - 1)
            )
        if self.kind in ("REGION", "LOOP") and len(self.pts) >= 3:
            if _HAS_SHAPELY:
                try:
                    poly = _ShapelyPolygon(self.pts)
                    if poly.is_valid and not poly.is_empty:
                        pt = _ShapelyPoint(px, py)
                        if margin_mm >= 0.0:
                            return bool(poly.contains(pt) or poly.boundary.distance(pt) <= margin_mm)
                        return bool(poly.contains(pt) and poly.boundary.distance(pt) >= abs(margin_mm))
                except Exception:  # noqa: BLE001
                    pass
            inside = _point_in_polygon(px, py, self.pts)
            d_edge = _min_dist_to_polygon_edges(px, py, self.pts)
            if margin_mm >= 0.0:
                return inside or d_edge <= margin_mm
            return inside and d_edge >= abs(margin_mm)
        return (self.x1 - margin_mm) <= px <= (self.x2 + margin_mm) and (
            self.y1 - margin_mm
        ) <= py <= (self.y2 + margin_mm)

    def contains_point(self, px: float, py: float, margin_mm: float = 0.0) -> bool:
        if not self._raw_contains_point(px, py, margin_mm=margin_mm):
            return False
        if self.cleared_by:
            req_clear_margin = -max(margin_mm, 0.0)
            if any(c._raw_contains_point(px, py, margin_mm=req_clear_margin) for c in self.cleared_by):
                return False
        return True


@dataclass(frozen=True)
class GerberAperture:
    code: str
    shape: str  # "C" | "R"
    w_mm: float
    h_mm: float
    hole_mm: float = 0.0

    @property
    def area_mm2(self) -> float:
        hole_area = math.pi * (self.hole_mm / 2.0) ** 2 if self.hole_mm > 0.0 else 0.0
        if self.shape == "C":
            r = self.w_mm / 2.0
            return max(0.0, math.pi * r * r - hole_area)
        return max(0.0, self.w_mm * self.h_mm - hole_area)


@dataclass(frozen=True)
class DrillHit:
    x_mm: float
    y_mm: float
    diameter_mm: float
    role: str  # "VIA" | "PTH" | "NPTH"
    source_file: str
    x2_mm: float | None = None
    y2_mm: float | None = None

    def dist_to_point(self, px: float, py: float) -> float:
        if self.x2_mm is not None and self.y2_mm is not None:
            return _point_to_segment_dist(px, py, self.x_mm, self.y_mm, self.x2_mm, self.y2_mm)
        return math.hypot(px - self.x_mm, py - self.y_mm)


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


def _sample_arc_points(
    x0: float,
    y0: float,
    x1: float,
    y1: float,
    i_off: float,
    j_off: float,
    clockwise: bool,
    steps: int = 24,
) -> list[tuple[float, float]]:
    cx = x0 + i_off
    cy = y0 + j_off
    r = math.hypot(x0 - cx, y0 - cy)
    if r <= 1e-6:
        return [(x1, y1)]
    a0 = math.atan2(y0 - cy, x0 - cx)
    a1 = math.atan2(y1 - cy, x1 - cx)
    full_circle = math.hypot(x1 - x0, y1 - y0) <= 1e-5 and (abs(i_off) > 1e-6 or abs(j_off) > 1e-6)
    if full_circle:
        sweep = -2.0 * math.pi if clockwise else 2.0 * math.pi
    elif clockwise:
        sweep = a1 - a0
        if sweep >= 0.0:
            sweep -= 2.0 * math.pi
    else:
        sweep = a1 - a0
        if sweep <= 0.0:
            sweep += 2.0 * math.pi
    n = max(4, int(round(abs(sweep) / (2.0 * math.pi) * steps)))
    pts: list[tuple[float, float]] = []
    for k in range(1, n + 1):
        ang = a0 + sweep * (k / n)
        pts.append((cx + r * math.cos(ang), cy + r * math.sin(ang)))
    pts[-1] = (x1, y1)
    return pts


def parse_gerber_shapes(text: str, layer_file: str) -> tuple[list[GerberShape], list[GerberShape]]:
    """Parse RS-274X flashes, RoundRect macros, multi-contour G36/G37 regions, strokes/arcs, `%SR*%` & `%LPC*%`."""
    no_comments = re.sub(r"G04[^*]*\*", "", text, flags=re.IGNORECASE)
    unit_scale = 1.0
    for blk_m in re.finditer(r"%([^%]*)%", no_comments):
        for sub_raw in blk_m.group(1).split("*"):
            su = sub_raw.strip().upper()
            if su == "MOIN":
                unit_scale = 25.4
            elif su == "MOMM":
                unit_scale = 1.0

    x_int, x_dec, y_int, y_dec = 4, 4, 4, 4
    trailing = False
    incremental = False
    apertures: dict[str, GerberAperture] = {}

    def _register_aperture(code_num: str, atype: str, params_raw: str, scale: float) -> None:
        code = f"D{code_num}"
        parts: list[float] = []
        for x in re.split(r"[Xx]", params_raw):
            if x.strip():
                try:
                    parts.append(float(x))
                except ValueError:
                    continue
        if atype == "C" and parts:
            d = parts[0] * scale
            hole = (parts[1] * scale) if len(parts) >= 2 else 0.0
            apertures[code] = GerberAperture(code=code, shape="C", w_mm=d, h_mm=d, hole_mm=hole)
        elif atype in ("R", "O") and parts:
            w = parts[0] * scale
            h = (parts[1] if len(parts) >= 2 else parts[0]) * scale
            hole = (parts[2] * scale) if len(parts) >= 3 else 0.0
            apertures[code] = GerberAperture(code=code, shape="R", w_mm=w, h_mm=h, hole_mm=hole)
        elif atype == "P" and parts:
            d = parts[0] * scale
            hole = (parts[3] * scale) if len(parts) >= 4 else 0.0
            apertures[code] = GerberAperture(code=code, shape="C", w_mm=d, h_mm=d, hole_mm=hole)
        elif "roundrect" in atype.lower() and len(parts) >= 5:
            cd = abs(parts[0]) * scale
            xs = [parts[1] * scale, parts[3] * scale, -parts[1] * scale, -parts[3] * scale]
            ys = [parts[2] * scale, parts[4] * scale, -parts[2] * scale, -parts[4] * scale]
            w = (max(xs) - min(xs)) + cd
            h = (max(ys) - min(ys)) + cd
            apertures[code] = GerberAperture(code=code, shape="R", w_mm=w, h_mm=h)
        elif parts:
            d = abs(parts[0]) * scale
            apertures[code] = GerberAperture(code=code, shape="R", w_mm=max(d, 0.1), h_mm=max(d, 0.1))
        else:
            apertures[code] = GerberAperture(code=code, shape="R", w_mm=0.2, h_mm=0.2)

    cur_header_scale = unit_scale

    def _ext_block_repl(match: re.Match[str]) -> str:
        nonlocal trailing, incremental, x_int, x_dec, y_int, y_dec, cur_header_scale
        tokens_out: list[str] = []
        for sub_raw in match.group(1).split("*"):
            st = sub_raw.strip()
            if not st:
                continue
            su = st.upper()
            if su == "MOIN":
                cur_header_scale = 25.4
                tokens_out.append("__UNIT_25.4__")
                continue
            if su == "MOMM":
                cur_header_scale = 1.0
                tokens_out.append("__UNIT_1.0__")
                continue
            fs_m = re.match(r"^FS([LT])([AI])X(\d)(\d)Y(\d)(\d)$", su)
            if fs_m:
                trailing = fs_m.group(1) == "T"
                incremental = fs_m.group(2) == "I"
                x_int, x_dec = int(fs_m.group(3)), int(fs_m.group(4))
                y_int, y_dec = int(fs_m.group(5)), int(fs_m.group(6))
                continue
            add_m = re.match(r"^ADD(\d+)([A-Za-z0-9_.-]+)(?:,(.*))?$", st)
            if add_m:
                _register_aperture(add_m.group(1), add_m.group(2), add_m.group(3) or "", cur_header_scale)
                continue
            if su.startswith("LPC"):
                tokens_out.append("__POL_CLEAR__")
                continue
            if su.startswith("LPD"):
                tokens_out.append("__POL_DARK__")
                continue
            sr_m = re.match(
                r"^SR(?:X(\d+))?(?:Y(\d+))?(?:I([+-]?\d+(?:\.\d+)?))?(?:J([+-]?\d+(?:\.\d+)?))?$",
                su,
            )
            if sr_m:
                nx = int(sr_m.group(1) or 1)
                ny = int(sr_m.group(2) or 1)
                dx = float(sr_m.group(3) or 0.0) * cur_header_scale
                dy = float(sr_m.group(4) or 0.0) * cur_header_scale
                tokens_out.append(f"__SR_{nx}_{ny}_{dx}_{dy}__")
        return (" " + "* ".join(tokens_out) + "* ") if tokens_out else ""

    body = re.sub(r"%([^%]*)%", _ext_block_repl, no_comments)
    raw_events: list[GerberShape] = []
    loops: list[GerberShape] = []
    pending_stroke_chains: list[list[tuple[float, float]]] = []

    cur_ap: GerberAperture | None = None
    cur_x = 0.0
    cur_y = 0.0
    cur_op = "01"
    interp_mode = "G01"
    in_region = False
    dark = True
    sr_nx, sr_ny, sr_dx, sr_dy = 1, 1, 0.0, 0.0
    region_pts: list[tuple[float, float]] = []
    region_contours: list[list[tuple[float, float]]] = []
    stroke_pts: list[tuple[float, float]] = []

    def _translate_shape(sh: GerberShape, ox: float, oy: float) -> GerberShape:
        if abs(ox) <= 1e-9 and abs(oy) <= 1e-9:
            return sh
        return GerberShape(
            kind=sh.kind,
            x1=sh.x1 + ox,
            y1=sh.y1 + oy,
            x2=sh.x2 + ox,
            y2=sh.y2 + oy,
            cx=sh.cx + ox,
            cy=sh.cy + oy,
            area_mm2=sh.area_mm2,
            layer_file=sh.layer_file,
            dark=sh.dark,
            stroke_r_mm=sh.stroke_r_mm,
            pts=tuple((px + ox, py + oy) for px, py in sh.pts),
            cleared_by=tuple(_translate_shape(c, ox, oy) for c in sh.cleared_by),
        )

    def _emit_with_sr(sh: GerberShape, target: list[GerberShape]) -> None:
        total_rep = max(1, sr_nx) * max(1, sr_ny)
        if total_rep == 1 or total_rep > 400:
            target.append(sh)
            return
        for ix in range(sr_nx):
            for iy in range(sr_ny):
                target.append(_translate_shape(sh, ix * sr_dx, iy * sr_dy))

    def _make_poly_shape(pts: list[tuple[float, float]], kind: str, is_dark: bool) -> GerberShape | None:
        if len(pts) < 3:
            return None
        xs = [p[0] for p in pts]
        ys = [p[1] for p in pts]
        x1, x2 = min(xs), max(xs)
        y1, y2 = min(ys), max(ys)
        poly_area = _polygon_area_mm2(pts)
        bbox_area = max(0.0, (x2 - x1) * (y2 - y1))
        area = poly_area if poly_area > 1e-6 else bbox_area
        if area <= 1e-6:
            return None
        return GerberShape(
            kind=kind,
            x1=x1,
            y1=y1,
            x2=x2,
            y2=y2,
            cx=(x1 + x2) / 2.0,
            cy=(y1 + y2) / 2.0,
            area_mm2=area,
            layer_file=layer_file,
            dark=is_dark,
            pts=tuple(pts),
        )

    def _flush_loop(pts: list[tuple[float, float]], target: list[GerberShape], kind: str) -> None:
        sh = _make_poly_shape(pts, kind, dark)
        if sh is not None:
            _emit_with_sr(sh, target)

    def _flush_stroke_chain() -> None:
        nonlocal stroke_pts
        if len(stroke_pts) >= 3 and math.hypot(stroke_pts[0][0] - stroke_pts[-1][0], stroke_pts[0][1] - stroke_pts[-1][1]) <= 0.05:
            _flush_loop(stroke_pts, loops, "LOOP")
        elif len(stroke_pts) >= 2:
            pending_stroke_chains.append(list(stroke_pts))
        stroke_pts = []

    def _flush_region_block() -> None:
        nonlocal region_pts, region_contours
        if len(region_pts) >= 3:
            region_contours.append(list(region_pts))
        region_pts = []
        if not region_contours:
            return
        if len(region_contours) == 1:
            _flush_loop(region_contours[0], raw_events, "REGION")
            region_contours = []
            return
        built = [s for s in (_make_poly_shape(c, "REGION", dark) for c in region_contours) if s is not None]
        region_contours = []
        if not built:
            return
        built.sort(key=lambda s: s.area_mm2, reverse=True)
        holes_by_parent: dict[int, list[GerberShape]] = defaultdict(list)
        depths: list[int] = []
        for i, child in enumerate(built):
            sample_pt = child.pts[0] if child.pts else (child.cx, child.cy)
            enclosing = [
                j
                for j in range(i)
                if built[j].x1 <= sample_pt[0] <= built[j].x2
                and built[j].y1 <= sample_pt[1] <= built[j].y2
                and _point_in_polygon(sample_pt[0], sample_pt[1], built[j].pts)
            ]
            d = len(enclosing)
            depths.append(d)
            if d % 2 == 1 and enclosing:
                parent_idx = enclosing[-1]
                holes_by_parent[parent_idx].append(
                    GerberShape(
                        kind="REGION",
                        x1=child.x1,
                        y1=child.y1,
                        x2=child.x2,
                        y2=child.y2,
                        cx=child.cx,
                        cy=child.cy,
                        area_mm2=child.area_mm2,
                        layer_file=layer_file,
                        dark=False,
                        pts=child.pts,
                    )
                )
        for i, sh in enumerate(built):
            if depths[i] % 2 == 1:
                continue
            holes = holes_by_parent.get(i, [])
            if holes:
                net_area = max(0.0, sh.area_mm2 - sum(h.area_mm2 for h in holes))
                sh = GerberShape(
                    kind=sh.kind,
                    x1=sh.x1,
                    y1=sh.y1,
                    x2=sh.x2,
                    y2=sh.y2,
                    cx=sh.cx,
                    cy=sh.cy,
                    area_mm2=net_area,
                    layer_file=sh.layer_file,
                    dark=sh.dark,
                    pts=sh.pts,
                    cleared_by=tuple(holes),
                )
            _emit_with_sr(sh, raw_events)

    # Aperture codes in RS-274X are ALWAYS >= D10 (never D01/D02/D03!)
    ap_select_re = re.compile(r"^(?:G54)?(D(?:[1-9]\d|[1-9]\d{2,}))$")
    coord_re = re.compile(
        r"^(?:(G0?[123]))?(?:X([+-]?\d+(?:\.\d+)?))?(?:Y([+-]?\d+(?:\.\d+)?))?(?:I([+-]?\d+(?:\.\d+)?))?(?:J([+-]?\d+(?:\.\d+)?))?(?:D0?([123]))?$"
    )

    for raw_stmt in body.replace("\r", "").replace("\n", "").split("*"):
        stmt = raw_stmt.strip()
        if not stmt or stmt.startswith("G04"):
            continue
        if stmt.startswith("__UNIT_") and stmt.endswith("__"):
            unit_scale = float(stmt[7:-2])
            continue
        if stmt.startswith("__SR_") and stmt.endswith("__"):
            sr_parts = stmt[5:-2].split("_")
            if len(sr_parts) == 4:
                sr_nx, sr_ny = int(sr_parts[0]), int(sr_parts[1])
                sr_dx, sr_dy = float(sr_parts[2]), float(sr_parts[3])
            continue
        if stmt == "__POL_CLEAR__":
            if in_region:
                _flush_region_block()
            dark = False
            continue
        if stmt == "__POL_DARK__":
            if in_region:
                _flush_region_block()
            dark = True
            continue
        if stmt == "G36":
            in_region = True
            region_pts = []
            region_contours = []
            continue
        if stmt == "G37":
            _flush_region_block()
            in_region = False
            continue
        if stmt == "G90":
            incremental = False
            continue
        if stmt == "G91":
            incremental = True
            continue
        if stmt in ("G74", "G75", "M02", "M00"):
            if stmt in ("M02", "M00") and stroke_pts:
                _flush_stroke_chain()
            continue

        ap_m = ap_select_re.match(stmt)
        if ap_m:
            if stroke_pts:
                _flush_stroke_chain()
            cur_ap = apertures.get(ap_m.group(1))
            continue

        if stmt in ("G01", "G02", "G03", "G1", "G2", "G3"):
            interp_mode = f"G0{stmt[-1]}"
            continue

        cm = coord_re.match(stmt)
        if cm and any(g is not None for g in cm.groups()):
            prev_x, prev_y = cur_x, cur_y
            if cm.group(1) is not None:
                interp_mode = f"G0{cm.group(1)[-1]}"
            if cm.group(2) is not None:
                dx = _scale_gerber_coord(cm.group(2), x_int, x_dec, trailing, unit_scale)
                cur_x = (cur_x + dx) if incremental else dx
            if cm.group(3) is not None:
                dy = _scale_gerber_coord(cm.group(3), y_int, y_dec, trailing, unit_scale)
                cur_y = (cur_y + dy) if incremental else dy
            i_off = (
                _scale_gerber_coord(cm.group(4), x_int, x_dec, trailing, unit_scale)
                if cm.group(4) is not None
                else 0.0
            )
            j_off = (
                _scale_gerber_coord(cm.group(5), y_int, y_dec, trailing, unit_scale)
                if cm.group(5) is not None
                else 0.0
            )
            if cm.group(6) is not None:
                cur_op = cm.group(6).zfill(2)

            if in_region:
                if cur_op == "02":
                    if len(region_pts) >= 3:
                        region_contours.append(list(region_pts))
                    region_pts = [(cur_x, cur_y)]
                elif cur_op == "01":
                    if not region_pts:
                        region_pts = [(prev_x, prev_y)]
                    if interp_mode in ("G02", "G03") and (abs(i_off) > 1e-6 or abs(j_off) > 1e-6):
                        region_pts.extend(
                            _sample_arc_points(prev_x, prev_y, cur_x, cur_y, i_off, j_off, interp_mode == "G02")
                        )
                    else:
                        region_pts.append((cur_x, cur_y))
            else:
                if cur_op == "03" and cur_ap is not None:
                    hw = cur_ap.w_mm / 2.0
                    hh = cur_ap.h_mm / 2.0
                    hole_clear: tuple[GerberShape, ...] = ()
                    if cur_ap.hole_mm > 0.0:
                        hr = cur_ap.hole_mm / 2.0
                        hole_clear = (
                            GerberShape(
                                kind="FLASH_C",
                                x1=cur_x - hr,
                                y1=cur_y - hr,
                                x2=cur_x + hr,
                                y2=cur_y + hr,
                                cx=cur_x,
                                cy=cur_y,
                                area_mm2=math.pi * hr * hr,
                                layer_file=layer_file,
                                dark=False,
                            ),
                        )
                    _emit_with_sr(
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
                            cleared_by=hole_clear,
                        ),
                        raw_events,
                    )
                elif cur_op == "02":
                    if stroke_pts:
                        _flush_stroke_chain()
                    stroke_pts = [(cur_x, cur_y)]
                elif cur_op == "01":
                    if not stroke_pts:
                        stroke_pts = [(prev_x, prev_y)]
                    seg_pts: list[tuple[float, float]]
                    if interp_mode in ("G02", "G03") and (abs(i_off) > 1e-6 or abs(j_off) > 1e-6):
                        arc_pts = _sample_arc_points(
                            prev_x, prev_y, cur_x, cur_y, i_off, j_off, interp_mode == "G02"
                        )
                        stroke_pts.extend(arc_pts)
                        seg_pts = [(prev_x, prev_y), *arc_pts]
                    else:
                        stroke_pts.append((cur_x, cur_y))
                        seg_pts = [(prev_x, prev_y), (cur_x, cur_y)]

                    if cur_ap is not None:
                        r = max(cur_ap.w_mm, cur_ap.h_mm) / 2.0
                        sxs = [pt[0] for pt in seg_pts]
                        sys_ = [pt[1] for pt in seg_pts]
                        plen = sum(
                            math.hypot(seg_pts[k + 1][0] - seg_pts[k][0], seg_pts[k + 1][1] - seg_pts[k][1])
                            for k in range(len(seg_pts) - 1)
                        )
                        cap_area = plen * (2.0 * r) + math.pi * r * r
                        _emit_with_sr(
                            GerberShape(
                                kind="STROKE",
                                x1=min(sxs) - r,
                                y1=min(sys_) - r,
                                x2=max(sxs) + r,
                                y2=max(sys_) + r,
                                cx=(min(sxs) + max(sxs)) / 2.0,
                                cy=(min(sys_) + max(sys_)) / 2.0,
                                area_mm2=cap_area,
                                layer_file=layer_file,
                                dark=dark,
                                stroke_r_mm=r,
                                pts=tuple(seg_pts),
                            ),
                            raw_events,
                        )

    if stroke_pts:
        _flush_stroke_chain()
    if in_region:
        _flush_region_block()

    # Stitch segment-by-segment D02+D01 stroke edges sharing endpoints (e.g. .GKO outlines & internal slots)
    if pending_stroke_chains and len(pending_stroke_chains) <= 2000:
        used_chain = [False] * len(pending_stroke_chains)
        for start_idx in range(len(pending_stroke_chains)):
            if used_chain[start_idx]:
                continue
            used_chain[start_idx] = True
            chain = list(pending_stroke_chains[start_idx])
            progressed = True
            while progressed:
                progressed = False
                if len(chain) >= 4 and math.hypot(chain[0][0] - chain[-1][0], chain[0][1] - chain[-1][1]) <= 0.03:
                    break
                for j in range(len(pending_stroke_chains)):
                    if used_chain[j]:
                        continue
                    cand = pending_stroke_chains[j]
                    if math.hypot(chain[-1][0] - cand[0][0], chain[-1][1] - cand[0][1]) <= 0.03:
                        chain.extend(cand[1:])
                        used_chain[j] = True
                        progressed = True
                        break
                    if math.hypot(chain[-1][0] - cand[-1][0], chain[-1][1] - cand[-1][1]) <= 0.03:
                        chain.extend(reversed(cand[:-1]))
                        used_chain[j] = True
                        progressed = True
                        break
                    if math.hypot(chain[0][0] - cand[-1][0], chain[0][1] - cand[-1][1]) <= 0.03:
                        chain = list(cand[:-1]) + chain
                        used_chain[j] = True
                        progressed = True
                        break
                    if math.hypot(chain[0][0] - cand[0][0], chain[0][1] - cand[0][1]) <= 0.03:
                        chain = list(reversed(cand[1:])) + chain
                        used_chain[j] = True
                        progressed = True
                        break
            if len(chain) >= 3 and math.hypot(chain[0][0] - chain[-1][0], chain[0][1] - chain[-1][1]) <= 0.05:
                _flush_loop(chain, loops, "LOOP")

    # Compose %LPC*% clear-polarity cutouts onto all earlier overlapping dark shapes
    active_dark: list[GerberShape] = []
    for idx, ev in enumerate(raw_events):
        if not ev.dark:
            continue
        # ev.cleared_by already contains intrinsic aperture holes (whose area is ALREADY excluded from ev.area_mm2).
        # Only subtract *subsequent* %LPC*% clear shapes from ev.area_mm2 to avoid double-subtracting aperture holes!
        subsequent_clears: list[GerberShape] = []
        for later in raw_events[idx + 1 :]:
            if not later.dark and not (
                later.x2 < ev.x1 or ev.x2 < later.x1 or later.y2 < ev.y1 or ev.y2 < later.y1
            ):
                subsequent_clears.append(later)
        if subsequent_clears:
            all_clears = list(ev.cleared_by) + subsequent_clears
            clear_area_sum = sum(
                min(c.area_mm2, max(0.0, min(ev.x2, c.x2) - max(ev.x1, c.x1)) * max(0.0, min(ev.y2, c.y2) - max(ev.y1, c.y1)))
                for c in subsequent_clears
            )
            adj_area = max(0.0, ev.area_mm2 - clear_area_sum)
            active_dark.append(
                GerberShape(
                    kind=ev.kind,
                    x1=ev.x1,
                    y1=ev.y1,
                    x2=ev.x2,
                    y2=ev.y2,
                    cx=ev.cx,
                    cy=ev.cy,
                    area_mm2=adj_area,
                    layer_file=ev.layer_file,
                    dark=True,
                    stroke_r_mm=ev.stroke_r_mm,
                    pts=ev.pts,
                    cleared_by=tuple(all_clears),
                )
            )
        else:
            active_dark.append(ev)

    return active_dark, loops


def _norm_tool_id(raw_tool: str) -> str:
    m = re.match(r"^T0*(\d+)$", raw_tool.strip(), re.IGNORECASE)
    return f"T{int(m.group(1)):02d}" if m else raw_tool.strip().upper()


def parse_excellon_drills_text(text: str, filename: str) -> list[DrillHit]:
    """Parse Excellon drill stream supporting METRIC/INCH, M71/M72, LZ/TZ, FILE_FORMAT, modal X/Y & G85 slots."""
    name_u = filename.upper()
    default_role = "NPTH" if "NPTH" in name_u else ("VIA" if "VIA" in name_u else "PTH")

    unit_scale = 1.0
    unit_explicit = False
    int_digits, dec_digits = 3, 3
    has_explicit_format = False
    trailing_zeros_omitted = False
    raw_tools: dict[str, tuple[float, bool, str]] = {}  # tool -> (raw_diam, scaled_already, role)
    cur_section_role = default_role
    hits: list[DrillHit] = []
    cur_tool: str | None = None
    cur_x = 0.0
    cur_y = 0.0

    def _tool_diam_mm(tid: str) -> float:
        d, scaled, _ = raw_tools[tid]
        return d if scaled else (d * unit_scale)

    def _tool_role(tid: str) -> str:
        return raw_tools[tid][2]

    def _parse_coord(raw: str) -> float:
        s = raw.strip()
        sign = -1.0 if s.startswith("-") else 1.0
        if s.startswith(("+", "-")):
            s = s[1:]
        if not s:
            return 0.0
        if "." in s:
            return sign * float(s) * unit_scale
        if trailing_zeros_omitted:
            s = s.ljust(int_digits + dec_digits, "0")
        return sign * (int(s) / float(10**dec_digits)) * unit_scale

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(";"):
            up_c = line.upper()
            if "TYPE=NON_PLATED" in up_c or "NON-PLATED" in up_c:
                cur_section_role = "NPTH"
            elif "TYPE=PLATED" in up_c:
                cur_section_role = default_role
            ff = re.search(r"FILE_FORMAT\s*=\s*(\d+)\s*:\s*(\d+)", line, re.IGNORECASE)
            if ff:
                int_digits, dec_digits = int(ff.group(1)), int(ff.group(2))
                has_explicit_format = True
            continue

        if line.upper() in ("M71", "M72"):
            unit_scale = 25.4 if line.upper() == "M72" else 1.0
            unit_explicit = True
            if not has_explicit_format:
                int_digits, dec_digits = (2, 4) if unit_scale == 25.4 else (3, 3)
            continue

        u_m = re.match(r"^(METRIC|INCH)(?:,(LZ|TZ))?(?:,(0+)\.(0+))?", line, re.IGNORECASE)
        if u_m:
            unit_scale = 25.4 if u_m.group(1).upper() == "INCH" else 1.0
            unit_explicit = True
            if u_m.group(3) and u_m.group(4):
                int_digits, dec_digits = len(u_m.group(3)), len(u_m.group(4))
                has_explicit_format = True
            elif not has_explicit_format:
                int_digits, dec_digits = (2, 4) if unit_scale == 25.4 else (3, 3)
            if u_m.group(2):
                # Excellon LZ = Leading Zeros kept (trailing zeros omitted -> right-pad to I+D digits)
                trailing_zeros_omitted = u_m.group(2).upper() == "LZ"
            continue

        tdef = re.match(r"^(T\d+)(?:[FS][0-9.]+)*C(\d+(?:\.\d+)?|\.\d+)", line, re.IGNORECASE)
        if tdef:
            tid = _norm_tool_id(tdef.group(1))
            try:
                val = float(tdef.group(2))
            except ValueError:
                continue
            raw_tools[tid] = (val * unit_scale if unit_explicit else val, unit_explicit, cur_section_role)
            continue

        tsel = re.match(r"^(T\d+)$", line, re.IGNORECASE)
        if tsel:
            tid = _norm_tool_id(tsel.group(1))
            if tid in raw_tools:
                cur_tool = tid
            continue

        # G85 slot supporting full or single-axis coordinates: [X..] [Y..] G85 [X..] [Y..]
        slot_m = re.match(
            r"^(?:X([+-]?[0-9.]+))?(?:Y([+-]?[0-9.]+))?G85(?:X([+-]?[0-9.]+))?(?:Y([+-]?[0-9.]+))?$",
            line,
            re.IGNORECASE,
        )
        if slot_m and cur_tool is not None and (slot_m.group(3) is not None or slot_m.group(4) is not None):
            try:
                x1 = _parse_coord(slot_m.group(1)) if slot_m.group(1) is not None else cur_x
                y1 = _parse_coord(slot_m.group(2)) if slot_m.group(2) is not None else cur_y
                x2 = _parse_coord(slot_m.group(3)) if slot_m.group(3) is not None else x1
                y2 = _parse_coord(slot_m.group(4)) if slot_m.group(4) is not None else y1
            except ValueError:
                continue
            cur_x, cur_y = x2, y2
            hits.append(
                DrillHit(
                    x_mm=x1,
                    y_mm=y1,
                    x2_mm=x2,
                    y2_mm=y2,
                    diameter_mm=_tool_diam_mm(cur_tool),
                    role=_tool_role(cur_tool),
                    source_file=filename,
                )
            )
            continue

        xy = re.match(r"^(?:X([+-]?[0-9.]+))?(?:Y([+-]?[0-9.]+))?$", line, re.IGNORECASE)
        if xy and (xy.group(1) is not None or xy.group(2) is not None) and cur_tool is not None:
            try:
                nx = _parse_coord(xy.group(1)) if xy.group(1) is not None else cur_x
                ny = _parse_coord(xy.group(2)) if xy.group(2) is not None else cur_y
            except ValueError:
                continue
            cur_x, cur_y = nx, ny
            hits.append(
                DrillHit(
                    x_mm=cur_x,
                    y_mm=cur_y,
                    diameter_mm=_tool_diam_mm(cur_tool),
                    role=_tool_role(cur_tool),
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


def _bboxes_overlap(
    a: tuple[float, float, float, float] | None,
    b: tuple[float, float, float, float] | None,
) -> bool:
    if a is None or b is None:
        return True
    return not (a[2] < b[0] or b[2] < a[0] or a[3] < b[1] or b[3] < a[1])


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
        "malformed_pcb_wal_lines": 0,
    }

    comp_by_des = {c.designator: c for c in snapshot.authoritative_components() if c.designator}
    pcb_comp_by_des = {c.designator: c for c in snapshot.pcb_components if c.designator}
    pads_by_des: dict[str, list[PlacedPad]] = defaultdict(list)
    for pad in snapshot.placed_pads:
        if pad.designator and not pad.is_free_pad:
            pads_by_des[pad.designator].append(pad)

    reported_dnp_fill_des: set[str] = set()
    for pad in snapshot.placed_pads:
        p = pad.raw_payload
        des = pad.designator
        net = pad.net_name or None
        comp = comp_by_des.get(des)
        pcomp = pcb_comp_by_des.get(des) or comp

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
        is_pure_tht_comp = (comp is not None and comp.mount_type == "THT") or bool(p.get("isPogo"))
        is_nopaste_pad = is_dnp_comp or is_pure_tht_comp or pad.has_real_hole or pad.is_concentric_tht_pad

        # CAM-02A: DNP or pure-THT component whose embedded footprint contains hardcoded layerId=7/8 paste FILLs
        if (is_dnp_comp or is_pure_tht_comp) and pad.footprint_paste_fill_count > 0 and des not in reported_dnp_fill_des:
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

        # CAM-02B: SMD-layer pad requiring 0 paste without -3937.008 closure
        if pad.layer_id in (1, 2) and is_nopaste_pad:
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

        # CAM-02C & CAM-03: Populated SMD pads missing paste + Large EP (>=2.0 mm²) / HotRod segmentation
        if (
            pad.layer_id in (1, 2)
            and not is_nopaste_pad
            and not pad.is_free_pad
            and pad.width_mm > 0
            and pad.height_mm > 0
        ):
            # Intrinsic physical dimensions (invariant under component/pad rotation!)
            iw_mm, ih_mm = pad.width_mm, pad.height_mm
            area = iw_mm * ih_mm
            long_side = max(iw_mm, ih_mm)
            short_side = min(iw_mm, ih_mm)
            aspect = long_side / short_side if short_side > 0 else 0.0
            exp = pad.top_paste_expansion if pad.layer_id == 1 else pad.bottom_paste_expansion

            # Per-pad overlap count is authoritative; total footprint fill count must not mask a pad with zero paste.
            per_pad_fills = pad.overlapping_paste_fill_count
            zero_paste = _is_paste_disabled(exp) and per_pad_fills == 0 and not bool(p.get("pasteSegmented", False))
            is_populated_smd_part = (
                (comp is None or (comp.add_into_bom and comp.add_into_pcb and comp.mount_type == "SMD"))
                and bool(des)
                and not des.upper().startswith(PROBE_FIDUCIAL_PREFIXES)
            )
            is_ic_or_mos = des.upper().startswith(("U", "IC", "Q"))
            is_large_ep_geom = is_ic_or_mos and area >= 2.0
            is_hotrod_geom = (
                des.upper().startswith(("U", "IC"))
                and long_side >= 2.5
                and 0.15 <= short_side <= 0.65
                and aspect >= 5.5
            )

            if is_populated_smd_part and area >= 0.02 and zero_paste:
                counts["paste_violations"] += 1
                findings.append(
                    Finding(
                        rule_id="CAM-02-MISSING-PASTE",
                        severity="P0",
                        category="missing_ep_paste" if (is_large_ep_geom or is_hotrod_geom) else "missing_smd_paste",
                        message=(
                            f"Populated SMD pad {des}.{pad.pad_num} ({iw_mm:.2f}x{ih_mm:.2f} mm) "
                            "has pad paste closed (-3937.008) with 0 overlapping paste FILL windows!"
                        ),
                        location=pad.source_file,
                        designator=des or None,
                        net=net,
                    )
                )
            elif is_large_ep_geom or is_hotrod_geom:
                segmented_by_fills = _is_paste_disabled(exp) and per_pad_fills >= 2
                segmented_flag = bool(p.get("pasteSegmented", False)) or segmented_by_fills
                if _is_paste_disabled(exp) and pad.overlapping_paste_fill_area_mm2 > 0.0 and area > 0.0:
                    paste_ratio = pad.overlapping_paste_fill_area_mm2 / area
                elif p.get("pasteCoverageRatio") is not None:
                    paste_ratio = _safe_float(p.get("pasteCoverageRatio"), 1.0)
                elif not _is_paste_disabled(exp) and area > 0.0:
                    exp_mm = _safe_float(exp, 0.0) * MIL_TO_MM
                    paste_ratio = (max(0.0, iw_mm + 2.0 * exp_mm) * max(0.0, ih_mm + 2.0 * exp_mm)) / area
                else:
                    paste_ratio = 1.0

                fill_ratio_bad_ep = (
                    pad.overlapping_paste_fill_area_mm2 > 0.0 and (paste_ratio > 0.80 or paste_ratio < 0.20)
                )
                fill_ratio_bad_hr = (
                    pad.overlapping_paste_fill_area_mm2 > 0.0 and (paste_ratio > 0.90 or paste_ratio < 0.20)
                )
                if (is_large_ep_geom and ((not segmented_flag and paste_ratio > 0.80) or fill_ratio_bad_ep)) or (
                    is_hotrod_geom and ((not segmented_flag and paste_ratio > 0.85) or fill_ratio_bad_hr)
                ):
                    counts["ep_hotrod_violations"] += 1
                    kind = "HotRod slender power bar" if is_hotrod_geom else "Large thermal EP"
                    findings.append(
                        Finding(
                            rule_id="CAM-03",
                            severity="P0",
                            category="paste_segmentation",
                            message=(
                                f"{kind} on {des}.{pad.pad_num} ({iw_mm:.2f}x{ih_mm:.2f} mm, "
                                f"area={area:.2f} mm², paste_ratio={paste_ratio:.0%}) lacks compliant segmented layerId=7/8 paste windows."
                            ),
                            location=pad.source_file,
                            designator=des or None,
                            net=net,
                            evidence={
                                "record_id": pad.record_id,
                                "w_mm": round(iw_mm, 3),
                                "h_mm": round(ih_mm, 3),
                                "area_mm2": round(area, 3),
                                "paste_ratio": round(paste_ratio, 3),
                            },
                        )
                    )

    # 2. Per-PCB document checks
    for doc in snapshot.pcb_documents():
        if doc.malformed_lines:
            counts["malformed_pcb_wal_lines"] += len(doc.malformed_lines)
            findings.append(
                Finding(
                    rule_id="CAM-WAL-01",
                    severity="P0",
                    category="wal_format",
                    message=f"{len(doc.malformed_lines)} malformed WAL line(s) in {doc.source_file}.",
                    location=doc.source_file,
                    evidence={"lines": doc.malformed_lines[:10]},
                )
            )

        for rule_rec in doc.by_type("RULE"):
            if "copperRegion" not in rule_rec.record_id:
                continue
            rctx = rule_rec.payload.get("ruleContext") or {}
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

        pours = doc.by_type("POUR") + doc.by_type("COPPER_AREA")
        seen_orders: dict[tuple[Any, int], str] = {}
        pours_by_layer: dict[Any, list[tuple[int, str, str, str, tuple[float, float, float, float] | None]]] = (
            defaultdict(list)
        )

        for rec in pours:
            p = rec.payload
            net = str(p.get("netName") or p.get("net") or "").strip()
            name = str(p.get("name") or rec.record_id)
            layer_id = p.get("layerId")
            is_power = _is_power_pour_net(net, name)

            track_mode = p.get("trackConnectMode")
            pad_mode = p.get("singleLayerPadModel")
            if is_power and (
                (track_mode is not None and int(_safe_float(track_mode, -1.0)) != 0)
                or (pad_mode is not None and int(_safe_float(pad_mode, -1.0)) != 1)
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
                pbbox = _polygon_path_bbox_mil(p.get("path"))
                pours_by_layer[layer_id].append((ord_int, net, name, rec.record_id, pbbox))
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

        def _bbox_area(b: tuple[float, float, float, float] | None) -> float:
            if b is None:
                return 0.0
            return max(0.0, (b[2] - b[0]) * (b[3] - b[1]))

        for layer_id, plist in pours_by_layer.items():
            gnd_items = [(o, pb, _bbox_area(pb)) for o, net, _, _, pb in plist if net.upper() in FLOOD_GND_NETS]
            if not gnd_items:
                continue
            for o, net, name, rid, pbbox in plist:
                if net.upper() in FLOOD_GND_NETS:
                    continue
                p_area = _bbox_area(pbbox)
                overlapping_gnds = [
                    go
                    for go, gbbox, g_area in gnd_items
                    if _bboxes_overlap(pbbox, gbbox) and (pbbox is None or gbbox is None or g_area >= p_area)
                ]
                if overlapping_gnds and o > min(overlapping_gnds):
                    min_gnd_order = min(overlapping_gnds)
                    counts["pour_connect_violations"] += 1
                    findings.append(
                        Finding(
                            rule_id="CAM-04",
                            severity="P0",
                            category="copper_pour_order",
                            message=(
                                f"Local pour '{name}' (net='{net}', order={o}) on layer {layer_id} has higher "
                                f"order than overlapping GND/PGND pour (min_gnd_order={min_gnd_order}) — GND will swallow it."
                            ),
                            location=doc.source_file,
                            net=net or None,
                            evidence={"record_id": rid, "order": o, "min_gnd_order": min_gnd_order},
                            autofix_supported=True,
                        )
                    )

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
                and (bool(p.get("valueVisible")) or bool(p.get("keyVisible")))
                and (p.get("mirror") is True or p.get("isMirror") is True)
            ):
                counts["bottom_silk_mirror_violations"] += 1
                findings.append(
                    Finding(
                        rule_id="CAM-06",
                        severity="P0",
                        category="silkscreen",
                        message=(
                            f"Bottom silkscreen visible ATTR '{p.get('value') or p.get('key') or ''}' ({rec.record_id}) has "
                            "mirror=true (causes double-mirror inverted RefDes/value text)."
                        ),
                        location=doc.source_file,
                        evidence={"record_id": rec.record_id, "value": p.get("value")},
                        autofix_supported=True,
                    )
                )

        # 2d. CAM-08: Structural LAYER_PHYS stackup symmetry (excluding silkscreen/mask/paste IDs 3..8)
        def _is_non_structural_layer_phys(rid: str) -> bool:
            dec = _decode_possible_json(rid)
            return (
                isinstance(dec, list)
                and len(dec) >= 2
                and dec[0] == "LAYER_PHYS"
                and dec[1] in NON_STRUCTURAL_LAYER_IDS
            )

        structural_candidates = [
            r for r in doc.by_type("LAYER_PHYS") if not _is_non_structural_layer_phys(str(r.record_id))
        ]
        if any(_safe_float(r.payload.get("thickness"), 0.0) > 0.0 for r in structural_candidates):
            phys_recs = sorted(structural_candidates, key=lambda r: _safe_float(r.payload.get("zIndex"), 0.0))
        else:
            phys_recs = []
        if len(phys_recs) >= 3:
            thicknesses = [_safe_float(r.payload.get("thickness"), 0.0) for r in phys_recs]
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

        # 2f. CAM-13-VIA-IN-PAD (exact rotated pad frame & intrinsic < 2.0 mm² filter) & CAM-14-JLCPCB-ECON
        min_econ_drill_mm = 0.295 if active_cu_layers <= 2 else 0.195
        smd_signal_pads: list[tuple[PlacedPad, float, float, float, float, float]] = []
        for pad in snapshot.placed_pads:
            if (
                pad.source_file != doc.source_file
                or pad.is_free_pad
                or pad.has_real_hole
                or pad.is_concentric_tht_pad
                or pad.layer_id not in (1, 2)
            ):
                continue
            pcomp = pcb_comp_by_des.get(pad.designator) or comp_by_des.get(pad.designator)
            if pcomp is not None and (not pcomp.add_into_bom or pcomp.mount_type != "SMD"):
                continue
            if (pad.width_mm * pad.height_mm) >= 2.0:
                continue
            wdeg = _pad_world_angle_deg(pad, pcomp)
            smd_signal_pads.append(
                (pad, pad.world_x_mil * MIL_TO_MM, pad.world_y_mil * MIL_TO_MM, pad.width_mm, pad.height_mm, wdeg)
            )

        econ_via_warned = False
        for vrec in doc.by_type("VIA"):
            vp = vrec.payload
            vx_raw = vp.get("centerX") if vp.get("centerX") is not None else vp.get("x")
            vy_raw = vp.get("centerY") if vp.get("centerY") is not None else vp.get("y")
            if vx_raw is None or vy_raw is None:
                continue
            vx_mm = _safe_float(vx_raw) * MIL_TO_MM
            vy_mm = _safe_float(vy_raw) * MIL_TO_MM
            hole_mm = _safe_float(vp.get("holeDiameter", vp.get("drill"))) * MIL_TO_MM
            via_r_mm = max(hole_mm / 2.0 - 0.02, 0.0)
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
                for pad, px_mm, py_mm, pw_mm, ph_mm, wdeg in smd_signal_pads:
                    if _dist_point_to_oriented_rect_mm(vx_mm, vy_mm, px_mm, py_mm, pw_mm, ph_mm, wdeg) <= via_r_mm:
                        counts["via_in_pad_violations"] += 1
                        findings.append(
                            Finding(
                                rule_id="CAM-13-VIA-IN-PAD",
                                severity="P0",
                                category="via_in_pad",
                                message=(
                                    f"Via ({vrec.record_id}) encroaches on SMD signal pad {pad.designator}.{pad.pad_num} "
                                    f"on {active_cu_layers}-layer board (causes solder wicking/tombstoning without paid VIPPO)."
                                ),
                                location=doc.source_file,
                                designator=pad.designator or None,
                                net=pad.net_name or None,
                                evidence={"via_id": vrec.record_id, "x_mm": round(vx_mm, 3), "y_mm": round(vy_mm, 3)},
                            )
                        )
                        break

        # 2f-bis. CAM-07-NPTH in WAL: layerId=12 CIRCLE FILL mounting holes (>= Ø2.0 mm) encroached by traces/vias/pads
        wal_npth_holes: list[tuple[float, float, float, str]] = []
        for frec in doc.by_type("FILL") + doc.by_type("POLY"):
            fp = frec.payload
            if fp.get("layerId") != 12:
                continue
            path_obj = fp.get("path")
            if isinstance(path_obj, list) and len(path_obj) >= 4 and str(path_obj[0]).upper() in {"CIRCLE", "C"}:
                cx_mm = _safe_float(path_obj[1]) * MIL_TO_MM
                cy_mm = _safe_float(path_obj[2]) * MIL_TO_MM
                r_mm = abs(_safe_float(path_obj[3])) * MIL_TO_MM
                if 2.0 * r_mm >= 2.0:
                    wal_npth_holes.append((cx_mm, cy_mm, r_mm, frec.record_id))
            elif (
                isinstance(path_obj, list)
                and path_obj
                and isinstance(path_obj[0], list)
                and len(path_obj[0]) >= 4
                and str(path_obj[0][0]).upper() in {"CIRCLE", "C"}
            ):
                cx_mm = _safe_float(path_obj[0][1]) * MIL_TO_MM
                cy_mm = _safe_float(path_obj[0][2]) * MIL_TO_MM
                r_mm = abs(_safe_float(path_obj[0][3])) * MIL_TO_MM
                if 2.0 * r_mm >= 2.0:
                    wal_npth_holes.append((cx_mm, cy_mm, r_mm, frec.record_id))
        for pad in snapshot.placed_pads:
            if pad.source_file != doc.source_file or pad.layer_id != 12 or not pad.has_real_hole:
                continue
            hd_mm = pad_hole_diameter_mm(pad.raw_payload)
            if hd_mm >= 2.0 and (pad.pad_type == "NONE" or max(pad.width_mm, pad.height_mm) <= hd_mm + 0.05):
                wal_npth_holes.append(
                    (pad.world_x_mil * MIL_TO_MM, pad.world_y_mil * MIL_TO_MM, hd_mm / 2.0, pad.record_id)
                )
        for hcx, hcy, hr_mm, hrid in wal_npth_holes:
            keepout_r = hr_mm + 0.22
            hit_desc: str | None = None
            for lrec in doc.by_type("LINE") + doc.by_type("TRACK"):
                lp = lrec.payload
                if not is_copper_layer(lp.get("layerId")):
                    continue
                if "startX" not in lp or "endX" not in lp or "startY" not in lp or "endY" not in lp:
                    continue
                sx_mm = _safe_float(lp.get("startX")) * MIL_TO_MM
                sy_mm = _safe_float(lp.get("startY")) * MIL_TO_MM
                ex_mm = _safe_float(lp.get("endX")) * MIL_TO_MM
                ey_mm = _safe_float(lp.get("endY")) * MIL_TO_MM
                hw_tr = 0.5 * _safe_float(lp.get("strokeWidth", lp.get("width")), 0.0) * MIL_TO_MM
                if _point_to_segment_dist(hcx, hcy, sx_mm, sy_mm, ex_mm, ey_mm) <= keepout_r + hw_tr - 1e-3:
                    hit_desc = f"TRACK {lrec.record_id}"
                    break
            if hit_desc is None:
                for vrec in doc.by_type("VIA"):
                    vp = vrec.payload
                    vx_r = vp.get("centerX") if vp.get("centerX") is not None else vp.get("x")
                    vy_r = vp.get("centerY") if vp.get("centerY") is not None else vp.get("y")
                    if vx_r is None or vy_r is None:
                        continue
                    vr_mm = 0.5 * _safe_float(vp.get("diameter", vp.get("holeDiameter")), 0.0) * MIL_TO_MM
                    if math.hypot(_safe_float(vx_r) * MIL_TO_MM - hcx, _safe_float(vy_r) * MIL_TO_MM - hcy) <= keepout_r + vr_mm - 1e-3:
                        hit_desc = f"VIA {vrec.record_id}"
                        break
            if hit_desc is not None:
                findings.append(
                    Finding(
                        rule_id="CAM-07-NPTH",
                        severity="P0",
                        category="npth_clearance",
                        message=(
                            f"Copper ({hit_desc}) in {doc.source_file} encroaches within R+0.22 mm ({keepout_r:.2f} mm) "
                            f"of layerId=12 NPTH mounting hole Ø{hr_mm * 2.0:.2f} mm ({hrid}) at ({hcx:.2f}, {hcy:.2f}) mm."
                        ),
                        location=doc.source_file,
                        evidence={"x_mm": round(hcx, 3), "y_mm": round(hcy, 3), "hole_mm": round(hr_mm * 2.0, 3)},
                    )
                )

        # 2g. CAM-14-JLCPCB-ECON trace width & CAM-10-SW-BELLY switching trace under IC belly
        min_econ_trace_mil = 4.95 if active_cu_layers <= 2 else 3.45
        econ_trace_warned = False
        ic_bellies: list[tuple[str, int, float, float, float, float, list[PlacedPad]]] = []
        for des, ic_pads in sorted(pads_by_des.items()):
            if not des.upper().startswith(("U", "IC")) or len(ic_pads) < 5:
                continue
            xs = [pd.world_x_mil for pd in ic_pads]
            ys = [pd.world_y_mil for pd in ic_pads]
            span_x = max(xs) - min(xs)
            span_y = max(ys) - min(ys)
            if span_x > 20.0 and span_y > 20.0:
                ic_layer = ic_pads[0].layer_id
                sw_own_pads = [pd for pd in ic_pads if pd.net_name and SW_NET_RE.search(pd.net_name)]
                ic_bellies.append(
                    (
                        des,
                        ic_layer,
                        min(xs) + 0.25 * span_x,
                        min(ys) + 0.25 * span_y,
                        max(xs) - 0.25 * span_x,
                        max(ys) - 0.25 * span_y,
                        sw_own_pads,
                    )
                )

        warned_belly_ics: set[str] = set()
        for lrec in doc.by_type("LINE") + doc.by_type("TRACK"):
            lp = lrec.payload
            lid = lp.get("layerId")
            if not is_copper_layer(lid):
                continue
            sw_mil = _safe_float(lp.get("strokeWidth", lp.get("width")), 0.0)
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
                for des, ic_lid, bx1, by1, bx2, by2, sw_own_pads in ic_bellies:
                    if des in warned_belly_ics or lid_int != ic_lid:
                        continue
                    if not _segment_intersects_box(sx, sy, ex, ey, bx1, by1, bx2, by2):
                        continue
                    # Exempt direct outward exit stubs from the IC's own HotRod/SW pad!
                    ic_cx = (bx1 + bx2) / 2.0
                    ic_cy = (by1 + by2) / 2.0
                    is_own_pad_outward_exit = False
                    for opad in sw_own_pads:
                        if opad.net_name != tnet:
                            continue
                        pcomp = pcb_comp_by_des.get(des) or comp_by_des.get(des)
                        op_deg = _pad_world_angle_deg(opad, pcomp)
                        opx_mm, opy_mm = opad.world_x_mil * MIL_TO_MM, opad.world_y_mil * MIL_TO_MM
                        tol_mm = 4.0 * MIL_TO_MM
                        s_on = (
                            _dist_point_to_oriented_rect_mm(
                                sx * MIL_TO_MM, sy * MIL_TO_MM, opx_mm, opy_mm, opad.width_mm, opad.height_mm, op_deg
                            )
                            <= tol_mm
                        )
                        e_on = (
                            _dist_point_to_oriented_rect_mm(
                                ex * MIL_TO_MM, ey * MIL_TO_MM, opx_mm, opy_mm, opad.width_mm, opad.height_mm, op_deg
                            )
                            <= tol_mm
                        )
                        if s_on and e_on:
                            is_own_pad_outward_exit = True
                            break
                        if s_on and math.hypot(ex - ic_cx, ey - ic_cy) >= math.hypot(sx - ic_cx, sy - ic_cy) - 2.0:
                            is_own_pad_outward_exit = True
                            break
                        if e_on and math.hypot(sx - ic_cx, sy - ic_cy) >= math.hypot(ex - ic_cx, ey - ic_cy) - 2.0:
                            is_own_pad_outward_exit = True
                            break
                    if is_own_pad_outward_exit:
                        continue

                    warned_belly_ics.add(des)
                    observations.append(
                        Finding(
                            rule_id="CAM-10-SW-BELLY",
                            severity="P1",
                            category="power_integrity",
                            message=(
                                f"Switching node trace '{tnet}' ({lrec.record_id}) routes underneath "
                                f"IC {des} belly — couples dV/dt switching noise into FB/AGND."
                            ),
                            location=doc.source_file,
                            designator=des,
                            net=tnet,
                        )
                    )

        # 2h. CAM-11-SILK-SIZE minimum silkscreen character height / stroke width (STRING + TEXT + visible ATTR)
        for srec in doc.by_type("STRING") + doc.by_type("TEXT") + doc.by_type("ATTR"):
            sp = srec.payload
            if sp.get("layerId") not in (3, 4):
                continue
            if srec.record_type.upper() == "ATTR" and not (
                bool(sp.get("valueVisible")) or bool(sp.get("keyVisible"))
            ):
                continue
            label = str(sp.get("text") or sp.get("value") or sp.get("key") or "").strip()
            if not label:
                continue
            fh_mil = _safe_float(sp.get("fontSize", sp.get("height")), 0.0)
            fh_mm = fh_mil * MIL_TO_MM
            sw_mm = _safe_float(sp.get("strokeWidth", sp.get("lineWidth")), 0.0) * MIL_TO_MM
            if (0.01 < fh_mm < 0.78) or (0.01 < sw_mm < 0.145):
                observations.append(
                    Finding(
                        rule_id="CAM-11-SILK-SIZE",
                        severity="P2",
                        category="silkscreen_legibility",
                        message=(
                            f"Silkscreen text '{label}' ({srec.record_id}) has height={fh_mm:.2f} mm, "
                            f"stroke={sw_mm:.2f} mm (JLCPCB recommended >= 0.80 mm height & >= 0.15 mm stroke)."
                        ),
                        location=doc.source_file,
                        evidence={"record_id": srec.record_id, "height_mm": round(fh_mm, 3), "stroke_mm": round(sw_mm, 3)},
                    )
                )
            elif fh_mil > 45.0 and srec.record_type.upper() == "ATTR" and str(sp.get("key") or "").lower() == "designator":
                observations.append(
                    Finding(
                        rule_id="CAM-11-SILK-SIZE",
                        severity="P2",
                        category="silkscreen_legibility",
                        message=(
                            f"Oversized PCB Designator silkscreen '{label}' ({srec.record_id}) has height={fh_mil:.1f} mil "
                            "(> 45 mil upper bound; converge dense RefDes toward 32 mil)."
                        ),
                        location=doc.source_file,
                        evidence={"record_id": srec.record_id, "height_mil": round(fh_mil, 2)},
                    )
                )

        # 2i. CAM-14-GREEN-MASK fine-pitch (<=0.26 mm solder-mask bridge) using exact 2D OBB gap!
        fine_pitch_parts: list[str] = []
        for des, ic_pads in sorted(pads_by_des.items()):
            if not des.upper().startswith(("U", "IC", "J", "USB", "CN", "FPC")) or len(ic_pads) < 6:
                continue
            pcomp = pcb_comp_by_des.get(des)
            found_fine = False
            for i in range(len(ic_pads)):
                if found_fine:
                    break
                a = ic_pads[i]
                if a.has_real_hole or a.layer_id not in (1, 2):
                    continue
                a_deg = _pad_world_angle_deg(a, pcomp)
                ax, ay = a.world_x_mil * MIL_TO_MM, a.world_y_mil * MIL_TO_MM
                for j in range(i + 1, len(ic_pads)):
                    b = ic_pads[j]
                    if b.has_real_hole or a.pad_num == b.pad_num or a.layer_id != b.layer_id:
                        continue
                    bx, by = b.world_x_mil * MIL_TO_MM, b.world_y_mil * MIL_TO_MM
                    center_d = math.hypot(ax - bx, ay - by)
                    if 0.30 <= center_d <= 0.75:
                        b_deg = _pad_world_angle_deg(b, pcomp)
                        edge_gap = _oriented_rect_gap_mm(
                            ax, ay, a.width_mm, a.height_mm, a_deg, bx, by, b.width_mm, b.height_mm, b_deg
                        )
                        if 0.05 <= edge_gap <= 0.26:
                            fine_pitch_parts.append(des)
                            found_fine = True
                            break
        if fine_pitch_parts:
            sev = "P1" if board_color != "green" else "INFO"
            observations.append(
                Finding(
                    rule_id="CAM-14-GREEN-MASK",
                    severity=sev,  # type: ignore[arg-type]
                    category="jlcpcb_solder_mask",
                    message=(
                        f"Fine-pitch SMD package(s) {fine_pitch_parts} require GREEN solder mask at JLCPCB "
                        f"for >=0.10 mm solder-mask bridge retention (current 3D boardColor='{board_color}')."
                    ),
                    location=doc.source_file,
                    evidence={"fine_pitch_components": fine_pitch_parts, "board_color": board_color},
                )
            )

    return findings, observations, counts


def _iter_gerber_streams(gerber_source: Path) -> list[tuple[str, str]]:
    """Read Gerber/Excellon/JSON files from a directory or `.zip`, skipping binary/macOS forks."""
    entries: list[tuple[str, str]] = []
    if gerber_source.is_file() and zipfile.is_zipfile(gerber_source):
        with zipfile.ZipFile(gerber_source, "r") as zf:
            for name in sorted(zf.namelist()):
                if name.endswith("/"):
                    continue
                p = Path(name)
                if "__MACOSX" in p.parts or p.name.startswith("._"):
                    continue
                if p.suffix.upper() in NON_GERBER_SKIP_EXTS:
                    continue
                entries.append((p.name, zf.read(name).decode("utf-8", errors="replace")))
    elif gerber_source.is_dir():
        for f in sorted(gerber_source.rglob("*")):
            if not f.is_file():
                continue
            rel = f.relative_to(gerber_source)
            if "__MACOSX" in rel.parts or f.name.startswith("._"):
                continue
            if f.suffix.upper() in NON_GERBER_SKIP_EXTS:
                continue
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
    has_top_paste_file = False
    has_bot_paste_file = False
    top_mask: list[GerberShape] = []
    bot_mask: list[GerberShape] = []
    top_silk: list[GerberShape] = []
    bot_silk: list[GerberShape] = []
    copper_shapes: list[GerberShape] = []
    gko_loops: list[GerberShape] = []
    drills: list[DrillHit] = []
    flying_probe_comps: int | None = None

    recognized_layer_files = 0
    copper_layer_files: set[str] = set()
    for fname, content in _iter_gerber_streams(gerber_source):
        ext = Path(fname).suffix.upper()
        name_u = fname.upper()
        if ext == ".GTP" or "TOPPASTE" in name_u or name_u.endswith("-F_PASTE.GBR"):
            recognized_layer_files += 1
            has_top_paste_file = True
            sh, _ = parse_gerber_shapes(content, fname)
            top_paste.extend(sh)
        elif ext == ".GBP" or "BOTTOMPASTE" in name_u or name_u.endswith("-B_PASTE.GBR"):
            recognized_layer_files += 1
            has_bot_paste_file = True
            sh, _ = parse_gerber_shapes(content, fname)
            bot_paste.extend(sh)
        elif ext == ".GTS" or "TOPSOLDERMASK" in name_u or name_u.endswith("-F_MASK.GBR"):
            recognized_layer_files += 1
            sh, _ = parse_gerber_shapes(content, fname)
            top_mask.extend(sh)
        elif ext == ".GBS" or "BOTTOMSOLDERMASK" in name_u or name_u.endswith("-B_MASK.GBR"):
            recognized_layer_files += 1
            sh, _ = parse_gerber_shapes(content, fname)
            bot_mask.extend(sh)
        elif ext == ".GTO" or "TOPSILK" in name_u or name_u.endswith("-F_SILKSCREEN.GBR"):
            recognized_layer_files += 1
            sh, _ = parse_gerber_shapes(content, fname)
            top_silk.extend(sh)
        elif ext == ".GBO" or "BOTTOMSILK" in name_u or name_u.endswith("-B_SILKSCREEN.GBR"):
            recognized_layer_files += 1
            sh, _ = parse_gerber_shapes(content, fname)
            bot_silk.extend(sh)
        elif ext in {".GKO", ".GM1", ".GML"} or "BOARDOUTLINE" in name_u or name_u.endswith("-EDGE_CUTS.GBR"):
            recognized_layer_files += 1
            sh, lp = parse_gerber_shapes(content, fname)
            gko_loops.extend(lp)
            gko_loops.extend(s for s in sh if s.kind == "REGION")
        elif (
            ext in {".GTL", ".GBL", ".G1", ".G2", ".G3", ".G4"}
            or re.fullmatch(r"\.G\d+", ext)
            or (ext == ".GBR" and ("_CU.GBR" in name_u))
        ):
            recognized_layer_files += 1
            copper_layer_files.add(fname)
            sh, _ = parse_gerber_shapes(content, fname)
            copper_shapes.extend(sh)
        elif ext in EXCELLON_EXTS or ("DRILL" in name_u and ext == ".TXT"):
            recognized_layer_files += 1
            drills.extend(parse_excellon_drills_text(content, fname))
        elif name_u == "FLYINGPROBETESTING.JSON":
            try:
                fp_json = json.loads(content)
                if isinstance(fp_json, dict) and isinstance(fp_json.get("components"), dict):
                    flying_probe_comps = len(fp_json["components"])
            except Exception:  # noqa: BLE001
                pass

    if recognized_layer_files == 0:
        findings.append(
            Finding(
                rule_id="CAM-00-EMPTY-GERBER",
                severity="P0",
                category="gerber_input",
                message=f"No recognized RS-274X Gerber or Excellon drill layers found in '{gerber_source}'.",
                location=str(gerber_source).replace("\\", "/"),
            )
        )

    via_coords = {(round(d.x_mm, 2), round(d.y_mm, 2)) for d in drills if d.role == "VIA"}
    snap_via_pts: list[tuple[float, float]] = []
    snap_tht_pts: list[tuple[float, float]] = []
    if snapshot is not None and not via_coords:
        for pdoc in snapshot.pcb_documents():
            for vrec in pdoc.by_type("VIA"):
                vp = vrec.payload
                vx_r = vp.get("centerX") if vp.get("centerX") is not None else vp.get("x")
                vy_r = vp.get("centerY") if vp.get("centerY") is not None else vp.get("y")
                if vx_r is not None and vy_r is not None:
                    snap_via_pts.append((_safe_float(vx_r) * MIL_TO_MM, _safe_float(vy_r) * MIL_TO_MM))
        for pd in snapshot.placed_pads:
            if pd.has_real_hole or pd.layer_id == 12:
                snap_tht_pts.append((pd.world_x_mil * MIL_TO_MM, pd.world_y_mil * MIL_TO_MM))

    def _classify_merged_pth(d: DrillHit) -> str:
        if via_coords:
            return "VIA" if (round(d.x_mm, 2), round(d.y_mm, 2)) in via_coords else "PTH"
        if snap_via_pts or snap_tht_pts:
            near_tht = any(math.hypot(d.x_mm - tx, d.y_mm - ty) <= 0.08 for tx, ty in snap_tht_pts)
            near_via = any(math.hypot(d.x_mm - vx, d.y_mm - vy) <= 0.08 for vx, vy in snap_via_pts)
            if near_tht and not near_via:
                return "PTH"
            if near_via and not near_tht:
                return "VIA"
        return "VIA" if d.diameter_mm <= 0.45 else "PTH"

    via_hits = [d for d in drills if d.role == "VIA" or (d.role == "PTH" and _classify_merged_pth(d) == "VIA")]
    tht_hits = [d for d in drills if d.role == "PTH" and _classify_merged_pth(d) == "PTH"]
    npth_hits = [d for d in drills if d.role == "NPTH"]
    if snapshot is not None:
        for pdoc in snapshot.pcb_documents():
            for frec in pdoc.by_type("FILL") + pdoc.by_type("POLY"):
                fp = frec.payload
                if fp.get("layerId") != 12:
                    continue
                pobj = fp.get("path")
                seq0 = pobj[0] if (isinstance(pobj, list) and pobj and isinstance(pobj[0], list)) else pobj
                if isinstance(seq0, list) and len(seq0) >= 4 and str(seq0[0]).upper() in {"CIRCLE", "C"}:
                    hx = _safe_float(seq0[1]) * MIL_TO_MM
                    hy = _safe_float(seq0[2]) * MIL_TO_MM
                    hd = 2.0 * abs(_safe_float(seq0[3])) * MIL_TO_MM
                    if hd >= 2.0 and not any(math.hypot(nh.x_mm - hx, nh.y_mm - hy) <= 0.15 for nh in npth_hits):
                        npth_hits.append(
                            DrillHit(x_mm=hx, y_mm=hy, diameter_mm=hd, role="NPTH", source_file=pdoc.source_file)
                        )

    def _sample_drill_pts(hit: DrillHit) -> list[tuple[float, float]]:
        if hit.x2_mm is None or hit.y2_mm is None:
            return [(hit.x_mm, hit.y_mm)]
        slen = math.hypot(hit.x2_mm - hit.x_mm, hit.y2_mm - hit.y_mm)
        # Keep centerline sampling dense enough that copper anywhere inside the R+0.22 mm
        # slot keepout is within margin of a sample point (large-diameter slots must not skip).
        step = min(0.20, max(0.05, hit.diameter_mm * 0.10))
        n_steps = max(2, int(math.ceil(slen / step)))
        return [
            (hit.x_mm + (hit.x2_mm - hit.x_mm) * k / n_steps, hit.y_mm + (hit.y2_mm - hit.y_mm) * k / n_steps)
            for k in range(n_steps + 1)
        ]

    all_paste = top_paste + bot_paste
    all_mask = top_mask + bot_mask

    # 1. CAM-02 (Drill): THT drill (including G85 slots & hole radius) overlapping paste
    tht_paste_hits = 0
    for hit in tht_hits:
        hr = max(hit.diameter_mm / 2.0, 0.04)
        sample_pts = _sample_drill_pts(hit)
        matched_pf = None
        for pf in all_paste:
            if any(pf.contains_point(px, py, margin_mm=hr * 0.5) for px, py in sample_pts):
                matched_pf = pf
                break
        if matched_pf is not None:
            tht_paste_hits += 1
            findings.append(
                Finding(
                    rule_id="CAM-02",
                    severity="P0",
                    category="gerber_paste",
                    message=(
                        f"Paste shape ({matched_pf.area_mm2:.3f} mm²) on {matched_pf.layer_file} "
                        f"overlaps THT drill Ø{hit.diameter_mm:.2f} mm at ({hit.x_mm:.3f}, {hit.y_mm:.3f}) mm."
                    ),
                    location=matched_pf.layer_file,
                    evidence={"x_mm": round(hit.x_mm, 3), "y_mm": round(hit.y_mm, 3), "drill_mm": round(hit.diameter_mm, 3)},
                    autofix_supported=True,
                )
            )

    # 2. Bidirectional .GTP/.GBP check against instantiated pads (executes even if .GTP is empty!)
    missing_smd_paste_count = 0
    dnp_paste_leak_count = 0
    hotrod_unsegmented_gerber_count = 0
    if snapshot is not None and (has_top_paste_file or has_bot_paste_file or top_paste or bot_paste):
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
            has_layer_file = has_top_paste_file if pad.layer_id == 1 else has_bot_paste_file
            if not layer_paste and not has_layer_file and pad.layer_id == 2:
                if not (comp.add_into_bom and comp.mount_type == "SMD" and not pad.has_real_hole and not pad.is_concentric_tht_pad):
                    continue

            pcomp = pcb_comp_by_des.get(pad.designator) or comp
            world_deg = _pad_world_angle_deg(pad, pcomp)
            iw_mm, ih_mm = pad.width_mm, pad.height_mm
            pad_area = iw_mm * ih_mm

            cx_mm = pad.world_x_mil * MIL_TO_MM
            cy_mm = pad.world_y_mil * MIL_TO_MM
            overlapping_paste = [
                ps for ps in layer_paste if ps.overlaps_oriented_rect(cx_mm, cy_mm, iw_mm, ih_mm, world_deg)
            ]
            hit_paste = bool(overlapping_paste)
            overlap_paste_area = sum(ps.area_mm2 for ps in overlapping_paste)

            is_nopaste = (
                (not comp.add_into_bom)
                or (comp.mount_type in {"DNP", "THT"})
                or pad.has_real_hole
                or pad.is_concentric_tht_pad
            )
            is_probe_or_fid = pad.designator.upper().startswith(PROBE_FIDUCIAL_PREFIXES)
            if is_nopaste and hit_paste:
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
                not is_nopaste
                and not is_probe_or_fid
                and comp.add_into_pcb
                and comp.mount_type == "SMD"
                and (pad_area >= 0.02)
                and (not hit_paste or overlap_paste_area < min(0.02, 0.25 * pad_area))
            ):
                missing_smd_paste_count += 1
                findings.append(
                    Finding(
                        rule_id="CAM-02-MISSING-PASTE",
                        severity="P0",
                        category="gerber_missing_paste",
                        message=(
                            f"Populated SMD pad {pad.designator}.{pad.pad_num} ({comp.footprint}) at "
                            f"({cx_mm:.2f}, {cy_mm:.2f}) mm has {overlap_paste_area:.3f} mm² solder paste in Gerber (< 0.02 mm²)!"
                        ),
                        location="Gerber_TopPasteMaskLayer.GTP" if pad.layer_id == 1 else "Gerber_BottomPasteMaskLayer.GBP",
                        designator=pad.designator,
                    )
                )
            elif (
                not is_nopaste
                and comp.mount_type == "SMD"
                and pad.designator.upper().startswith(("U", "IC", "Q"))
                and hit_paste
            ):
                long_side = max(iw_mm, ih_mm)
                short_side = min(iw_mm, ih_mm)
                aspect = long_side / short_side if short_side > 0 else 0.0
                if (
                    pad.designator.upper().startswith(("U", "IC"))
                    and pad_count_by_des.get(pad.designator, 0) >= 8
                    and long_side >= 2.5
                    and 0.15 <= short_side <= 0.65
                    and aspect >= 5.5
                ):
                    major_deg = world_deg if iw_mm >= ih_mm else (world_deg + 90.0)
                    mrad = math.radians(major_deg)
                    mux, muy = math.cos(mrad), math.sin(mrad)
                    paste_area = sum(ps.area_mm2 for ps in overlapping_paste)
                    max_span = max(ps.projected_span_mm(mux, muy) for ps in overlapping_paste)
                    unseg_span = max_span > 0.85 * long_side and (
                        len(overlapping_paste) == 1 or paste_area > 0.70 * pad_area
                    )
                    if unseg_span or paste_area > 0.90 * pad_area:
                        hotrod_unsegmented_gerber_count += 1
                        findings.append(
                            Finding(
                                rule_id="CAM-03-HOTROD",
                                severity="P0",
                                category="gerber_hotrod_paste",
                                message=(
                                    f"TI HotRod QFN elongated power bar {pad.designator}.{pad.pad_num} "
                                    f"({short_side:.2f}x{long_side:.2f} mm) has unsegmented Gerber paste "
                                    f"(span={max_span:.2f} mm > 85%, ratio={paste_area / pad_area:.0%})."
                                ),
                                location="Gerber_TopPasteMaskLayer.GTP" if pad.layer_id == 1 else "Gerber_BottomPasteMaskLayer.GBP",
                                designator=pad.designator,
                            )
                        )
                elif pad_area >= 2.0:
                    ep_inner = [
                        ps
                        for ps in overlapping_paste
                        if _dist_point_to_oriented_rect_mm(ps.cx, ps.cy, cx_mm, cy_mm, iw_mm, ih_mm, world_deg) <= 0.08
                    ]
                    if ep_inner:
                        ep_paste_area = sum(ps.area_mm2 for ps in ep_inner)
                        if ep_paste_area > 0.80 * pad_area:
                            findings.append(
                                Finding(
                                    rule_id="CAM-03",
                                    severity="P0",
                                    category="gerber_ep_paste",
                                    message=(
                                        f"Large thermal EP {pad.designator}.{pad.pad_num} "
                                        f"({iw_mm:.2f}x{ih_mm:.2f} mm, area={pad_area:.2f} mm²) has excessive/unsegmented "
                                        f"Gerber paste ({ep_paste_area:.2f} mm², {ep_paste_area / pad_area:.0%} > 80%)."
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

    # 4. CAM-07-NPTH: Mounting NPTH hole/slot (>= 2.0 mm) copper encroachment inside R_hole + 0.22 mm
    # Checks ALL copper primitives (FLASH_C, FLASH_R, STROKE, AND G36/G37 REGION pours with %LPC*% respected!)
    npth_copper_encroachments = 0
    for hit in npth_hits:
        if hit.diameter_mm < 2.0:
            continue
        keepout_r = (hit.diameter_mm / 2.0) + 0.22
        test_pts = _sample_drill_pts(hit)
        for cs in copper_shapes:
            if any(cs.contains_point(px, py, margin_mm=keepout_r) for px, py in test_pts):
                npth_copper_encroachments += 1
                findings.append(
                    Finding(
                        rule_id="CAM-07-NPTH",
                        severity="P0",
                        category="npth_clearance",
                        message=(
                            f"Copper ({cs.kind}) on {cs.layer_file} encroaches within R+0.22 mm ({keepout_r:.2f} mm) "
                            f"of NPTH mounting hole Ø{hit.diameter_mm:.2f} mm at ({hit.x_mm:.2f}, {hit.y_mm:.2f}) mm."
                        ),
                        location=cs.layer_file,
                        evidence={"x_mm": hit.x_mm, "y_mm": hit.y_mm, "hole_mm": hit.diameter_mm, "kind": cs.kind},
                    )
                )
                break

    # 5. CAM-08-SLOT: Internal .GKO thermal/creepage slots narrower than 1.00 mm & >=0.35 mm copper pullback
    narrow_slots = 0
    if len(gko_loops) >= 2:
        outer = max(gko_loops, key=lambda s: s.area_mm2)
        min_slot_pullback = 0.35 if len(copper_layer_files) >= 4 else 0.20
        for lp in gko_loops:
            if lp is outer or lp.area_mm2 >= outer.area_mm2 * 0.8:
                continue
            slot_w, slot_l = _oriented_slot_dims_mm(lp.pts, lp.width_mm, lp.height_mm)
            if slot_l >= 1.5 and 0.10 < slot_w < 0.995:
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
            if slot_l >= 1.5 and slot_l > max(slot_w, 0.01) * 1.4 and len(lp.pts) >= 3 and copper_shapes:
                edge_samples: list[tuple[float, float]] = []
                for idx in range(len(lp.pts)):
                    ax, ay = lp.pts[idx]
                    bx, by = lp.pts[(idx + 1) % len(lp.pts)]
                    seg_len = math.hypot(bx - ax, by - ay)
                    steps = max(1, min(64, int(math.ceil(seg_len / 0.25))))
                    for st in range(steps):
                        t = st / steps
                        edge_samples.append((ax + (bx - ax) * t, ay + (by - ay) * t))
                if any(
                    cs.contains_point(vx, vy, margin_mm=min_slot_pullback - 0.02)
                    for cs in copper_shapes
                    for vx, vy in edge_samples
                ):
                    observations.append(
                        Finding(
                            rule_id="CAM-08-SLOT-CLEARANCE",
                            severity="P1",
                            category="gko_slot_pullback",
                            message=(
                                f"Copper encroaches within {min_slot_pullback:.2f} mm router pullback of internal "
                                f".GKO slot at ({lp.cx:.2f}, {lp.cy:.2f}) mm."
                            ),
                            location=lp.layer_file,
                        )
                    )

    # 6. CAM-11-SILK-ON-MASK: Gerber silkscreen ink falling inside solder-mask openings
    silk_on_mask_hits = 0
    for silk_shapes, mask_shapes in ((top_silk, top_mask), (bot_silk, bot_mask)):
        if not silk_shapes or not mask_shapes:
            continue
        for ss in silk_shapes:
            if ss.kind == "STROKE" and len(ss.pts) >= 2:
                def _stroke_hits_mask(ms: GerberShape) -> bool:
                    if ms.kind == "FLASH_C":
                        rm = max(0.0, max(ms.width_mm, ms.height_mm) / 2.0 - 0.03)
                        return any(
                            _point_to_segment_dist(
                                ms.cx, ms.cy, ss.pts[k][0], ss.pts[k][1], ss.pts[k + 1][0], ss.pts[k + 1][1]
                            )
                            <= rm + ss.stroke_r_mm
                            for k in range(len(ss.pts) - 1)
                        )
                    return ss.overlaps_box(
                        ms.x1 + min(0.03, ms.width_mm * 0.45),
                        ms.y1 + min(0.03, ms.height_mm * 0.45),
                        ms.x2 - min(0.03, ms.width_mm * 0.45),
                        ms.y2 - min(0.03, ms.height_mm * 0.45),
                    )

                hit_mask = any(_stroke_hits_mask(ms) for ms in mask_shapes)
            else:
                inset_x = min(0.03, ss.width_mm * 0.45)
                inset_y = min(0.03, ss.height_mm * 0.45)
                sx1, sx2 = ss.x1 + inset_x, ss.x2 - inset_x
                sy1, sy2 = ss.y1 + inset_y, ss.y2 - inset_y
                hit_mask = any(
                    ms.contains_point(ss.cx, ss.cy, margin_mm=-0.03) or ms.overlaps_box(sx1, sy1, sx2, sy2)
                    for ms in mask_shapes
                )
            if hit_mask:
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


def _finding_matches_deviation(f: Finding, d: Deviation) -> bool:
    if f.rule_id.strip().upper() != d.rule_id.strip().upper():
        return False
    if d.net and d.net.strip():
        if not f.net or d.net.strip().upper() != f.net.strip().upper():
            return False
    d_loc = (d.location or "").strip()
    if not d_loc:
        return False
    f_loc = (f.location or "").strip()
    exact_loc = bool(f_loc and (d_loc.lower() == f_loc.lower() or d_loc.lower() == Path(f_loc).name.lower()))
    des_tokens = {t.strip().upper() for t in (f.designator or "").split(",") if t.strip()}
    des_match = bool(des_tokens and d_loc.upper() in des_tokens)
    coord_or_qual_match = (
        len(d_loc) >= 5
        and any(ch in d_loc for ch in ("(", ")", ":"))
        and ((bool(f_loc) and d_loc in f_loc) or (d_loc in f.message))
    )
    return exact_loc or des_match or coord_or_qual_match


def run_cam_dfm_gate(
    snapshot: ProjectSnapshot | None = None,
    gerber_dir: str | Path | None = None,
    deviations: list[Deviation] | None = None,
    format_validate_results: list[dict[str, Any]] | None = None,
) -> GateResult:
    """Run Gate 4A CAM strict DFM & 4.1.140 engine audit."""
    findings: list[Finding] = []
    observations: list[Finding] = []
    metrics: dict[str, Any] = {}

    if snapshot is not None:
        for inv_err in snapshot.input_validation_errors():
            findings.append(
                Finding(
                    rule_id="CAM-WAL-01",
                    severity="P0",
                    category="invalid_project_input",
                    message=inv_err,
                    location=snapshot.root_path,
                )
            )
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
            wal_ep_cam03_des = {
                f.designator for f in findings if f.rule_id == "CAM-03" and f.designator
            }
            for gf in g_findings:
                if gf.rule_id == "CAM-03" and gf.category == "gerber_ep_paste" and gf.designator in wal_ep_cam03_des:
                    continue
                findings.append(gf)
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

    fv_errors = 0
    for fv in format_validate_results or []:
        if not fv.get("ok"):
            err_cnt = max(int(fv.get("error_count") or 1), 1)
            fv_errors += err_cnt
            findings.append(
                Finding(
                    rule_id="CAM-FMT-01",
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
    if format_validate_results is not None:
        metrics["official_format_validate_errors"] = fv_errors

    dev_list = list(deviations or [])
    if dev_list and findings:
        remaining_findings: list[Finding] = []
        waived_cnt = 0
        for f in findings:
            if any(_finding_matches_deviation(f, d) for d in dev_list):
                waived_cnt += 1
                observations.append(
                    Finding(
                        rule_id=f"{f.rule_id}-DEVIATION",
                        severity="INFO",
                        category="documented_deviation",
                        message=f"Waived via documented deviation: {f.message}",
                        location=f.location,
                        net=f.net,
                        designator=f.designator,
                    )
                )
            else:
                remaining_findings.append(f)
        findings = remaining_findings
        metrics["waived_by_deviation_count"] = waived_cnt

    has_p0 = any(f.severity == "P0" for f in findings)
    no_inputs = (snapshot is None or not snapshot.pcb_documents()) and not gerber_dir and not format_validate_results
    status = "FAIL" if has_p0 else ("SKIPPED" if no_inputs else "PASS")

    return GateResult(
        gate_id="G4-CAM-DFM",
        title="CAM Strict DFM & 4.1.140 Engine Gate",
        status=status,
        hard_blocking=True,
        findings=findings,
        observations=observations,
        deviations=dev_list,
        metrics=metrics,
    )
