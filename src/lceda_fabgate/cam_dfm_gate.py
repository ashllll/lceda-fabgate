"""Gate 4: CAM-level strict DFM scanner & EasyEDA Pro 4.1.140 engine pitfall gate.

Dual-source deterministic verification:
1. PCB WAL source checks (`.epcb2` folded records):
   - `CAM-02`: THT / pogo / DNP pads missing `-3937.008 mil` paste closure sentinel.
   - `CAM-03`: Large EP (>=2.0 mm²) or HotRod QFN slender power pad unsegmented paste.
   - `CAM-04`: 4.1.140 power copper pour `trackConnectMode != 0`, `singleLayerPadModel != 1`,
     or duplicate pour priorities.
   - `CAM-06`: Bottom silkscreen (`layerId == 4`) `mirror == True` inverted text.
   - `CAM-07`: Zero-dimension `padType == "NONE"` zombie mounting pads.
   - `CAM-08`: Asymmetric `LAYER_PHYS` physical stackup thicknesses.
2. Gerber (RS-274X) & Excellon drill (`.DRL`) geometric checks (when `gerber_dir` given):
   - `CAM-02`: `.GTP`/`.GBP` paste apertures overlapping THT/pogo/DNP drill or pad coordinates.
   - `CAM-05`: Untented/non-plugged via drills falling inside `.GTS`/`.GBS` solder mask openings.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import Deviation, Finding, GateResult
from .wal_parser import ComponentMeta, ProjectSnapshot, WalDocument, pad_dimensions_mm, pad_has_real_hole

PASTE_DISABLE_SENTINEL_MIL = -3937.008
MIL_TO_MM = 0.0254
POWER_NET_HINTS = ("VIN", "VBUS", "VCC", "VDD", "GND", "PGND", "SW", "VOUT", "5V", "12V", "3V3", "VBAT")


@dataclass(frozen=True)
class GerberAperture:
    code: str
    shape: str  # "C" | "R" | "O"
    w_mm: float
    h_mm: float

    @property
    def area_mm2(self) -> float:
        if self.shape == "C":
            r = self.w_mm / 2.0
            return math.pi * r * r
        return self.w_mm * self.h_mm


@dataclass(frozen=True)
class GerberFlash:
    x_mm: float
    y_mm: float
    aperture: GerberAperture
    layer_file: str

    def contains_point(self, px: float, py: float, radius_mm: float = 0.0) -> bool:
        dx = abs(px - self.x_mm)
        dy = abs(py - self.y_mm)
        if self.aperture.shape == "C":
            return math.hypot(dx, dy) <= (self.aperture.w_mm / 2.0 + radius_mm)
        return dx <= (self.aperture.w_mm / 2.0 + radius_mm) and dy <= (
            self.aperture.h_mm / 2.0 + radius_mm
        )


@dataclass(frozen=True)
class DrillHit:
    x_mm: float
    y_mm: float
    diameter_mm: float
    plated: bool
    source_file: str


def parse_gerber_flashes(path: Path) -> list[GerberFlash]:
    """Minimal pure-Python RS-274X parser extracting aperture definitions and D03 flashes."""
    text = path.read_text(encoding="utf-8", errors="replace")
    unit_scale = 1.0  # mm default
    int_digits, dec_digits = 4, 4
    apertures: dict[str, GerberAperture] = {}
    flashes: list[GerberFlash] = []

    if "%MOIN*%" in text:
        unit_scale = 25.4
    elif "%MOMM*%" in text:
        unit_scale = 1.0

    fs_m = re.search(r"%FS[LT][AI]X(\d)(\d)Y(\d)(\d)\*%", text)
    if fs_m:
        int_digits, dec_digits = int(fs_m.group(1)), int(fs_m.group(2))

    # Parse %ADD10C,0.9000*% or %ADD11R,1.2000X0.8000*%
    for m in re.finditer(r"%ADD(\d+)([CRO]),([0-9.]+)(?:X([0-9.]+))?[^*]*\*%", text):
        code = f"D{m.group(1)}"
        shape = m.group(2)
        w = float(m.group(3)) * unit_scale
        h = float(m.group(4)) * unit_scale if m.group(4) else w
        apertures[code] = GerberAperture(code=code, shape=shape, w_mm=w, h_mm=h)

    divisor = float(10**dec_digits)
    cur_ap: GerberAperture | None = None
    cur_x = 0.0
    cur_y = 0.0

    # Strip RS-274X extended parameter blocks (%...%) before parsing D-code commands
    body = re.sub(r"%[^%]*%", "", text)
    for raw_stmt in body.replace("\r", "").replace("\n", "").split("*"):
        stmt = raw_stmt.strip()
        if not stmt or stmt.startswith("G04"):
            continue
        ap_m = re.match(r"^(?:G54)?(D\d{2,})$", stmt)
        if ap_m and ap_m.group(1) in apertures:
            cur_ap = apertures[ap_m.group(1)]
            continue

        coord_m = re.match(r"^(?:X(-?\d+))?(?:Y(-?\d+))?(?:D0([123]))$", stmt)
        if coord_m:
            if coord_m.group(1) is not None:
                cur_x = (int(coord_m.group(1)) / divisor) * unit_scale
            if coord_m.group(2) is not None:
                cur_y = (int(coord_m.group(2)) / divisor) * unit_scale
            op = coord_m.group(3)
            if op == "3" and cur_ap is not None:
                flashes.append(
                    GerberFlash(x_mm=cur_x, y_mm=cur_y, aperture=cur_ap, layer_file=path.name)
                )
    return flashes


def parse_excellon_drills(path: Path) -> list[DrillHit]:
    """Minimal pure-Python Excellon drill parser supporting METRIC/INCH and tool hits."""
    text = path.read_text(encoding="utf-8", errors="replace")
    plated = "NPTH" not in path.name.upper()
    unit_scale = 1.0
    tools: dict[str, float] = {}
    hits: list[DrillHit] = []
    cur_tool: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("INCH"):
            unit_scale = 25.4
            continue
        if line.startswith("METRIC"):
            unit_scale = 1.0
            continue
        tdef = re.match(r"^(T\d+)C([0-9.]+)", line)
        if tdef:
            tools[tdef.group(1)] = float(tdef.group(2)) * unit_scale
            continue
        tsel = re.match(r"^(T\d+)$", line)
        if tsel and tsel.group(1) in tools:
            cur_tool = tsel.group(1)
            continue
        xy = re.match(r"^X(-?[0-9.]+)Y(-?[0-9.]+)", line)
        if xy and cur_tool is not None:
            raw_x, raw_y = xy.group(1), xy.group(2)
            # Support both decimal coordinates and 3.3 / 4.4 integer coordinates
            x_val = float(raw_x) if "." in raw_x else float(raw_x) / 1000.0
            y_val = float(raw_y) if "." in raw_y else float(raw_y) / 1000.0
            hits.append(
                DrillHit(
                    x_mm=x_val * unit_scale,
                    y_mm=y_val * unit_scale,
                    diameter_mm=tools[cur_tool],
                    plated=plated,
                    source_file=path.name,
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


def _pad_dimensions_mm(pad_payload: dict[str, Any]) -> tuple[float, float, str]:
    default_pad = pad_payload.get("defaultPad")
    if isinstance(default_pad, dict):
        ptype = str(default_pad.get("padType") or "").upper()
        w = float(default_pad.get("width") or default_pad.get("diameter") or 0.0) * MIL_TO_MM
        h = float(default_pad.get("height") or default_pad.get("diameter") or w / MIL_TO_MM) * MIL_TO_MM
        return w, h, ptype
    w = float(pad_payload.get("width") or 0.0) * MIL_TO_MM
    h = float(pad_payload.get("height") or 0.0) * MIL_TO_MM
    return w, h, str(pad_payload.get("padType") or "").upper()


def _audit_pcb_document(
    doc: WalDocument,
    comp_by_designator: dict[str, ComponentMeta],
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
    }

    # 1. PAD checks: CAM-07 zombie padType="NONE", CAM-02 THT/pogo/DNP paste, CAM-03 EP/HotRod
    for rec in doc.by_type("PAD"):
        p = rec.payload
        w_mm, h_mm, ptype = _pad_dimensions_mm(p)
        des = str(p.get("designator") or p.get("parentDesignator") or "").strip()
        net = str(p.get("netName") or "").strip() or None
        comp = comp_by_designator.get(des)

        # CAM-07: Zero-size padType="NONE" zombie mounting pad
        if ptype == "NONE" and (w_mm <= 0.001 and h_mm <= 0.001):
            counts["zombie_pads"] += 1
            findings.append(
                Finding(
                    rule_id="CAM-07",
                    severity="P0",
                    category="zombie_pad",
                    message=(
                        f"Zero-dimension zombie pad ({rec.record_id}) with padType='NONE' "
                        f"at ({p.get('centerX')}, {p.get('centerY')}) mil."
                    ),
                    location=doc.source_file,
                    designator=des or None,
                    net=net,
                    evidence={"record_id": rec.record_id, "padType": ptype},
                    autofix_supported=True,
                )
            )
            continue

        # CAM-02: THT / Pogo pin / DNP pad with active solder paste
        layer_id = p.get("layerId")
        has_hole = pad_has_real_hole(p)
        is_tht_or_pogo = (
            layer_id == 12
            or has_hole
            or des.upper().startswith(("PG", "JX"))
            or (comp is not None and comp.mount_type in {"THT", "DNP"})
            or bool(p.get("isPogo") or p.get("isDnp"))
        )
        if is_tht_or_pogo:
            top_exp = p.get("topPasteExpansion", p.get("pasteMaskExpansion"))
            bot_exp = p.get("bottomPasteExpansion")
            paste_open = False
            if p.get("pasteMaskEnabled") is True:
                paste_open = True
            elif top_exp is not None and not _is_paste_disabled(top_exp):
                paste_open = True
            elif bot_exp is not None and not _is_paste_disabled(bot_exp):
                paste_open = True
            elif layer_id == 1 and (comp is not None and comp.mount_type in {"THT", "DNP"}):
                if not _is_paste_disabled(top_exp):
                    paste_open = True

            if paste_open:
                counts["paste_violations"] += 1
                findings.append(
                    Finding(
                        rule_id="CAM-02",
                        severity="P0",
                        category="paste_aperture",
                        message=(
                            f"THT/Pogo/DNP pad {des or rec.record_id} (pad #{p.get('num', '?')}) "
                            "has solder paste open instead of -3937.008 mil closure sentinel."
                        ),
                        location=doc.source_file,
                        designator=des or None,
                        net=net,
                        evidence={
                            "record_id": rec.record_id,
                            "topPasteExpansion": top_exp,
                            "bottomPasteExpansion": bot_exp,
                        },
                        autofix_supported=True,
                    )
                )

        # CAM-03: Large EP (>=2.0 mm²) or HotRod slender power bar unsegmented paste
        if layer_id in (1, 2) and w_mm > 0 and h_mm > 0 and not is_tht_or_pogo:
            area = w_mm * h_mm
            long_side = max(w_mm, h_mm)
            short_side = min(w_mm, h_mm)
            aspect = long_side / short_side if short_side > 0 else 0.0
            paste_ratio = float(p.get("pasteCoverageRatio", 1.0))
            segmented = bool(p.get("pasteSegmented", False))

            is_large_ep = area >= 2.0 and des.upper().startswith("U") and paste_ratio > 0.80 and not segmented
            is_hotrod_bar = (
                des.upper().startswith("U")
                and long_side >= 2.5
                and 0.15 <= short_side <= 0.65
                and aspect >= 5.5
                and paste_ratio > 0.90
                and not segmented
            )
            if is_large_ep or is_hotrod_bar:
                counts["ep_hotrod_violations"] += 1
                kind = "HotRod slender power bar" if is_hotrod_bar else "Large IC thermal EP"
                findings.append(
                    Finding(
                        rule_id="CAM-03",
                        severity="P0",
                        category="paste_segmentation",
                        message=(
                            f"{kind} on {des or rec.record_id} ({w_mm:.2f}x{h_mm:.2f} mm, "
                            f"area={area:.2f} mm², ratio={paste_ratio:.0%}) is not segmented."
                        ),
                        location=doc.source_file,
                        designator=des or None,
                        net=net,
                        evidence={
                            "record_id": rec.record_id,
                            "w_mm": round(w_mm, 3),
                            "h_mm": round(h_mm, 3),
                            "area_mm2": round(area, 3),
                            "aspect": round(aspect, 2),
                            "paste_ratio": paste_ratio,
                        },
                    )
                )

    # 2. CAM-04: 4.1.140 power copper pour trackConnectMode / singleLayerPadModel / duplicate priority
    pours = doc.by_type("POUR") + doc.by_type("COPPER_AREA")
    seen_priorities: dict[tuple[Any, Any], str] = {}
    for rec in pours:
        p = rec.payload
        net = str(p.get("netName") or p.get("net") or "").strip()
        is_power = any(tok in net.upper() for tok in POWER_NET_HINTS)
        track_mode = p.get("trackConnectMode")
        pad_mode = p.get("singleLayerPadModel")
        priority = p.get("priority", p.get("pourPriority"))
        layer_id = p.get("layerId")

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
                        f"Power pour '{net}' ({rec.record_id}) has trackConnectMode={track_mode}, "
                        f"singleLayerPadModel={pad_mode} (expected 0 / 1 for DIRECT 4.1.140 fusion)."
                    ),
                    location=doc.source_file,
                    net=net or None,
                    evidence={
                        "record_id": rec.record_id,
                        "trackConnectMode": track_mode,
                        "singleLayerPadModel": pad_mode,
                    },
                    autofix_supported=True,
                )
            )
        if priority is not None:
            pkey = (layer_id, priority)
            if pkey in seen_priorities:
                counts["pour_connect_violations"] += 1
                findings.append(
                    Finding(
                        rule_id="CAM-04",
                        severity="P0",
                        category="copper_pour",
                        message=(
                            f"Duplicate copper pour priority {priority} on layer {layer_id} "
                            f"between {seen_priorities[pkey]} and {rec.record_id}."
                        ),
                        location=doc.source_file,
                        net=net or None,
                        evidence={
                            "record_id": rec.record_id,
                            "other_record_id": seen_priorities[pkey],
                            "priority": priority,
                        },
                        autofix_supported=True,
                    )
                )
            else:
                seen_priorities[pkey] = rec.record_id

    # 3. CAM-06: Bottom silkscreen (layerId == 4) mirror == True double-mirror bug
    for rec in doc.by_type("TEXT") + doc.by_type("STRING"):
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

    # 4. CAM-08: Physical stackup LAYER_PHYS symmetry check (structural layers with thickness > 0)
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
            if abs(t_top - t_bot) > 0.05:  # > 0.05 mil tolerance
                counts["stackup_asymmetry_violations"] += 1
                findings.append(
                    Finding(
                        rule_id="CAM-08",
                        severity="P0",
                        category="stackup",
                        message=(
                            f"Asymmetric LAYER_PHYS stackup pair [{i}] ({t_top:.3f} mil) vs "
                            f"[{n - 1 - i}] ({t_bot:.3f} mil) — risks reflow board warpage."
                        ),
                        location=doc.source_file,
                        evidence={
                            "top_index": i,
                            "bottom_index": n - 1 - i,
                            "top_mil": t_top,
                            "bottom_mil": t_bot,
                        },
                    )
                )

    return findings, observations, counts


def _audit_gerber_directory(gerber_dir: Path) -> tuple[list[Finding], dict[str, Any]]:
    """Run geometric CAM checks directly on RS-274X Gerber + Excellon drill files."""
    findings: list[Finding] = []
    paste_flashes: list[GerberFlash] = []
    mask_flashes: list[GerberFlash] = []
    drills: list[DrillHit] = []

    for f in sorted(gerber_dir.rglob("*")):
        if not f.is_file():
            continue
        ext = f.suffix.upper()
        name_u = f.name.upper()
        if ext in {".GTP", ".GBP"} or "PASTE" in name_u:
            paste_flashes.extend(parse_gerber_flashes(f))
        elif ext in {".GTS", ".GBS"} or "SOLDERMASK" in name_u:
            mask_flashes.extend(parse_gerber_flashes(f))
        elif ext in {".DRL", ".TXT", ".XLN"} and ("DRILL" in name_u or ext == ".DRL"):
            drills.extend(parse_excellon_drills(f))

    # CAM-02 (Gerber): Paste aperture directly overlapping a through-hole drill (>0.55 mm)
    tht_paste_hits = 0
    via_mask_hits = 0
    for hit in drills:
        if hit.diameter_mm >= 0.55:
            # THT / pogo / mounting hole should not have paste flashed over it
            for pf in paste_flashes:
                if pf.contains_point(hit.x_mm, hit.y_mm, radius_mm=0.05):
                    tht_paste_hits += 1
                    findings.append(
                        Finding(
                            rule_id="CAM-02",
                            severity="P0",
                            category="gerber_paste",
                            message=(
                                f"Paste aperture ({pf.aperture.area_mm2:.3f} mm²) on {pf.layer_file} "
                                f"overlaps THT drill Ø{hit.diameter_mm:.2f} mm at ({hit.x_mm:.3f}, {hit.y_mm:.3f}) mm."
                            ),
                            location=pf.layer_file,
                            evidence={
                                "drill_file": hit.source_file,
                                "x_mm": round(hit.x_mm, 3),
                                "y_mm": round(hit.y_mm, 3),
                                "drill_mm": round(hit.diameter_mm, 3),
                                "paste_area_mm2": round(pf.aperture.area_mm2, 3),
                            },
                            autofix_supported=True,
                        )
                    )
                    break
        elif hit.plated and hit.diameter_mm <= 0.45:
            # CAM-05 (Gerber): Small plated via drill falling inside solder mask opening
            for mf in mask_flashes:
                if mf.contains_point(hit.x_mm, hit.y_mm, radius_mm=0.02):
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
                            evidence={
                                "drill_file": hit.source_file,
                                "x_mm": round(hit.x_mm, 3),
                                "y_mm": round(hit.y_mm, 3),
                                "drill_mm": round(hit.diameter_mm, 3),
                            },
                        )
                    )
                    break

    metrics = {
        "gerber_paste_flashes": len(paste_flashes),
        "gerber_mask_flashes": len(mask_flashes),
        "excellon_drills": len(drills),
        "gerber_tht_paste_hits": tht_paste_hits,
        "via_drill_in_solder_mask_count": via_mask_hits,
    }
    return findings, metrics


def run_cam_dfm_gate(
    snapshot: ProjectSnapshot | None = None,
    gerber_dir: str | Path | None = None,
    deviations: list[Deviation] | None = None,
) -> GateResult:
    """Run Gate 4 CAM strict DFM & 4.1.140 engine audit."""
    findings: list[Finding] = []
    observations: list[Finding] = []
    metrics: dict[str, Any] = {}

    if snapshot is not None:
        comp_map = {
            c.designator: c for c in snapshot.authoritative_components() if c.designator
        }
        pcb_docs = snapshot.pcb_documents()
        metrics["pcb_document_count"] = len(pcb_docs)
        for doc in pcb_docs:
            f_list, o_list, cnt = _audit_pcb_document(doc, comp_map)
            findings.extend(f_list)
            observations.extend(o_list)
            for k, v in cnt.items():
                metrics[k] = metrics.get(k, 0) + v

    if gerber_dir:
        gpath = Path(gerber_dir).resolve()
        if gpath.is_dir():
            g_findings, g_metrics = _audit_gerber_directory(gpath)
            findings.extend(g_findings)
            metrics.update(g_metrics)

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
