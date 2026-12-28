"""Gate 3: Electrical & Mechanical Zero-Trust Pitfall Gate (Deterministic + Hybrid LLM).

Bridges Stage 3 of the 6-stage LCEDA-FabGate pipeline (`references/pitfalls-electrical.md`
& `references/pitfalls-mechanical-smt.md`), turning high-risk 0-ERC/0-DRC hardware blind
spots into deterministic, reproducible checks plus optional multi-vendor LLM reasoning:

1. `MECH-01`: Deterministic Z-axis tolerance stackup verifier for female-header +
   male-pin + spring pogo-pin assemblies (enforcing BOTH no-crush bottom-out margin
   `>= +0.30 mm` and no-open-circuit compression margin `>= +0.50 mm`).
2. `ELEC-03`: Netlist/BOM detector for rail-clamping ESD arrays (`USBLC6-2SC6`,
   `SRV05-4`) whose VBUS/VDD pin ties to an isolated external VBUS rail without a
   dual-Schottky OR-ing diode (`BAT54C`).
3. `ELEC-01`: Netlist detector for open-drain `PG`/`PGOOD`/`FAULT` nets pulled up to
   an always-on rail different from the host IC's local VCC rail.
4. `ELEC-02`: Netlist detector for 5V Buck outputs (`TPS54202` etc.) wired straight
   to USB `VBUS` without reverse-blocking Schottky isolation.
5. `ELEC-08`: `AGND` vs `PGND`/`GND` star-tie resistor check when both domains exist.
6. Structured `stage3-signoff.json` contract for datasheet-bound items (`ELEC-04/05/06`,
   `MECH-02/03`) plus optional merging of Stage 3 LLM vendor review findings.
"""

from __future__ import annotations

import json
import math
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Finding, GateResult, LlmReviewRecord
from .wal_parser import MIL_TO_MM, ComponentMeta, ProjectSnapshot

RAIL_CLAMP_ESD_TOKENS = ("USBLC6", "SRV05", "PRTR5V0", "SP0502", "TVS05")
DUAL_SCHOTTKY_OR_TOKENS = ("BAT54C", "BAT54A", "BAT54", "BAS70-05", "RB521")
BUCK_5V_TOKENS = ("TPS54202", "TPS54302", "MP2315", "MP1584", "SY8303", "LM2596")
SCHOTTKY_TOKENS = ("SS54", "SS34", "SS24", "SS14", "B5819", "1N5819", "MBR", "BAT54", "SL44")
POWER_SCHOTTKY_TOKENS = tuple(t for t in SCHOTTKY_TOKENS if t != "BAT54")
DCDC_IC_TOKENS = ("TPS5528", "TPS54", "LM51", "LM25", "MP23", "MP15", "SGM62", "SY8", "MT36", "TPS61")
UNIDIR_TVS_RE = re.compile(r"\b(?:SMF|SMAJ|SMBJ|SMCJ|P4SMA|P6KE)\d+(?:\.\d+)?A\b", re.IGNORECASE)
BIDIR_TVS_RE = re.compile(r"\b(?:SMF|SMAJ|SMBJ|SMCJ|P4SMA|P6KE)\d+(?:\.\d+)?CA\b", re.IGNORECASE)
PG_FAULT_NET_RE = re.compile(r"(?:^|_)(?:PG|PGOOD|POWER_?GOOD|FAULT|NFAULT|PG_STAT)(?:$|_)", re.IGNORECASE)
EXT_VBUS_NET_RE = re.compile(r"(?:VBUS_?EXT|EXT_?VBUS|USB_?EXT_?5V|J\d+_?VBUS)", re.IGNORECASE)
USB_VBUS_NET_RE = re.compile(r"(?:^|_)(?:VBUS|USB_?5V|USB_?VBUS)(?:$|_)", re.IGNORECASE)
USB_SIGNAL_NET_RE = re.compile(r"(?:USB|VBUS|D\+|D-|_DP$|_DM$|_DN$)", re.IGNORECASE)
MCU_EN_NET_RE = re.compile(r"(?:^|_)(?:XIAO_?EN|CHIP_?PU|MCU_?EN|NRST|ESP_?EN|EN)(?:$|_)", re.IGNORECASE)
LOCAL_VCC_NET_RE = re.compile(r"(?:^|_)VCC(?:_|$)|INTVCC|DRVCC", re.IGNORECASE)
RAW_BAT_CONN_RE = re.compile(r"^(?:J_?BAT|BAT\d*|BT\d*|CN_?BAT|J_?DC|DC\d*)", re.IGNORECASE)


@dataclass
class KeepoutCorridorSpec:
    """3D overmolded cable plug / mechanical keepout corridor in PCB world mm."""

    name: str
    x1_mm: float
    y1_mm: float
    x2_mm: float
    y2_mm: float
    allowed_designators: list[str] = field(default_factory=list)


def _parse_resistance_ohms(text: str) -> float | None:
    """Parse common resistor value strings (`2.2kΩ`, `100K`, `4K7`, `1M`, `100R`, `0R`)."""
    raw = (text or "").strip().replace("Ω", "").replace("OHM", "").replace("ohm", "").strip()
    if not raw:
        return None
    m_rk = re.match(r"^(\d+)([RrKkMm])(\d+)$", raw)
    if m_rk:
        mult = {"R": 1.0, "K": 1e3, "M": 1e6}[m_rk.group(2).upper()]
        return float(f"{m_rk.group(1)}.{m_rk.group(3)}") * mult
    m = re.match(r"^(\d+(?:\.\d+)?)\s*([RrKkMm]?)$", raw)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2).upper()
    if unit == "K":
        return val * 1e3
    if unit == "M":
        return val * 1e6
    return val


@dataclass
class ZAxisStackupSpec:
    """Worst-case Z-axis mechanical stackup parameters (all units in mm)."""

    name: str
    female_header_h_mm: float
    female_header_tol_mm: float
    male_plastic_h_mm: float
    male_plastic_tol_mm: float
    pogo_free_h_mm: float
    pogo_bottom_out_h_mm: float
    pogo_work_h_mm: float | None = None
    min_crush_margin_mm: float = 0.30
    min_compress_margin_mm: float = 0.50


def evaluate_z_axis_stackup(spec: ZAxisStackupSpec) -> tuple[bool, dict[str, float], Finding | None]:
    """Deterministically verify both worst-case Z-axis bounds for header + pogo stacks."""
    z_nom = spec.female_header_h_mm + spec.male_plastic_h_mm
    tol = abs(spec.female_header_tol_mm) + abs(spec.male_plastic_tol_mm)
    z_min = z_nom - tol
    z_max = z_nom + tol

    crush_limit = spec.pogo_bottom_out_h_mm + spec.min_crush_margin_mm
    open_limit = spec.pogo_free_h_mm - spec.min_compress_margin_mm

    crush_ok = z_min >= crush_limit
    contact_ok = z_max <= open_limit
    ok = crush_ok and contact_ok

    metrics = {
        "z_gap_nom_mm": round(z_nom, 3),
        "z_gap_min_mm": round(z_min, 3),
        "z_gap_max_mm": round(z_max, 3),
        "crush_limit_mm": round(crush_limit, 3),
        "open_limit_mm": round(open_limit, 3),
        "min_compression_mm": round(spec.pogo_free_h_mm - z_max, 3),
        "max_compression_mm": round(spec.pogo_free_h_mm - z_min, 3),
    }

    if ok:
        return True, metrics, None

    reasons: list[str] = []
    if not crush_ok:
        reasons.append(
            f"Z_gap_min ({z_min:.2f} mm) < bottom_out + {spec.min_crush_margin_mm:.2f} mm ({crush_limit:.2f} mm) [CRUSH RISK]"
        )
    if not contact_ok:
        reasons.append(
            f"Z_gap_max ({z_max:.2f} mm) > H_free - {spec.min_compress_margin_mm:.2f} mm ({open_limit:.2f} mm) [OPEN-CIRCUIT RISK]"
        )

    finding = Finding(
        rule_id="MECH-01",
        severity="P0",
        category="mechanical_z_stackup",
        message=f"Z-axis stackup '{spec.name}' fails tolerance closure: {'; '.join(reasons)}.",
        evidence=metrics,
    )
    return False, metrics, finding


def _comp_text(c: ComponentMeta) -> str:
    return " ".join([c.manufacturer_part, c.value, c.device_name, c.footprint]).upper()


def _build_connectivity(
    snapshot: ProjectSnapshot,
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Build `(comp_to_nets, net_to_comps)` maps from instantiated PCB pads."""
    comp_to_nets: dict[str, set[str]] = defaultdict(set)
    net_to_comps: dict[str, set[str]] = defaultdict(set)
    for pad in snapshot.placed_pads:
        if pad.designator and pad.net_name:
            comp_to_nets[pad.designator].add(pad.net_name)
            net_to_comps[pad.net_name].add(pad.designator)
    return comp_to_nets, net_to_comps


def _scan_electrical_pitfalls(snapshot: ProjectSnapshot) -> tuple[list[Finding], list[Finding]]:
    """Run deterministic netlist+BOM electrical pitfall checks (`ELEC-01/02/03/08`)."""
    findings: list[Finding] = []
    observations: list[Finding] = []

    comps = [c for c in snapshot.authoritative_components() if c.add_into_bom and c.mount_type != "DNP"]
    comp_by_des = {c.designator: c for c in comps if c.designator}
    comp_to_nets, net_to_comps = _build_connectivity(snapshot)

    # ELEC-03: Rail-clamping ESD (e.g. USBLC6-2SC6) tied to external-only VBUS without BAT54C OR bias
    has_or_diode = any(
        any(tok in _comp_text(c) for tok in DUAL_SCHOTTKY_OR_TOKENS) for c in comps
    )
    for c in comps:
        txt = _comp_text(c)
        if any(tok in txt for tok in RAIL_CLAMP_ESD_TOKENS):
            nets = comp_to_nets.get(c.designator, set())
            ext_vbus_nets = [n for n in nets if EXT_VBUS_NET_RE.search(n)]
            if ext_vbus_nets and not has_or_diode:
                findings.append(
                    Finding(
                        rule_id="ELEC-03",
                        severity="P0",
                        category="electrical_esd",
                        message=(
                            f"Rail-clamping ESD {c.designator} ({c.manufacturer_part or c.value}) "
                            f"connects to external VBUS net {ext_vbus_nets} without dual-Schottky OR bias "
                            "(clamps 3.3V USB D+/D- to ~0.7V when external port is unplugged)."
                        ),
                        location=c.source_file,
                        designator=c.designator,
                        net=ext_vbus_nets[0],
                        evidence={"nets": sorted(nets)},
                    )
                )

    # ELEC-01: Open-drain PG/FAULT pull-up domain mismatch check
    for net, attached in sorted(net_to_comps.items()):
        if not PG_FAULT_NET_RE.search(net):
            continue
        ics = [d for d in attached if d.upper().startswith(("U", "IC"))]
        resistors = [d for d in attached if d.upper().startswith("R")]
        for ic in ics:
            ic_nets = comp_to_nets.get(ic, set())
            local_vcc = {n for n in ic_nets if "VCC" in n.upper() and n.upper() != "GND"}
            for r in resistors:
                other_nets = {n for n in comp_to_nets.get(r, set()) if n != net}
                for pull_rail in other_nets:
                    pu_u = pull_rail.upper()
                    if any(tok in pu_u for tok in ("3V3", "3.3V", "5V", "VDD")) and local_vcc and pull_rail not in local_vcc:
                        observations.append(
                            Finding(
                                rule_id="ELEC-01",
                                severity="P1",
                                category="electrical_backfeed",
                                message=(
                                    f"Open-drain status net '{net}' on {ic} is pulled up via {r} to '{pull_rail}' "
                                    f"while IC local VCC domain is {sorted(local_vcc)} — verify VCC+0.3V Abs Max when unpowered."
                                ),
                                designator=ic,
                                net=net,
                                evidence={"pullup_resistor": r, "pullup_rail": pull_rail, "ic_local_vcc": sorted(local_vcc)},
                            )
                        )

    # ELEC-02: 5V Buck feeding USB VBUS directly without reverse-blocking Schottky
    schottky_des = {c.designator for c in comps if any(tok in _comp_text(c) for tok in SCHOTTKY_TOKENS)}
    for c in comps:
        if any(tok in _comp_text(c) for tok in BUCK_5V_TOKENS):
            nets = comp_to_nets.get(c.designator, set())
            direct_vbus = [n for n in nets if USB_VBUS_NET_RE.search(n)]
            if direct_vbus:
                # Check if any Schottky is on the same net
                has_diode_on_net = any(d in schottky_des for n in direct_vbus for d in net_to_comps.get(n, set()))
                if not has_diode_on_net:
                    findings.append(
                        Finding(
                            rule_id="ELEC-02",
                            severity="P0",
                            category="electrical_backfeed",
                            message=(
                                f"Buck regulator {c.designator} ({c.manufacturer_part or c.value}) connects directly "
                                f"to USB rail {direct_vbus} without reverse-blocking Schottky protection."
                            ),
                            location=c.source_file,
                            designator=c.designator,
                            net=direct_vbus[0],
                        )
                    )

    # ELEC-08: AGND vs PGND/GND star-tie resistor verification
    all_nets_u = {n.upper(): n for n in snapshot.pcb_nets}
    if "AGND" in all_nets_u and ("GND" in all_nets_u or "PGND" in all_nets_u):
        agnd_name = all_nets_u["AGND"]
        gnd_targets = {all_nets_u[k] for k in ("GND", "PGND") if k in all_nets_u}
        agnd_comps = net_to_comps.get(agnd_name, set())
        star_ties = [
            d
            for d in agnd_comps
            if d.upper().startswith("R") and bool(comp_to_nets.get(d, set()) & gnd_targets)
        ]
        if not star_ties:
            findings.append(
                Finding(
                    rule_id="ELEC-08",
                    severity="P0",
                    category="electrical_grounding",
                    message=(
                        f"Board defines separate '{agnd_name}' and {sorted(gnd_targets)} nets "
                        "but no single-point star-tie 0-ohm resistor bridges them."
                    ),
                    net=agnd_name,
                )
            )
        else:
            observations.append(
                Finding(
                    rule_id="ELEC-08-OK",
                    severity="INFO",
                    category="electrical_grounding",
                    message=f"Verified AGND star-tie bridge resistor(s): {sorted(star_ties)}.",
                    net=agnd_name,
                )
            )

    # ELEC-05: External USB/cable connector exposing unisolated MCU EN/CHIP_PU (5P OTG Pin-4 GND hold-in-reset)
    for c in comps:
        des = c.designator
        if not des.upper().startswith(("J", "CN", "USB")) or des.upper().startswith("JX"):
            continue
        cnets = comp_to_nets.get(des, set())
        if not any(USB_SIGNAL_NET_RE.search(n) for n in cnets):
            continue
        for net in sorted(cnets):
            if not MCU_EN_NET_RE.search(net):
                continue
            peers = net_to_comps.get(net, set()) - {des}
            direct_mcu_or_pogo = [
                p
                for p in peers
                if p.upper().startswith(("U", "IC", "PG", "JX"))
                or p.upper() in {"TP_EN", "TP_RST", "TP_NRST"}
            ]
            if direct_mcu_or_pogo:
                findings.append(
                    Finding(
                        rule_id="ELEC-05",
                        severity="P0",
                        category="electrical_reset_isolation",
                        message=(
                            f"External USB connector {des} exposes MCU enable/reset net '{net}' directly to "
                            f"{sorted(direct_mcu_or_pogo)} without series >=1kΩ resistor isolation "
                            "(standard 5P OTG cable shorts Pin 4 ID=GND and holds MCU permanently in reset)."
                        ),
                        location=c.source_file,
                        designator=des,
                        net=net,
                        evidence={"connected_targets": sorted(direct_mcu_or_pogo)},
                    )
                )

    # ELEC-06: Unidirectional TVS directly across raw battery input connector without series P-MOS
    gnd_like = {"GND", "PGND", "AGND", "BAT_NEG", "BAT-", "B-"}
    for c in comps:
        if not RAW_BAT_CONN_RE.match(c.designator or ""):
            continue
        pos_nets = [n for n in comp_to_nets.get(c.designator, set()) if n.upper() not in gnd_like]
        for pnet in sorted(pos_nets):
            peers = net_to_comps.get(pnet, set()) - {c.designator}
            has_series_mos = any(p.upper().startswith("Q") for p in peers)
            if has_series_mos:
                continue
            for peer in sorted(peers):
                pc = comp_by_des.get(peer)
                if pc is None:
                    continue
                ptxt = _comp_text(pc)
                if UNIDIR_TVS_RE.search(ptxt) and not BIDIR_TVS_RE.search(ptxt):
                    findings.append(
                        Finding(
                            rule_id="ELEC-06",
                            severity="P0",
                            category="electrical_reverse_polarity",
                            message=(
                                f"Unidirectional TVS {peer} ({pc.manufacturer_part or pc.value}) sits directly on raw "
                                f"battery connector {c.designator} net '{pnet}' without series P-MOS reverse protection "
                                "(reverse battery forward-conducts TVS to -0.8..-1.5V, shorting cell & exceeding -0.3V abs-max)."
                            ),
                            location=pc.source_file,
                            designator=peer,
                            net=pnet,
                        )
                    )

    # ELEC-07: DC-DC internal gate-drive VCC/INTVCC bypass capacitor returning to AGND instead of PGND/GND
    for c in comps:
        if not any(tok in _comp_text(c) for tok in DCDC_IC_TOKENS):
            continue
        ic_nets = comp_to_nets.get(c.designator, set())
        vcc_nets = [n for n in ic_nets if LOCAL_VCC_NET_RE.search(n)]
        for vnet in sorted(vcc_nets):
            for cap_des in sorted(net_to_comps.get(vnet, set())):
                if not cap_des.upper().startswith("C"):
                    continue
                cap_other = comp_to_nets.get(cap_des, set()) - {vnet}
                if any(on.upper() == "AGND" for on in cap_other):
                    findings.append(
                        Finding(
                            rule_id="ELEC-07",
                            severity="P0",
                            category="electrical_power_return",
                            message=(
                                f"DC-DC {c.designator} internal gate-drive rail '{vnet}' bypass capacitor {cap_des} "
                                "returns to 'AGND' instead of 'PGND'/'GND' (injects 1-2A gate-drive pulses into analog FB reference)."
                            ),
                            location=c.source_file,
                            designator=cap_des,
                            net=vnet,
                            evidence={"dcdc_ic": c.designator, "cap_return_nets": sorted(cap_other)},
                        )
                    )

    # ELEC-09: Power Schottky OR-ing into MOSFET gate/control node with high-Z (>=22kΩ) pull-down
    pwr_schottkys = {c.designator for c in comps if any(tok in _comp_text(c) for tok in POWER_SCHOTTKY_TOKENS)}
    for d_des in sorted(pwr_schottkys):
        for net in sorted(comp_to_nets.get(d_des, set())):
            if net.upper() in gnd_like:
                continue
            peers = net_to_comps.get(net, set())
            mos_peers = sorted(p for p in peers if p.upper().startswith("Q"))
            if not mos_peers:
                continue
            pulldown_ohms: list[tuple[str, float]] = []
            for r_des in sorted(p for p in peers if p.upper().startswith("R")):
                r_nets = comp_to_nets.get(r_des, set()) - {net}
                if any(rn.upper() in gnd_like for rn in r_nets):
                    rc = comp_by_des.get(r_des)
                    ohms = _parse_resistance_ohms(rc.value if rc else "")
                    if ohms is not None:
                        pulldown_ohms.append((r_des, ohms))
            if pulldown_ohms and min(v for _, v in pulldown_ohms) >= 22_000.0:
                min_r_des, min_r_val = min(pulldown_ohms, key=lambda kv: kv[1])
                findings.append(
                    Finding(
                        rule_id="ELEC-09",
                        severity="P0",
                        category="electrical_leakage",
                        message=(
                            f"Power Schottky {d_des} shares MOSFET {mos_peers} control node '{net}' with high-Z "
                            f"pull-down {min_r_des} ({min_r_val / 1000.0:.1f} kΩ >= 22 kΩ); 85°C reverse leakage "
                            "(80-500 µA) lifts gate voltage and causes turn-off failure."
                        ),
                        designator=min_r_des,
                        net=net,
                        evidence={"schottky": d_des, "mosfets": mos_peers, "pulldown_ohms": min_r_val},
                    )
                )

    return findings, observations


def _scan_mechanical_pitfalls(
    snapshot: ProjectSnapshot,
    corridors: list[KeepoutCorridorSpec],
) -> list[Finding]:
    """Check `MECH-02` narrow-pitch pogo diameter clearance and `MECH-03` 3D plug keepout corridors."""
    findings: list[Finding] = []
    pogos = [
        c
        for c in snapshot.pcb_components
        if c.add_into_bom
        and c.mount_type == "THT"
        and (c.designator or "").upper().startswith(("TP", "PG"))
        and c.x is not None
        and c.y is not None
    ]
    pad_max_diam_by_des: dict[str, float] = defaultdict(float)
    for pad in snapshot.placed_pads:
        if pad.designator:
            pad_max_diam_by_des[pad.designator] = max(
                pad_max_diam_by_des[pad.designator],
                pad.width_mm,
                pad.height_mm,
            )

    for i in range(len(pogos)):
        for j in range(i + 1, len(pogos)):
            a, b = pogos[i], pogos[j]
            pitch_mm = math.hypot((a.x - b.x) * MIL_TO_MM, (a.y - b.y) * MIL_TO_MM)  # type: ignore[operator]
            if 0.01 < pitch_mm < 2.54:
                da = pad_max_diam_by_des.get(a.designator, 0.0)
                db = pad_max_diam_by_des.get(b.designator, 0.0)
                clearance_mm = pitch_mm - 0.5 * (da + db)
                if clearance_mm < 0.20:
                    findings.append(
                        Finding(
                            rule_id="MECH-02",
                            severity="P0",
                            category="mechanical_pogo_pitch",
                            message=(
                                f"Narrow-pitch pogo pair {a.designator}/{b.designator} (pitch={pitch_mm:.3f} mm < 2.54 mm) "
                                f"has oversized pad/flange diameter ({da:.2f}/{db:.2f} mm), leaving {clearance_mm:.3f} mm "
                                "< 0.20 mm clearance (use <=Ø1.50 mm flangeless pogo)."
                            ),
                            designator=f"{a.designator},{b.designator}",
                            evidence={"pitch_mm": round(pitch_mm, 3), "clearance_mm": round(clearance_mm, 3)},
                        )
                    )

    for corr in corridors:
        x_lo, x_hi = sorted((corr.x1_mm, corr.x2_mm))
        y_lo, y_hi = sorted((corr.y1_mm, corr.y2_mm))
        allowed = {d.upper() for d in corr.allowed_designators}
        for c in snapshot.pcb_components:
            if not c.add_into_bom or c.mount_type != "THT" or c.x is None or c.y is None:
                continue
            if (c.designator or "").upper() in allowed:
                continue
            cx_mm = c.x * MIL_TO_MM
            cy_mm = c.y * MIL_TO_MM
            if x_lo <= cx_mm <= x_hi and y_lo <= cy_mm <= y_hi:
                findings.append(
                    Finding(
                        rule_id="MECH-03",
                        severity="P0",
                        category="mechanical_keepout_corridor",
                        message=(
                            f"Tall THT component {c.designator} at ({cx_mm:.2f}, {cy_mm:.2f}) mm obstructs "
                            f"3D plug insertion corridor '{corr.name}' [{x_lo:.1f}..{x_hi:.1f}] × [{y_lo:.1f}..{y_hi:.1f}] mm."
                        ),
                        designator=c.designator,
                        evidence={"corridor": corr.name, "x_mm": round(cx_mm, 2), "y_mm": round(cy_mm, 2)},
                    )
                )

    return findings


def run_elec_mech_gate(
    snapshot: ProjectSnapshot,
    *,
    stage3_config_path: str | Path | None = None,
    z_axis_specs: list[ZAxisStackupSpec] | None = None,
    llm_findings: list[Finding] | None = None,
    llm_record: LlmReviewRecord | None = None,
) -> GateResult:
    """Execute Stage 3 (G3-ELEC-MECH) deterministic + structured signoff + optional LLM gate."""
    findings: list[Finding] = []
    observations: list[Finding] = []
    z_results: list[dict[str, Any]] = []

    # 1. Deterministic netlist + BOM electrical pitfall checks
    elec_f, elec_o = _scan_electrical_pitfalls(snapshot)
    findings.extend(elec_f)
    observations.extend(elec_o)

    # 2. Load optional Stage 3 config / sign-off file
    specs: list[ZAxisStackupSpec] = list(z_axis_specs or [])
    corridors: list[KeepoutCorridorSpec] = []
    signoff_checked = 0
    signoff_unresolved = 0

    if stage3_config_path:
        cfg_p = Path(stage3_config_path).resolve()
        if cfg_p.is_file():
            raw = json.loads(cfg_p.read_text(encoding="utf-8"))
            for item in raw.get("keepout_corridors", []) or []:
                corridors.append(
                    KeepoutCorridorSpec(
                        name=str(item.get("name", "Keepout Corridor")),
                        x1_mm=float(item["x1_mm"]),
                        y1_mm=float(item["y1_mm"]),
                        x2_mm=float(item["x2_mm"]),
                        y2_mm=float(item["y2_mm"]),
                        allowed_designators=[str(d) for d in (item.get("allowed_designators") or [])],
                    )
                )
            for item in raw.get("z_axis_stacks", []) or []:
                specs.append(
                    ZAxisStackupSpec(
                        name=str(item.get("name", "Stack")),
                        female_header_h_mm=float(item["female_header_h_mm"]),
                        female_header_tol_mm=float(item.get("female_header_tol_mm", 0.15)),
                        male_plastic_h_mm=float(item["male_plastic_h_mm"]),
                        male_plastic_tol_mm=float(item.get("male_plastic_tol_mm", 0.15)),
                        pogo_free_h_mm=float(item["pogo_free_h_mm"]),
                        pogo_bottom_out_h_mm=float(item["pogo_bottom_out_h_mm"]),
                        pogo_work_h_mm=(
                            float(item["pogo_work_h_mm"]) if item.get("pogo_work_h_mm") is not None else None
                        ),
                    )
                )
            for item in raw.get("signoff_items", []) or []:
                signoff_checked += 1
                status = str(item.get("status", "OPEN")).upper()
                citation = str(item.get("citation") or item.get("evidence") or "").strip()
                if status not in {"PASS", "VERIFIED", "CLOSED", "DONE"} or not citation:
                    signoff_unresolved += 1
                    findings.append(
                        Finding(
                            rule_id=str(item.get("rule_id") or "ELEC-SIGN-01"),
                            severity="P0",
                            category="stage3_signoff",
                            message=(
                                f"Stage 3 sign-off item [{item.get('id', '?')}] is not closed with citation: "
                                f"{item.get('title', '')}"
                            ),
                            location=str(cfg_p).replace("\\", "/"),
                            evidence=item,
                        )
                    )
        else:
            observations.append(
                Finding(
                    rule_id="G3-OBS-01",
                    severity="P1",
                    category="stage3_config",
                    message=f"Stage 3 sign-off config not found: {cfg_p}",
                    location=str(cfg_p).replace("\\", "/"),
                )
            )

    # 3. Deterministic Z-axis tolerance & mechanical corridor/pogo calculations
    findings.extend(_scan_mechanical_pitfalls(snapshot, corridors))
    for spec in specs:
        ok, m, err_finding = evaluate_z_axis_stackup(spec)
        z_results.append({"name": spec.name, "ok": ok, **m})
        if err_finding is not None:
            findings.append(err_finding)

    # 4. Merge optional LLM Stage 3 deep-review findings transparently
    if llm_findings:
        for lf in llm_findings:
            if lf.severity == "P0":
                findings.append(lf)
            else:
                observations.append(lf)
    if llm_record and llm_record.status == "ERROR":
        observations.append(
            Finding(
                rule_id="LLM-ERR-01",
                severity="P1",
                category="llm_review",
                message=f"LLM Stage 3 review ({llm_record.vendor}/{llm_record.model}) failed: {llm_record.error}",
            )
        )

    has_p0 = any(f.severity == "P0" for f in findings)
    status = "FAIL" if has_p0 else "PASS"

    return GateResult(
        gate_id="G3-ELEC-MECH",
        title="Stage 3 Electrical & Mechanical Zero-Trust Gate",
        status=status,
        hard_blocking=True,
        findings=findings,
        observations=observations,
        metrics={
            "z_axis_stacks_checked": len(z_results),
            "z_axis_results": z_results,
            "signoff_items_checked": signoff_checked,
            "signoff_unresolved": signoff_unresolved,
            "llm_review_vendor": llm_record.vendor if llm_record else None,
            "llm_review_model": llm_record.model if llm_record else None,
            "llm_review_status": llm_record.status if llm_record else "SKIPPED",
        },
    )
