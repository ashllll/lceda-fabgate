"""Gate 3: Electrical & Mechanical Zero-Trust Pitfall Gate (Deterministic + Hybrid LLM).

Bridges Stage 3 of the 6-stage LCEDA-FabGate pipeline (`references/pitfalls-electrical.md`
& `references/pitfalls-mechanical-smt.md`), turning high-risk 0-ERC/0-DRC hardware blind
spots into deterministic, reproducible checks plus optional multi-vendor LLM reasoning:

1. `MECH-01`: Deterministic Z-axis tolerance stackup verifier for female-header +
   male-pin + spring pogo-pin assemblies (respecting custom `min_crush_margin_mm` /
   `min_compress_margin_mm` and validating physical pogo stroke geometry).
2. `ELEC-03`: Netlist/BOM detector for rail-clamping ESD arrays (`USBLC6-2SC6`,
   `SRV05-4`) whose VBUS/VDD pin ties directly to an external VBUS rail without a
   common-cathode dual-Schottky OR-ing diode (`BAT54C`) wired to its bias pin.
3. `ELEC-01`: Open-drain `PG`/`PGOOD`/`FAULT` pull-up domain mismatch check.
4. `ELEC-02`: 5V Buck outputs (`TPS54202` etc.) shorted straight onto USB `VBUS`.
5. `ELEC-05` / `ELEC-06` / `ELEC-07` / `ELEC-08` (<=10Ω populated star-tie) / `ELEC-09`
   (parallel pull-down resistance with tolerance-aware parser) / `MECH-02` / `MECH-03`.
6. Fail-closed `stage3-signoff.json` verification + optional Stage 3 LLM findings.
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
# Common-cathode dual OR diodes ONLY (never BAT54A common-anode or single BAT54!)
DUAL_SCHOTTKY_OR_TOKENS = ("BAT54C", "BAS70-05", "BAS40-05", "RB521C", "RB520C", "SD103C")
BUCK_5V_TOKENS = ("TPS54202", "TPS54302", "MP2315", "MP1584", "SY8303", "LM2596")
SCHOTTKY_TOKENS = ("SS54", "SS34", "SS24", "SS14", "B5819", "1N5819", "MBR", "BAT54", "SL44", "B540")
POWER_SCHOTTKY_TOKENS = tuple(t for t in SCHOTTKY_TOKENS if t != "BAT54")
DCDC_IC_TOKENS = ("TPS5528", "TPS54", "LM51", "LM25", "MP23", "MP15", "SGM62", "SY8", "MT36", "TPS61")
UNIDIR_TVS_RE = re.compile(r"\b(?:SMF|SMAJ|SMBJ|SMCJ|P4SMA|P6KE)\d+(?:\.\d+)?A(?:T\dG|TR|-E3|-M3)?\b", re.IGNORECASE)
BIDIR_TVS_RE = re.compile(r"\b(?:SMF|SMAJ|SMBJ|SMCJ|P4SMA|P6KE)\d+(?:\.\d+)?CA(?:T\dG|TR|-E3|-M3)?\b", re.IGNORECASE)
PG_FAULT_NET_RE = re.compile(r"(?:^|_)(?:PG|PGOOD|POWER_?GOOD|FAULT|NFAULT|PG_STAT)(?:$|_)", re.IGNORECASE)
EXT_VBUS_NET_RE = re.compile(r"(?:VBUS_?EXT|EXT_?VBUS|USB_?EXT_?5V|J\d+_?VBUS|CN\d+_?VBUS)", re.IGNORECASE)
USB_VBUS_NET_RE = re.compile(r"(?:^|_)(?:VBUS|USB_?5V|USB_?VBUS)(?:$|_)", re.IGNORECASE)
USB_DATA_NET_RE = re.compile(r"(?:D\+|D-|_DP$|_DM$|_DN$|USB_?DP|USB_?D[MN])", re.IGNORECASE)
USB_SIGNAL_NET_RE = re.compile(r"(?:USB|VBUS|D\+|D-|_DP$|_DM$|_DN$)", re.IGNORECASE)
MCU_EN_NET_RE = re.compile(
    r"(?:^|_)(?:XIAO_?EN|CHIP_?PU|MCU_?EN|ESP_?EN|NRST|NRESET|MCU_?RST|ESP_?RST|RESET|RST|EN)(?:$|_)",
    re.IGNORECASE,
)
LOCAL_VCC_NET_RE = re.compile(r"(?:^|_)VCC(?:_|$)|INTVCC|DRVCC|(?:^|_)VDD(?:_|$)|VREG", re.IGNORECASE)
RAW_BAT_CONN_RE = re.compile(r"^(?:J_?BAT|BAT\d*|BT\d*|CN_?BAT|J_?DC|DC\d*|J_?PWR|J_?VIN|CN_?PWR)", re.IGNORECASE)
FUSE_DES_RE = re.compile(r"^(?:F\d+|PTC\d+|FUSE\d*|FB\d+)$", re.IGNORECASE)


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
    """Parse resistor values (`10 kΩ`, `1 MΩ`, `100 mΩ`, `47kOhm`, `100k_0402`, `R010`, `4K7`, `0R`)."""
    cleaned = re.sub(r"(?:\u2126|\u03a9|Ω|ohms?)", "", (text or ""), flags=re.IGNORECASE).strip()
    # Strip package/footprint suffix such as `100k_0402` or `4K7_0603` before RKM parsing.
    cleaned = cleaned.split("_", 1)[0].strip()
    if not cleaned:
        return None
    m_rad = re.match(r"^(\d*)([RrKkMm])(\d+)(?:$|[\s,;/±%()_])", cleaned)
    if m_rad and (m_rad.group(1) != "" or m_rad.group(2).upper() == "R"):
        whole = m_rad.group(1) or "0"
        raw_u = m_rad.group(2)
        mult = 1e-3 if (raw_u == "m" and whole != "0") else {"R": 1.0, "K": 1e3, "M": 1e6}[raw_u.upper()]
        return float(f"{whole}.{m_rad.group(3)}") * mult
    m = re.match(r"^(\d+(?:\.\d+)?)\s*([RrKkMm]?)(?:[Rr]?)(?:$|[\s,;/±%()_])", cleaned)
    if not m:
        return None
    val = float(m.group(1))
    raw_u = m.group(2)
    if raw_u == "m":
        return val * 1e-3
    unit = raw_u.upper()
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

    geom_valid = (
        spec.pogo_free_h_mm > 0.0
        and spec.pogo_bottom_out_h_mm > 0.0
        and spec.min_crush_margin_mm >= 0.0
        and spec.min_compress_margin_mm >= 0.0
        and spec.pogo_bottom_out_h_mm < spec.pogo_free_h_mm
    )
    work_valid = (
        True
        if spec.pogo_work_h_mm is None
        else (spec.pogo_bottom_out_h_mm <= spec.pogo_work_h_mm <= spec.pogo_free_h_mm)
    )
    crush_ok = z_min >= crush_limit
    contact_ok = z_max <= open_limit
    ok = geom_valid and work_valid and crush_ok and contact_ok

    metrics = {
        "z_gap_nom_mm": round(z_nom, 3),
        "z_gap_min_mm": round(z_min, 3),
        "z_gap_max_mm": round(z_max, 3),
        "crush_limit_mm": round(crush_limit, 3),
        "open_limit_mm": round(open_limit, 3),
        "min_compression_mm": round(spec.pogo_free_h_mm - z_max, 3),
        "max_compression_mm": round(spec.pogo_free_h_mm - z_min, 3),
    }
    if spec.pogo_work_h_mm is not None:
        metrics["pogo_work_h_mm"] = round(spec.pogo_work_h_mm, 3)

    if ok:
        return True, metrics, None

    reasons: list[str] = []
    if not geom_valid:
        reasons.append(
            f"Invalid pogo geometry: bottom_out ({spec.pogo_bottom_out_h_mm:.2f} mm) >= H_free ({spec.pogo_free_h_mm:.2f} mm)"
        )
    if not work_valid and spec.pogo_work_h_mm is not None:
        reasons.append(
            f"Invalid pogo_work_h_mm ({spec.pogo_work_h_mm:.2f} mm) outside [bottom_out, H_free]"
        )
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
    populated_des: set[str],
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Build `(comp_to_nets, net_to_comps)` maps from POPULATED PCB pads (excluding DNP!)."""
    comp_to_nets: dict[str, set[str]] = defaultdict(set)
    net_to_comps: dict[str, set[str]] = defaultdict(set)
    for pad in snapshot.placed_pads:
        if pad.designator and pad.net_name and pad.designator in populated_des:
            net = pad.net_name.strip()
            if net:
                comp_to_nets[pad.designator].add(net)
                net_to_comps[net].add(pad.designator)
    return comp_to_nets, net_to_comps


def _scan_electrical_pitfalls(snapshot: ProjectSnapshot) -> tuple[list[Finding], list[Finding]]:
    """Run deterministic netlist+BOM electrical pitfall checks (`ELEC-01..09`)."""
    findings: list[Finding] = []
    observations: list[Finding] = []

    comps = [c for c in snapshot.authoritative_components() if c.add_into_bom and c.mount_type != "DNP"]
    comp_by_des = {c.designator: c for c in comps if c.designator}
    populated_des = set(comp_by_des.keys())
    comp_to_nets, net_to_comps = _build_connectivity(snapshot, populated_des)

    # ELEC-03: Rail-clamping ESD (e.g. USBLC6-2SC6) tied directly to external VBUS without dual-Schottky OR bias
    gnd_like = {"GND", "PGND", "AGND", "DGND", "VSS", "BAT_NEG", "BAT-", "B-"}
    or_diode_des = {
        c.designator for c in comps if any(tok in _comp_text(c) for tok in DUAL_SCHOTTKY_OR_TOKENS)
    }
    all_schottky_des = {
        c.designator for c in comps if any(tok in _comp_text(c) for tok in SCHOTTKY_TOKENS)
    }
    usb_conn_des = {
        c.designator
        for c in comps
        if c.designator.upper().startswith(("J", "CN", "USB"))
        and not c.designator.upper().startswith("JX")
        and (
            any(tok in _comp_text(c) for tok in ("USB", "TYPE-C", "TYPEC", "VBUS"))
            or any(USB_DATA_NET_RE.search(n) for n in comp_to_nets.get(c.designator, set()))
        )
    }
    # Track which pad numbers of common-cathode OR diodes (e.g. BAT54C pin 3 = cathode, pins 1/2 = anodes) sit on each net
    or_diode_pads_on_net: dict[tuple[str, str], set[str]] = defaultdict(set)
    for pad in snapshot.placed_pads:
        if pad.designator in or_diode_des and pad.net_name:
            or_diode_pads_on_net[(pad.designator, pad.net_name.strip())].add(str(pad.pad_num or "").strip().upper())

    def _is_protected_or_rail(net_name: str) -> bool:
        peers = net_to_comps.get(net_name, set())
        # If a raw external USB connector connects directly to this net, it is un-isolated VBUS_EXT!
        if peers & usb_conn_des:
            return False
        # Common-cathode OR diode must drive net_name from cathode AND receive >=2 distinct non-GND anode rails!
        for od in peers & or_diode_des:
            pnums = or_diode_pads_on_net.get((od, net_name), set())
            cathode_ok = not pnums or any(pn in {"3", "K", "C", "CAT", "CATHODE"} for pn in pnums)
            anode_rails = {
                n for n in comp_to_nets.get(od, set()) if n != net_name and n.upper() not in gnd_like
            }
            if cathode_ok and len(anode_rails) >= 2:
                return True
        distinct_schottky_anodes: set[str] = set()
        for sd in peers & all_schottky_des:
            distinct_schottky_anodes.update(
                n for n in comp_to_nets.get(sd, set()) if n != net_name and n.upper() not in gnd_like
            )
        if len(peers & all_schottky_des) >= 2 and len(distinct_schottky_anodes) >= 2:
            return True
        return False

    def _is_raw_ext_vbus(net_name: str) -> bool:
        return bool(
            EXT_VBUS_NET_RE.search(net_name)
            or (USB_VBUS_NET_RE.search(net_name) and bool(net_to_comps.get(net_name, set()) & usb_conn_des))
        )

    def _touches_ext_vbus_via_diode(net_name: str) -> bool:
        for d_peer in net_to_comps.get(net_name, set()) & (or_diode_des | all_schottky_des):
            for other_n in comp_to_nets.get(d_peer, set()) - {net_name}:
                if _is_raw_ext_vbus(other_n):
                    return True
        return False

    for c in comps:
        txt = _comp_text(c)
        if any(tok in txt for tok in RAIL_CLAMP_ESD_TOKENS):
            nets = comp_to_nets.get(c.designator, set())
            ext_vbus_nets = sorted(
                n
                for n in nets
                if n.upper() not in gnd_like
                and (_is_raw_ext_vbus(n) or _touches_ext_vbus_via_diode(n))
            )
            if ext_vbus_nets:
                wired_or = all(_is_protected_or_rail(n) for n in ext_vbus_nets)
                if not wired_or:
                    findings.append(
                        Finding(
                            rule_id="ELEC-03",
                            severity="P0",
                            category="electrical_esd",
                            message=(
                                f"Rail-clamping ESD {c.designator} ({c.manufacturer_part or c.value}) "
                                f"connects directly to external VBUS net {ext_vbus_nets} without dual-Schottky OR bias "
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
            local_vcc = {n for n in ic_nets if LOCAL_VCC_NET_RE.search(n) and n.upper() != "GND"}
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

    # ELEC-02: 5V Buck output shorted onto USB VBUS (traverses SW -> L* -> VOUT so VIN=USB_VBUS is never false-flagged!)
    inductors = [
        d
        for d in populated_des
        if re.match(r"^L(?!ED)[A-Z_]*\d+$", d, re.IGNORECASE)
    ]
    for c in comps:
        if any(tok in _comp_text(c) for tok in BUCK_5V_TOKENS):
            ic_nets = {n for n in comp_to_nets.get(c.designator, set()) if n.upper() not in gnd_like}
            inductor_out_nets: set[str] = set()
            has_attached_inductor = False
            for l_des in inductors:
                l_nets = {n for n in comp_to_nets.get(l_des, set()) if n.upper() not in gnd_like}
                shared_sw = ic_nets & l_nets
                if shared_sw:
                    has_attached_inductor = True
                    inductor_out_nets.update(l_nets - shared_sw)
            if has_attached_inductor:
                candidate_vout_nets = inductor_out_nets
            else:
                # Minimal 0-inductor fixture fallback (exclude pins named VIN/IN/EN)
                vin_nets = {
                    pad.net_name.strip()
                    for pad in snapshot.placed_pads
                    if pad.designator == c.designator
                    and pad.net_name
                    and str(pad.pad_num or "").strip().upper() in {"VIN", "IN", "PVIN", "EN"}
                }
                candidate_vout_nets = ic_nets - vin_nets
            direct_vbus = sorted(n for n in candidate_vout_nets if USB_VBUS_NET_RE.search(n))
            if direct_vbus:
                findings.append(
                    Finding(
                        rule_id="ELEC-02",
                        severity="P0",
                        category="electrical_backfeed",
                        message=(
                            f"Buck regulator {c.designator} ({c.manufacturer_part or c.value}) output connects directly "
                            f"to USB rail {direct_vbus} without series reverse-blocking Schottky isolation."
                        ),
                        location=c.source_file,
                        designator=c.designator,
                        net=direct_vbus[0],
                    )
                )

    # ELEC-08: AGND vs PGND/GND populated <=10Ω star-tie resistor verification
    all_nets_u = {n.upper(): n for n in snapshot.pcb_nets}
    if "AGND" in all_nets_u and ("GND" in all_nets_u or "PGND" in all_nets_u):
        agnd_name = all_nets_u["AGND"]
        gnd_targets = {all_nets_u[k] for k in ("GND", "PGND") if k in all_nets_u}
        agnd_comps = net_to_comps.get(agnd_name, set())
        star_ties: list[str] = []
        for d in sorted(agnd_comps):
            if not d.upper().startswith(("R", "NT", "JP")):
                continue
            if not (comp_to_nets.get(d, set()) & gnd_targets):
                continue
            rc = comp_by_des.get(d)
            ohms = _parse_resistance_ohms(rc.value if rc else "")
            is_jumper_or_tie = d.upper().startswith(("NT", "JP"))
            if (is_jumper_or_tie and ohms is None) or (ohms is not None and ohms <= 10.0):
                star_ties.append(d)
        if not star_ties:
            findings.append(
                Finding(
                    rule_id="ELEC-08",
                    severity="P0",
                    category="electrical_grounding",
                    message=(
                        f"Board defines separate '{agnd_name}' and {sorted(gnd_targets)} nets "
                        "but no populated <=10Ω star-tie resistor bridges them."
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

    # ELEC-05: External USB/cable connector exposing unisolated (< 1 kΩ) MCU EN/CHIP_PU/NRST
    def _is_mcu_reset_endpoint(des_name: str) -> bool:
        du = des_name.upper()
        return du.startswith(("U", "IC", "MCU", "MOD", "PG", "JX", "J_XIAO", "J_MCU")) or du in {
            "TP_EN",
            "TP_RST",
            "TP_NRST",
        }

    for c in comps:
        des = c.designator
        if not des.upper().startswith(("J", "CN", "USB")) or des.upper().startswith(("JX", "J_XIAO", "J_MCU")):
            continue
        cnets = comp_to_nets.get(des, set())
        if not any(USB_SIGNAL_NET_RE.search(n) for n in cnets):
            continue
        for net in sorted(cnets):
            if not MCU_EN_NET_RE.search(net):
                continue
            peers = net_to_comps.get(net, set()) - {des}
            exposed_targets = [p for p in peers if _is_mcu_reset_endpoint(p)]
            # Also trace 1-hop across low-value (< 950 Ω, e.g. 0R/100R) series resistors!
            for r_peer in sorted(p for p in peers if p.upper().startswith("R")):
                rc = comp_by_des.get(r_peer)
                r_ohms = _parse_resistance_ohms(rc.value if rc else "")
                if r_ohms is not None and r_ohms < 950.0:
                    for far_net in comp_to_nets.get(r_peer, set()) - {net}:
                        if far_net.upper() in gnd_like:
                            continue
                        far_targets = [
                            fp for fp in (net_to_comps.get(far_net, set()) - {r_peer, des}) if _is_mcu_reset_endpoint(fp)
                        ]
                        exposed_targets.extend(far_targets)
            if exposed_targets:
                uniq_targets = sorted(set(exposed_targets))
                findings.append(
                    Finding(
                        rule_id="ELEC-05",
                        severity="P0",
                        category="electrical_reset_isolation",
                        message=(
                            f"External USB connector {des} exposes MCU enable/reset net '{net}' to "
                            f"{uniq_targets} without series >=1kΩ resistor isolation "
                            "(standard 5P OTG cable shorts Pin 4 ID=GND and holds MCU permanently in reset)."
                        ),
                        location=c.source_file,
                        designator=des,
                        net=net,
                        evidence={"connected_targets": uniq_targets},
                    )
                )

    # ELEC-06: Unidirectional TVS across raw battery/DC input net (direct OR 1-hop downstream of 2-pin fuse F*/PTC*)
    reported_elec06: set[tuple[str, str]] = set()
    for c in comps:
        if not RAW_BAT_CONN_RE.match(c.designator or ""):
            continue
        pos_nets = [n for n in comp_to_nets.get(c.designator, set()) if n.upper() not in gnd_like]
        raw_input_nets: list[str] = []
        for pnet in sorted(pos_nets):
            raw_input_nets.append(pnet)
            for f_peer in sorted(net_to_comps.get(pnet, set()) - {c.designator}):
                if FUSE_DES_RE.match(f_peer):
                    for post_fuse_net in sorted(comp_to_nets.get(f_peer, set()) - {pnet}):
                        if post_fuse_net.upper() not in gnd_like and post_fuse_net not in raw_input_nets:
                            raw_input_nets.append(post_fuse_net)
        for rnet in raw_input_nets:
            peers = net_to_comps.get(rnet, set()) - {c.designator}
            for peer in sorted(peers):
                if (peer, rnet) in reported_elec06:
                    continue
                pc = comp_by_des.get(peer)
                if pc is None:
                    continue
                ptxt = _comp_text(pc)
                if UNIDIR_TVS_RE.search(ptxt) and not BIDIR_TVS_RE.search(ptxt):
                    reported_elec06.add((peer, rnet))
                    findings.append(
                        Finding(
                            rule_id="ELEC-06",
                            severity="P0",
                            category="electrical_reverse_polarity",
                            message=(
                                f"Unidirectional TVS {peer} ({pc.manufacturer_part or pc.value}) sits on raw "
                                f"battery/DC input connector {c.designator} rail '{rnet}' upstream of reverse-polarity protection "
                                "(reverse input forward-conducts TVS to -0.8..-1.5V, shorting supply & exceeding -0.3V abs-max)."
                            ),
                            location=pc.source_file,
                            designator=peer,
                            net=rnet,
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

    # ELEC-09: Power Schottky OR-ing into MOSFET gate/control node with high-Z (>=22kΩ parallel eq) pull-down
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
            if pulldown_ohms:
                if any(v <= 0.0 for _, v in pulldown_ohms):
                    eq_ohms = 0.0
                else:
                    eq_ohms = 1.0 / sum(1.0 / v for _, v in pulldown_ohms)
                if eq_ohms >= 22_000.0:
                    min_r_des, _ = min(pulldown_ohms, key=lambda kv: kv[1])
                    findings.append(
                        Finding(
                            rule_id="ELEC-09",
                            severity="P0",
                            category="electrical_leakage",
                            message=(
                                f"Power Schottky {d_des} shares MOSFET {mos_peers} control node '{net}' with high-Z "
                                f"pull-down ({eq_ohms / 1000.0:.1f} kΩ >= 22 kΩ); 85°C reverse leakage "
                                "(80-500 µA) lifts gate voltage and causes turn-off failure."
                            ),
                            designator=min_r_des,
                            net=net,
                            evidence={"schottky": d_des, "mosfets": mos_peers, "pulldown_eq_ohms": round(eq_ohms, 1)},
                        )
                    )

    return findings, observations


def _scan_mechanical_pitfalls(
    snapshot: ProjectSnapshot,
    corridors: list[KeepoutCorridorSpec],
) -> list[Finding]:
    """Check `MECH-02` narrow-pitch pogo diameter clearance (THT & SMD pogos) and `MECH-03` 3D plug keepout corridors."""
    findings: list[Finding] = []
    auth_comps = [c for c in snapshot.authoritative_components() if c.domain == "PCB"]
    pogos = [
        c
        for c in auth_comps
        if c.add_into_bom
        and c.mount_type != "DNP"
        and (
            (c.designator or "").upper().startswith("PG")
            or ((c.designator or "").upper().startswith("TP") and c.mount_type == "THT")
            or "POGO" in _comp_text(c)
        )
        and c.x is not None
        and c.y is not None
    ]
    pad_max_diam_by_des: dict[str, float] = defaultdict(float)
    comp_bbox_mm: dict[str, tuple[float, float, float, float]] = {}
    for pad in snapshot.placed_pads:
        if pad.designator and not pad.is_free_pad:
            pad_max_diam_by_des[pad.designator] = max(
                pad_max_diam_by_des[pad.designator],
                pad.width_mm,
                pad.height_mm,
            )
            px = pad.world_x_mil * MIL_TO_MM
            py = pad.world_y_mil * MIL_TO_MM
            hw = pad.width_mm / 2.0
            hh = pad.height_mm / 2.0
            if pad.designator not in comp_bbox_mm:
                comp_bbox_mm[pad.designator] = (px - hw, py - hh, px + hw, py + hh)
            else:
                bx1, by1, bx2, by2 = comp_bbox_mm[pad.designator]
                comp_bbox_mm[pad.designator] = (min(bx1, px - hw), min(by1, py - hh), max(bx2, px + hw), max(by2, py + hh))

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
        for c in auth_comps:
            if not c.add_into_bom or c.mount_type == "DNP" or c.x is None or c.y is None:
                continue
            des_u = (c.designator or "").upper()
            if des_u in allowed:
                continue
            is_tall = c.mount_type == "THT" or des_u.startswith(("J", "CN", "USB", "SW", "L", "BT"))
            if not is_tall:
                continue
            cx_mm = c.x * MIL_TO_MM
            cy_mm = c.y * MIL_TO_MM
            cb = comp_bbox_mm.get(c.designator, (cx_mm, cy_mm, cx_mm, cy_mm))
            overlaps = not (cb[2] < x_lo or x_hi < cb[0] or cb[3] < y_lo or y_hi < cb[1])
            if overlaps:
                findings.append(
                    Finding(
                        rule_id="MECH-03",
                        severity="P0",
                        category="mechanical_keepout_corridor",
                        message=(
                            f"Tall component {c.designator} at ({cx_mm:.2f}, {cy_mm:.2f}) mm obstructs "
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

    for inv_err in snapshot.input_validation_errors():
        findings.append(
            Finding(
                rule_id="G3-00-INVALID-PROJECT",
                severity="P0",
                category="invalid_project_input",
                message=inv_err,
                location=snapshot.root_path,
            )
        )

    no_pcb_netlist = not snapshot.placed_pads and not snapshot.pcb_documents()
    if no_pcb_netlist and snapshot.sch_documents():
        observations.append(
            Finding(
                rule_id="ELEC-OBS-NO-PCB-NETLIST",
                severity="P1",
                category="electrical_unverified",
                message="Input contains only schematic sheet(s) without synced PCB pad netlist; ELEC-01..09 & MECH-02..03 require PCB netlist.",
                location=snapshot.root_path,
            )
        )

    elec_f, elec_o = _scan_electrical_pitfalls(snapshot)
    findings.extend(elec_f)
    observations.extend(elec_o)

    specs: list[ZAxisStackupSpec] = list(z_axis_specs or [])
    corridors: list[KeepoutCorridorSpec] = []
    signoff_checked = 0
    signoff_unresolved = 0

    if stage3_config_path:
        cfg_p = Path(stage3_config_path).resolve()
        if cfg_p.is_file():
            try:
                raw = json.loads(cfg_p.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    raise ValueError(f"Expected JSON object at root, got {type(raw).__name__}")
                known_s3_keys = {"keepout_corridors", "z_axis_stacks", "signoff_items"}
                if not (known_s3_keys & set(raw.keys())):
                    raise ValueError(
                        "Stage 3 config must contain at least one of: keepout_corridors, z_axis_stacks, signoff_items"
                    )
                for k_list in known_s3_keys:
                    if k_list in raw and raw[k_list] is not None and not isinstance(raw[k_list], list):
                        raise ValueError(f"'{k_list}' must be a JSON list")
                for item in raw.get("keepout_corridors", []) or []:
                    if not isinstance(item, dict):
                        raise ValueError("keepout_corridors entry must be a JSON object")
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
                    if not isinstance(item, dict):
                        raise ValueError("z_axis_stacks entry must be a JSON object")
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
                            min_crush_margin_mm=float(item.get("min_crush_margin_mm", 0.30)),
                            min_compress_margin_mm=float(item.get("min_compress_margin_mm", 0.50)),
                        )
                    )
                for item in raw.get("signoff_items", []) or []:
                    if not isinstance(item, dict):
                        raise ValueError("signoff_items entry must be a JSON object")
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
            except Exception as exc:  # noqa: BLE001
                findings.append(
                    Finding(
                        rule_id="G3-00-INVALID-CONFIG",
                        severity="P0",
                        category="stage3_config",
                        message=f"Failed to parse Stage 3 sign-off JSON '{cfg_p.name}': {exc}",
                        location=str(cfg_p).replace("\\", "/"),
                    )
                )
        else:
            findings.append(
                Finding(
                    rule_id="G3-00-MISSING-CONFIG",
                    severity="P0",
                    category="stage3_config",
                    message=f"Specified Stage 3 sign-off config file does not exist: {cfg_p}",
                    location=str(cfg_p).replace("\\", "/"),
                )
            )

    findings.extend(_scan_mechanical_pitfalls(snapshot, corridors))
    for spec in specs:
        ok, m, err_finding = evaluate_z_axis_stackup(spec)
        z_results.append({"name": spec.name, "ok": ok, **m})
        if err_finding is not None:
            findings.append(err_finding)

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
    status = "FAIL" if has_p0 else ("WARN" if (no_pcb_netlist and snapshot.sch_documents()) else "PASS")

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
