"""Gate 3B: Hardware ↔ Firmware Zero-Trust Pin, I²C & Cold-Boot Strapping Alignment Gate.

Parses firmware configuration / source files with zero third-party dependencies:
- ESPHome `.yaml` / `.yml` (`board:`, `sda:`, `scl:`, `pin:`, `number:`, `pin_a:`, `pin_b:`, `address: 0x..`, `USB_SERIAL_JTAG`)
- C / C++ / Arduino / ESP-IDF headers & sources (`.h`, `.hpp`, `.c`, `.cpp`, `.ino`: `#define PIN_* GPIO_NUM_xx`, `constexpr int PIN_* = xx`)
- JSON pinmaps (`.json`)

Cross-verifies firmware intent against the WAL-folded `.esch2`/`.epcb2` hardware netlist:
- `FW-PIN-01` (`P0`): Firmware GPIO not exposed on MCU/carrier or connected to an unrouted dead-end pad.
- `FW-I2C-SWAP-01` (`P0`): Firmware `sda` / `scl` swapped relative to hardware `*SDA*` / `*SCL*` nets.
- `FW-I2C-ADDR-01` (`P0`): Duplicate 7-bit I²C slave address collision on the same bus.
- `FW-USB-PIN-01` (`P0`): Firmware hijacks native USB `D-/D+` pins (`GPIO19`/`GPIO20` on ESP32-S3) while `USB_SERIAL_JTAG` or hardware USB D+/D- is active.
- `FW-STRAPPING-01` (`P0`): Cold-boot strapping pin contention (e.g. ESP32-S3 `GPIO45` pulled high to `3V3`, switching `VDD_SPI` flash rail to `1.8 V`).
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Finding, GateResult
from .wal_parser import ProjectSnapshot, WalSubDocument

# Authoritative XIAO D0..D10 -> SoC GPIO tables (verified via hw-docs xiao-esp32-s3-pinout.md)
XIAO_D_TO_GPIO: dict[str, dict[str, int]] = {
    "esp32s3": {
        "D0": 1,
        "D1": 2,
        "D2": 3,
        "D3": 4,
        "D4": 5,
        "D5": 6,
        "D6": 43,
        "D7": 44,
        "D8": 7,
        "D9": 8,
        "D10": 9,
    },
    "esp32c3": {
        "D0": 2,
        "D1": 3,
        "D2": 4,
        "D3": 5,
        "D4": 6,
        "D5": 7,
        "D6": 21,
        "D7": 20,
        "D8": 8,
        "D9": 9,
        "D10": 10,
    },
    "esp32c6": {
        "D0": 0,
        "D1": 1,
        "D2": 2,
        "D3": 21,
        "D4": 22,
        "D5": 23,
        "D6": 16,
        "D7": 17,
        "D8": 19,
        "D9": 20,
        "D10": 18,
    },
}

XIAO_ESP32S3_BACKSIDE_GPIO: dict[str, int] = {
    "MTDO": 40,
    "MTCK": 39,
    "MTMS": 42,
    "MTDI": 41,
}

NATIVE_USB_GPIOS: dict[str, set[int]] = {
    "esp32s3": {19, 20},
    "esp32c3": {18, 19},
    "esp32c6": {12, 13},
}


@dataclass
class FirmwareSpec:
    source_path: str
    mcu_family: str = "esp32s3"  # "esp32s3" | "esp32c3" | "esp32c6" | "generic"
    is_xiao_carrier: bool = False
    uses_usb_serial_jtag: bool = False
    gpios: dict[int, list[str]] = field(default_factory=lambda: defaultdict(list))
    i2c_sda_gpio: int | None = None
    i2c_scl_gpio: int | None = None
    i2c_addresses: list[tuple[int, str]] = field(default_factory=list)


def _strip_line_comment(line: str, comment_prefix: str = "#") -> str:
    idx = line.find(comment_prefix)
    return line[:idx] if idx != -1 else line


def _detect_family_from_text(text: str) -> tuple[str, bool]:
    low = text.lower()
    is_xiao = "xiao" in low
    if "esp32c3" in low or "esp32-c3" in low:
        return "esp32c3", is_xiao
    if "esp32c6" in low or "esp32-c6" in low:
        return "esp32c6", is_xiao
    if "esp32s3" in low or "esp32-s3" in low:
        return "esp32s3", is_xiao
    return "generic", is_xiao


def _strip_all_comments(text: str, suffix: str) -> str:
    prefix = "#" if suffix in {".yaml", ".yml"} else "//"
    return "\n".join(_strip_line_comment(ln, prefix) for ln in text.splitlines())


def parse_firmware_spec(firmware_path: str | Path) -> FirmwareSpec:
    """Parse GPIO bindings, I²C bus pins/addresses, and target MCU family from YAML/C/JSON."""
    p = Path(firmware_path).resolve()
    text = p.read_text(encoding="utf-8", errors="replace")
    suffix = p.suffix.lower()
    uncommented = _strip_all_comments(text, suffix)
    fam, is_xiao = _detect_family_from_text(uncommented if suffix != ".json" else text)
    spec = FirmwareSpec(
        source_path=str(p).replace("\\", "/"),
        mcu_family=fam,
        is_xiao_carrier=is_xiao,
        uses_usb_serial_jtag=("USB_SERIAL_JTAG" in uncommented.upper()),
    )

    if suffix == ".json":
        obj = json.loads(text)
        if isinstance(obj, dict):
            if obj.get("board"):
                spec.mcu_family, spec.is_xiao_carrier = _detect_family_from_text(str(obj["board"]))
            d_map_json = XIAO_D_TO_GPIO.get(spec.mcu_family, XIAO_D_TO_GPIO["esp32s3"])
            for role, pin_val in (obj.get("pins") or {}).items():
                pval_u = str(pin_val).strip().upper().replace("XIAO_", "")
                if pval_u in d_map_json:
                    g = d_map_json[pval_u]
                else:
                    m = re.search(r"(\d+)", str(pin_val))
                    if not m:
                        continue
                    g = int(m.group(1))
                spec.gpios[g].append(str(role))
                if str(role).lower() == "sda":
                    spec.i2c_sda_gpio = g
                elif str(role).lower() == "scl":
                    spec.i2c_scl_gpio = g
            for dev, addr_val in (obj.get("i2c_addresses") or {}).items():
                addr = int(str(addr_val), 0)
                spec.i2c_addresses.append((addr, str(dev)))
        return spec

    if suffix in {".yaml", ".yml"}:
        cur_id = "yaml_item"
        cur_platform = ""
        for raw_ln in text.splitlines():
            ln = _strip_line_comment(raw_ln, "#").strip()
            if not ln:
                continue
            m_plat = re.match(r"^-?\s*platform:\s*([A-Za-z0-9_]+)", ln)
            if m_plat:
                cur_platform = m_plat.group(1)
                cur_id = cur_platform
                continue
            m_id = re.match(r"^-?\s*id:\s*([A-Za-z0-9_]+)", ln)
            if m_id:
                cur_id = m_id.group(1)
                continue
            m_sda = re.match(r"^sda:\s*(?:GPIO|IO)?(\d+)\b", ln, re.IGNORECASE)
            if m_sda:
                g = int(m_sda.group(1))
                spec.i2c_sda_gpio = g
                spec.gpios[g].append("i2c.sda")
                continue
            m_scl = re.match(r"^scl:\s*(?:GPIO|IO)?(\d+)\b", ln, re.IGNORECASE)
            if m_scl:
                g = int(m_scl.group(1))
                spec.i2c_scl_gpio = g
                spec.gpios[g].append("i2c.scl")
                continue
            m_pin = re.match(
                r"^(?:pin|number|pin_a|pin_b|cs_pin|clk_pin|mosi_pin|miso_pin|dc_pin|reset_pin):\s*(?:GPIO|IO)?(\d+)\b",
                ln,
                re.IGNORECASE,
            )
            if m_pin:
                g = int(m_pin.group(1))
                key_name = ln.split(":", 1)[0].strip()
                spec.gpios[g].append(f"{cur_id}.{key_name}")
                continue
            m_addr = re.match(r"^address:\s*(0x[0-9A-Fa-f]+|\d+)\b", ln)
            if m_addr:
                spec.i2c_addresses.append((int(m_addr.group(1), 0), cur_platform or cur_id))
        return spec

    # C / C++ / Arduino / DTS header & source fallback
    d_map = XIAO_D_TO_GPIO.get(spec.mcu_family, XIAO_D_TO_GPIO["esp32s3"])
    for raw_ln in text.splitlines():
        ln = _strip_line_comment(raw_ln, "//").strip()
        if not ln:
            continue
        m_def = re.match(
            r"^#define\s+([A-Za-z0-9_]+)\s+(?:GPIO_NUM_(\d+)|GPIO(\d+)|(XIAO_D\d+)|(\d+))\b",
            ln,
        )
        if m_def:
            sym_name = m_def.group(1)
            if "ADDR" in sym_name.upper() and m_def.group(5):
                spec.i2c_addresses.append((int(m_def.group(5), 0), sym_name))
                continue
            if m_def.group(4):
                dx = m_def.group(4).replace("XIAO_", "")
                if dx in d_map:
                    g = d_map[dx]
                    spec.gpios[g].append(sym_name)
            elif any(tok in sym_name.upper() for tok in ("PIN", "GPIO", "SDA", "SCL", "PWM", "EN", "LED", "ADC")):
                num_str = m_def.group(2) or m_def.group(3) or m_def.group(5)
                if num_str is not None:
                    g = int(num_str)
                    spec.gpios[g].append(sym_name)
                    if "SDA" in sym_name.upper():
                        spec.i2c_sda_gpio = g
                    elif "SCL" in sym_name.upper():
                        spec.i2c_scl_gpio = g
        m_hex = re.match(r"^#define\s+([A-Za-z0-9_]*ADDR[A-Za-z0-9_]*)\s+(0x[0-9A-Fa-f]+)\b", ln)
        if m_hex:
            spec.i2c_addresses.append((int(m_hex.group(2), 16), m_hex.group(1)))
        m_ce = re.match(
            r"^(?:static\s+)?(?:constexpr|const)\s+(?:int|uint8_t|uint32_t|gpio_num_t|auto)\s+([A-Za-z0-9_]+)\s*=\s*(?:GPIO_NUM_(\d+)|GPIO(\d+)|(XIAO_D\d+)|(0x[0-9A-Fa-f]+|\d+))\s*;",
            ln,
        )
        if m_ce:
            sym_name = m_ce.group(1)
            if "ADDR" in sym_name.upper() and m_ce.group(5):
                spec.i2c_addresses.append((int(m_ce.group(5), 0), sym_name))
            elif m_ce.group(4):
                dx = m_ce.group(4).replace("XIAO_", "")
                if dx in d_map:
                    spec.gpios[d_map[dx]].append(sym_name)
            elif any(tok in sym_name.upper() for tok in ("PIN", "GPIO", "SDA", "SCL", "PWM", "EN", "LED", "ADC")):
                nstr = m_ce.group(2) or m_ce.group(3) or m_ce.group(5)
                if nstr is not None:
                    g = int(nstr, 0)
                    spec.gpios[g].append(sym_name)
                    if "SDA" in sym_name.upper():
                        spec.i2c_sda_gpio = g
                    elif "SCL" in sym_name.upper():
                        spec.i2c_scl_gpio = g

    return spec


def _extract_hardware_gpio_nets(
    snapshot: ProjectSnapshot,
    mcu_family: str,
) -> tuple[dict[int, str], dict[str, set[str]], bool]:
    """Resolve `gpio_num -> pcb_net_name` across XIAO headers/module OR direct SoC/WROOM pads.

    Returns `(gpio_to_net, net_to_designators, has_hardware_usb_nets)`.
    """
    gpio_to_net: dict[int, str] = {}
    net_to_des: dict[str, set[str]] = defaultdict(set)
    pads_by_des: dict[str, dict[str, str]] = defaultdict(dict)

    for pad in snapshot.placed_pads:
        if pad.designator:
            pads_by_des[pad.designator][pad.pad_num] = (pad.net_name or "").strip()
            if pad.net_name:
                net_to_des[pad.net_name.strip()].add(pad.designator)

    has_hw_usb = any(
        re.search(r"(?:USB_?D[PMN]|D\+|D-)", n, re.IGNORECASE) for n in net_to_des
    )

    d_map = XIAO_D_TO_GPIO.get(mcu_family, XIAO_D_TO_GPIO["esp32s3"])

    # 1. Direct 25-pad XIAO-ESP32-S3 SMD module (`113991114` / `U_XIAO` / `XIAO`)
    for comp in snapshot.authoritative_components():
        txt = f"{comp.designator} {comp.manufacturer_part} {comp.value} {comp.footprint}".upper()
        if ("113991114" in txt or "XIAO" in txt) and comp.designator in pads_by_des:
            pmap = pads_by_des[comp.designator]
            if len(pmap) >= 14:
                for idx in range(1, 8):
                    gpio_to_net[d_map[f"D{idx - 1}"]] = pmap.get(str(idx), "")
                for idx, dname in ((8, "D7"), (9, "D8"), (10, "D9"), (11, "D10")):
                    gpio_to_net[d_map[dname]] = pmap.get(str(idx), "")
                if mcu_family == "esp32s3":
                    for pnum, gnum in (("15", 40), ("17", 39), ("18", 20), ("19", 19), ("20", 42), ("22", 41)):
                        if pnum in pmap:
                            gpio_to_net[gnum] = pmap[pnum]

    # 2. Dual 7-pin XIAO female headers (`JX1`/`J_XIAO_L` + `JX2`/`J_XIAO_R`)
    left_hdr = next((d for d in ("JX1", "J_XIAO_L", "J_MCU_L") if d in pads_by_des), None)
    right_hdr = next((d for d in ("JX2", "J_XIAO_R", "J_MCU_R") if d in pads_by_des), None)
    if left_hdr:
        lmap = pads_by_des[left_hdr]
        for idx in range(1, 8):
            g = d_map[f"D{idx - 1}"]
            if str(idx) in lmap:
                gpio_to_net[g] = lmap[str(idx)]
    if right_hdr:
        rmap = pads_by_des[right_hdr]
        # Auto-detect JX2 orientation from 5V/GND/3V3 power pins (pins 7/6/5 vs pins 1/2/3)
        p7_u = rmap.get("7", "").upper()
        p1_u = rmap.get("1", "").upper()
        if "5V" in p7_u or "GND" in rmap.get("6", "").upper():
            pin_order = [("1", "D7"), ("2", "D8"), ("3", "D9"), ("4", "D10")]
        elif "5V" in p1_u or "GND" in rmap.get("2", "").upper():
            pin_order = [("7", "D7"), ("6", "D8"), ("5", "D9"), ("4", "D10")]
        else:
            pin_order = [("1", "D7"), ("2", "D8"), ("3", "D9"), ("4", "D10")]
        for pnum, dname in pin_order:
            if pnum in rmap:
                gpio_to_net[d_map[dname]] = rmap[pnum]

    # 3. Backside pogo net inference (`MTDO`/`MTCK`/`MTMS`/`MTDI`/`USB_DP`/`USB_DM`)
    if mcu_family == "esp32s3":
        for pad in snapshot.placed_pads:
            if not pad.designator.upper().startswith(("PG", "TP")):
                continue
            nu = (pad.net_name or "").upper()
            for tok, gnum in XIAO_ESP32S3_BACKSIDE_GPIO.items():
                if tok in nu:
                    gpio_to_net.setdefault(gnum, pad.net_name)
            if "USB_DP" in nu or "D+" in nu:
                gpio_to_net.setdefault(20, pad.net_name)
            elif "USB_DM" in nu or "USB_DN" in nu or "D-" in nu:
                gpio_to_net.setdefault(19, pad.net_name)

    # 4. Direct SoC / module pad numbers (`GPIO45`, `IO14`) or embedded SYMBOL Pin Name -> Pin Number
    symbols: dict[str, WalSubDocument] = {}
    for doc in snapshot.documents:
        symbols.update(doc.subdocs_by_type("SYMBOL"))

    for comp in snapshot.sch_components:
        if not comp.designator.upper().startswith("U") or not comp.symbol_uuid:
            continue
        sdoc = symbols.get(comp.symbol_uuid)
        if sdoc is None or comp.designator not in pads_by_des:
            continue
        pin_num_by_id: dict[str, str] = {}
        pin_name_by_id: dict[str, str] = {}
        for attr in sdoc.by_type("ATTR"):
            ap = attr.payload
            pid = str(ap.get("parentId") or "")
            k = str(ap.get("key") or "").strip().lower()
            v = str(ap.get("value") or "").strip()
            if k == "pin number":
                pin_num_by_id[pid] = v
            elif k == "pin name":
                pin_name_by_id[pid] = v
        for pid, pname in pin_name_by_id.items():
            m = re.search(r"(?:GPIO|IO)(\d+)\b", pname, re.IGNORECASE)
            pnum = pin_num_by_id.get(pid, "")
            if m and pnum in pads_by_des[comp.designator]:
                gpio_to_net.setdefault(int(m.group(1)), pads_by_des[comp.designator][pnum])

    for pad in snapshot.placed_pads:
        if not pad.designator.upper().startswith(("U", "IC")):
            continue
        m = re.match(r"^(?:GPIO|IO)_?(\d+)$", pad.pad_num.strip(), re.IGNORECASE)
        if m:
            gpio_to_net.setdefault(int(m.group(1)), (pad.net_name or "").strip())

    return gpio_to_net, net_to_des, has_hw_usb


def _audit_strapping_pins(
    snapshot: ProjectSnapshot,
    mcu_family: str,
    gpio_to_net: dict[int, str],
    net_to_des: dict[str, set[str]],
) -> tuple[list[Finding], list[Finding]]:
    """Verify cold-boot strapping pin pull-ups/pull-downs against datasheet boot tables."""
    findings: list[Finding] = []
    observations: list[Finding] = []

    comp_to_nets: dict[str, set[str]] = defaultdict(set)
    for pad in snapshot.placed_pads:
        if pad.designator and pad.net_name:
            comp_to_nets[pad.designator].add(pad.net_name.strip())

    high_rails = {"3V3", "3.3V", "VDD", "VCC", "5V", "5V_XIAO", "XIAO_3V3"}
    gnd_rails = {"GND", "PGND", "AGND"}

    def _has_resistor_to(net: str, target_rails: set[str]) -> list[str]:
        if not net:
            return []
        hits: list[str] = []
        for des in sorted(net_to_des.get(net, set())):
            if not des.upper().startswith("R"):
                continue
            other = {n.upper() for n in (comp_to_nets.get(des, set()) - {net})}
            if other & target_rails:
                hits.append(des)
        return hits

    if mcu_family == "esp32s3":
        # GPIO45 selects VDD_SPI (0=3.3V default internal pull-down, 1=1.8V -> bricks 3.3V flash modules!)
        net45 = gpio_to_net.get(45, "")
        pu45 = _has_resistor_to(net45, high_rails)
        if pu45:
            findings.append(
                Finding(
                    rule_id="FW-STRAPPING-01",
                    severity="P0",
                    category="firmware_strapping",
                    message=(
                        f"ESP32-S3 strapping pin GPIO45 (net '{net45}') is externally pulled high via {pu45} "
                        "(switches VDD_SPI flash voltage from 3.3V to 1.8V at cold boot and bricks boot; see ESP32-S3 Datasheet §2.8)."
                    ),
                    net=net45,
                    evidence={"gpio": 45, "pullup_resistors": pu45},
                )
            )
        # GPIO46 must be 0 at boot; external pull-up with GPIO0=0 enters invalid/ROM mode
        net46 = gpio_to_net.get(46, "")
        pu46 = _has_resistor_to(net46, high_rails)
        if pu46:
            findings.append(
                Finding(
                    rule_id="FW-STRAPPING-01",
                    severity="P0",
                    category="firmware_strapping",
                    message=(
                        f"ESP32-S3 strapping pin GPIO46 (net '{net46}') has external pull-up {pu46} "
                        "(must sample LOW at reset; ESP32-S3 Datasheet §2.8)."
                    ),
                    net=net46,
                    evidence={"gpio": 46, "pullup_resistors": pu46},
                )
            )
        # GPIO0 stiff pull-down to GND without momentary switch forces Download Boot
        net0 = gpio_to_net.get(0, "")
        pd0 = _has_resistor_to(net0, gnd_rails)
        if pd0:
            findings.append(
                Finding(
                    rule_id="FW-STRAPPING-01",
                    severity="P0",
                    category="firmware_strapping",
                    message=(
                        f"ESP32-S3 strapping pin GPIO0 (net '{net0}') has permanent pull-down {pd0} to GND "
                        "(forces Download Boot at every cold power-on)."
                    ),
                    net=net0,
                    evidence={"gpio": 0, "pulldown_resistors": pd0},
                )
            )

    elif mcu_family in {"esp32c3", "esp32c6"}:
        net9 = gpio_to_net.get(9, "")
        pd9 = _has_resistor_to(net9, gnd_rails)
        if pd9:
            findings.append(
                Finding(
                    rule_id="FW-STRAPPING-01",
                    severity="P0",
                    category="firmware_strapping",
                    message=f"{mcu_family.upper()} strapping pin GPIO9 (net '{net9}') has permanent pull-down {pd9} (forces Download Boot).",
                    net=net9,
                )
            )

    return findings, observations


def run_firmware_gate(
    snapshot: ProjectSnapshot,
    firmware_path: str | Path,
) -> GateResult:
    """Run Gate 3B (`G3B-FIRMWARE`) hardware-to-firmware GPIO, I²C & strapping parity check."""
    p = Path(firmware_path).resolve()
    if not p.is_file():
        return GateResult(
            gate_id="G3B-FIRMWARE",
            title="Hardware ↔ Firmware Pin & Strapping Alignment Gate",
            status="FAIL",
            hard_blocking=True,
            findings=[
                Finding(
                    rule_id="FW-00-MISSING-FILE",
                    severity="P0",
                    category="firmware_input",
                    message=f"Specified firmware config/header file does not exist: {p}",
                    location=str(p).replace("\\", "/"),
                )
            ],
        )

    spec = parse_firmware_spec(p)
    eff_family = spec.mcu_family
    if eff_family == "generic":
        for c in snapshot.authoritative_components():
            det, _ = _detect_family_from_text(f"{c.manufacturer_part} {c.value} {c.footprint}")
            if det != "generic":
                eff_family = det
                break

    gpio_to_net, net_to_des, has_hw_usb = _extract_hardware_gpio_nets(snapshot, eff_family)
    findings: list[Finding] = []
    observations: list[Finding] = []

    # 1. Cold-boot strapping pin hardware contention audit
    sf, so = _audit_strapping_pins(snapshot, eff_family, gpio_to_net, net_to_des)
    findings.extend(sf)
    observations.extend(so)

    # 2. Native USB D-/D+ GPIO hijack check (`FW-USB-PIN-01`)
    usb_gpios = NATIVE_USB_GPIOS.get(eff_family, set())
    if spec.uses_usb_serial_jtag or has_hw_usb:
        for ug in sorted(usb_gpios):
            if ug in spec.gpios:
                findings.append(
                    Finding(
                        rule_id="FW-USB-PIN-01",
                        severity="P0",
                        category="firmware_usb_conflict",
                        message=(
                            f"Firmware assigns native USB D-/D+ pin GPIO{ug} ({spec.gpios[ug]}) while "
                            "USB_SERIAL_JTAG or hardware USB D+/D- is active (breaks USB flashing/console)."
                        ),
                        location=spec.source_path,
                        evidence={"gpio": ug, "roles": spec.gpios[ug]},
                    )
                )

    # 3. Every firmware GPIO must map to a routed hardware net with >=2 endpoints (`FW-PIN-01`)
    mcu_like_holders = {"JX1", "JX2", "J_XIAO_L", "J_XIAO_R"}
    for gnum, roles in sorted(spec.gpios.items()):
        if gnum not in gpio_to_net:
            findings.append(
                Finding(
                    rule_id="FW-PIN-01",
                    severity="P0",
                    category="firmware_pin_unmapped",
                    message=(
                        f"Firmware uses GPIO{gnum} ({roles}), which is not exposed on the board's "
                        f"MCU/carrier headers (available GPIOs: {sorted(gpio_to_net)})."
                    ),
                    location=spec.source_path,
                    evidence={"gpio": gnum, "roles": roles},
                )
            )
            continue
        hw_net = gpio_to_net[gnum]
        peers = net_to_des.get(hw_net, set()) if hw_net else set()
        has_carrier_headers = bool(peers & mcu_like_holders)
        ext_peers = peers - mcu_like_holders
        unrouted = (not hw_net) or (len(peers) < 2) or (has_carrier_headers and not ext_peers)
        if unrouted:
            findings.append(
                Finding(
                    rule_id="FW-PIN-01",
                    severity="P0",
                    category="firmware_pin_unrouted",
                    message=(
                        f"Firmware uses GPIO{gnum} ({roles}), but hardware pad is unrouted or "
                        f"has no external load (net='{hw_net}', attached={sorted(peers)})."
                    ),
                    location=spec.source_path,
                    net=hw_net or None,
                    evidence={"gpio": gnum, "roles": roles, "attached": sorted(peers)},
                )
            )

    # 4. I²C SDA/SCL swap check (`FW-I2C-SWAP-01`) & pull-up presence (`FW-I2C-PULLUP-01`)
    if spec.i2c_sda_gpio is not None and spec.i2c_sda_gpio in gpio_to_net:
        sda_net = gpio_to_net[spec.i2c_sda_gpio]
        if "SCL" in sda_net.upper() and "SDA" not in sda_net.upper():
            findings.append(
                Finding(
                    rule_id="FW-I2C-SWAP-01",
                    severity="P0",
                    category="firmware_i2c",
                    message=(
                        f"Firmware `i2c.sda` (GPIO{spec.i2c_sda_gpio}) is wired to hardware clock net '{sda_net}' "
                        "(SDA/SCL pins are swapped between firmware and schematic!)."
                    ),
                    location=spec.source_path,
                    net=sda_net,
                )
            )
    if spec.i2c_scl_gpio is not None and spec.i2c_scl_gpio in gpio_to_net:
        scl_net = gpio_to_net[spec.i2c_scl_gpio]
        if "SDA" in scl_net.upper() and "SCL" not in scl_net.upper():
            findings.append(
                Finding(
                    rule_id="FW-I2C-SWAP-01",
                    severity="P0",
                    category="firmware_i2c",
                    message=(
                        f"Firmware `i2c.scl` (GPIO{spec.i2c_scl_gpio}) is wired to hardware data net '{scl_net}' "
                        "(SDA/SCL pins are swapped between firmware and schematic!)."
                    ),
                    location=spec.source_path,
                    net=scl_net,
                )
            )

    for role_label, bus_gpio in (("SDA", spec.i2c_sda_gpio), ("SCL", spec.i2c_scl_gpio)):
        if bus_gpio is not None and bus_gpio in gpio_to_net:
            bnet = gpio_to_net[bus_gpio]
            if bnet and not any(d.upper().startswith("R") for d in net_to_des.get(bnet, set())):
                observations.append(
                    Finding(
                        rule_id="FW-I2C-PULLUP-01",
                        severity="P1",
                        category="firmware_i2c",
                        message=f"I²C {role_label} net '{bnet}' (GPIO{bus_gpio}) has no external pull-up resistor R* on PCB.",
                        location=spec.source_path,
                        net=bnet,
                    )
                )

    # 5. Duplicate I²C 7-bit slave address collision (`FW-I2C-ADDR-01`)
    by_addr: dict[int, list[str]] = defaultdict(list)
    for addr, dev in spec.i2c_addresses:
        by_addr[addr].append(dev)
    for addr, devs in sorted(by_addr.items()):
        if len(devs) > 1:
            findings.append(
                Finding(
                    rule_id="FW-I2C-ADDR-01",
                    severity="P0",
                    category="firmware_i2c_address",
                    message=f"Duplicate I²C 7-bit slave address 0x{addr:02X} shared by multiple firmware devices {devs}.",
                    location=spec.source_path,
                    evidence={"address_hex": f"0x{addr:02X}", "devices": devs},
                )
            )

    has_p0 = any(f.severity == "P0" for f in findings)
    return GateResult(
        gate_id="G3B-FIRMWARE",
        title="Hardware ↔ Firmware Pin & Strapping Alignment Gate",
        status="FAIL" if has_p0 else "PASS",
        hard_blocking=True,
        findings=findings,
        observations=observations,
        metrics={
            "mcu_family": spec.mcu_family,
            "firmware_pins_checked": len(spec.gpios),
            "hardware_gpios_resolved": len(gpio_to_net),
            "i2c_devices_checked": len(spec.i2c_addresses),
            "uses_usb_serial_jtag": spec.uses_usb_serial_jtag,
        },
    )
