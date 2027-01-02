"""Gate 3B: Hardware ↔ Firmware Zero-Trust Pin, I²C & Cold-Boot Strapping Alignment Gate.

Parses firmware configuration / source files with zero third-party dependencies:
- ESPHome `.yaml` / `.yml` (quoted/unquoted `GPIOxx`, `D0..D10`, list items, multi-bus I²C, 7-bit I²C addresses)
- C / C++ / Arduino / ESP-IDF headers & sources (`/* ... */` comment stripping, parenthesized macros, `XIAO_D*`, non-pin constant filtering)
- JSON pinmaps (`.json` with boolean `uses_usb_serial_jtag` and `GPIOxx` extraction)

Cross-verifies firmware intent against the WAL-folded `.esch2`/`.epcb2` hardware netlist:
- `FW-00-MISSING-FILE` / `FW-00-EMPTY-SPEC` (`P0`): Fail-closed on missing or 0-pin firmware spec.
- `FW-PIN-01` (`P0`): Firmware GPIO not exposed on MCU/carrier or connected to an unrouted dead-end pad.
- `FW-I2C-SWAP-01` (`P0`): Firmware `sda` / `scl` swapped relative to hardware `*SDA*` / `*SCL*` nets.
- `FW-I2C-ADDR-01` (`P0`): Duplicate 7-bit I²C slave address collision on the same bus.
- `FW-USB-PIN-01` (`P0`): Firmware hijacks native USB `D-/D+` pins while `USB_SERIAL_JTAG` or hardware USB is active.
- `FW-STRAPPING-01` (`P0`): Cold-boot strapping pin contention (excluding DNP resistors; catching direct rail ties).
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding, GateResult
from .wal_parser import MULTIPART_DES_RE, ComponentMeta, ProjectSnapshot, WalSubDocument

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

NON_PIN_C_SYM_RE = re.compile(
    r"(?:^|_)(?:FREQ|FREQUENCY|HZ|KHZ|MHZ|LEN|LENGTH|SIZE|COUNT|CNT|BITS|RES|RESOLUTION|DUTY|MAX|MIN|MS|US|SEC|TIMEOUT|BAUD|BAUDRATE|CHANNEL|DEBUG|VERSION|ADDR|ADDRESS)(?:$|_)|^ENABLE_DEBUG$",
    re.IGNORECASE,
)
PIN_C_TOKEN_RE = re.compile(
    r"(?:^|_)(?:PIN|GPIO|IO|SDA|SCL|MOSI|MISO|SCLK|SCK|CS|SS|TX|RX|PWM|TACH|LED|BTN|SW|RST|RESET|INT|CSN|DC)(?:$|_\d*|\d+)",
    re.IGNORECASE,
)
NON_I2C_YAML_PLATFORMS = {"modbus", "modbus_controller", "dallas", "dallas_temp", "uart", "ble_client"}
YAML_EXPANDER_KEYS = {"pcf8574", "pcf8575", "mcp23017", "mcp23008", "pca9554", "tca9554", "xl9535", "aw9523", "sn74hc595", "ch422g"}
YAML_EXPLICIT_PIN_KEYS = (
    "pin|pin_a|pin_b|cs_pin|clk_pin|mosi_pin|miso_pin|dc_pin|reset_pin|"
    "tx_pin|rx_pin|sda_pin|scl_pin|enable_pin|interrupt_pin|data_pin"
)
HIGH_RAIL_RE = re.compile(
    r"^(?:\+?(?:3V3|3\.3V|5V|1V8|1\.8V)(?:_|$)|(?:EXT|MCU|SYS|XIAO|BUS)_?(?:3V3|3\.3V|5V|1V8)(?:_|$)|\+?(?:VDD33|VDD_?3V3|VCC_?3V3|VCC|VDD|5V_XIAO)(?:$|_(?!SPI\b)))",
    re.IGNORECASE,
)
GND_RAIL_SET = {"GND", "PGND", "AGND", "DGND", "VSS"}
MCU_PART_KEYWORD_RE = re.compile(
    r"(?:ESP32|ESP8266|STM32|GD32|CH32|RP2040|RP2350|NRF52|NRF53|XIAO|WROOM|WROVER|MINI-1|PICO|MCU)",
    re.IGNORECASE,
)
NON_MCU_IC_PREFIX_RE = re.compile(
    r"^(?:W25Q|GD25|MX25|IS25|AT24|24LC|PCA95|TCA95|PCF85|MCP23|CH340|CP210|FT232|USBLC|SRV05|TPS5|LM5|SGM6|ADS11|TMP10|SHT4)",
    re.IGNORECASE,
)


@dataclass
class FirmwareSpec:
    source_path: str
    mcu_family: str = "esp32s3"  # "esp32s3" | "esp32c3" | "esp32c6" | "generic"
    is_xiao_carrier: bool = False
    uses_usb_serial_jtag: bool = False
    gpios: dict[int, list[str]] = field(default_factory=lambda: defaultdict(list))
    i2c_sda_gpio: int | None = None
    i2c_scl_gpio: int | None = None
    i2c_buses: list[tuple[int | None, int | None, str]] = field(default_factory=list)
    i2c_addresses: list[tuple[int, str]] = field(default_factory=list)
    i2c_address_buses: list[tuple[str, int, str]] = field(default_factory=list)


def _strip_line_comment(line: str, comment_prefix: str = "#") -> str:
    idx = line.find(comment_prefix)
    return line[:idx] if idx != -1 else line


def _detect_family_from_text(text: str) -> tuple[str, bool]:
    low = text.lower()
    is_xiao = "xiao" in low
    if re.search(r"esp32[-_]?c3", low):
        return "esp32c3", is_xiao
    if re.search(r"esp32[-_]?c6", low):
        return "esp32c6", is_xiao
    if re.search(r"esp32[-_]?s3", low):
        return "esp32s3", is_xiao
    return "generic", is_xiao


def _strip_all_comments(text: str, suffix: str) -> str:
    if suffix in {".yaml", ".yml"}:
        return "\n".join(_strip_line_comment(ln, "#") for ln in text.splitlines())
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return "\n".join(_strip_line_comment(ln, "//") for ln in no_block.splitlines())


def _resolve_pin_token(raw_val: str, d_map: dict[str, int]) -> int | None:
    cleaned = raw_val.strip().strip("\"'").strip()
    cleaned = re.sub(r"^static_cast<\s*[A-Za-z0-9_:]+\s*>\s*\((.*)\)$", r"\1", cleaned).strip()
    cleaned = re.sub(r"^\(\s*[A-Za-z_][A-Za-z0-9_:]*\s*\)\s*", "", cleaned).strip()
    while cleaned.startswith("(") and cleaned.endswith(")"):
        cleaned = cleaned[1:-1].strip()
    up = cleaned.upper()
    if up.startswith("XIAO_"):
        dx = up[5:]
        if dx in d_map:
            return d_map[dx]
    if up in d_map:
        return d_map[up]
    m_gpio = re.search(r"(?:^|(?<![A-Z0-9]))(?:GPIO_?NUM_?|GPIO|IO)_?(\d+)(?![A-Z0-9])", up)
    if m_gpio:
        return int(m_gpio.group(1))
    m_int = re.fullmatch(r"(\d+)[UL]*", up)
    if m_int:
        return int(m_int.group(1))
    return None


def _expand_yaml_substitutions(uncommented: str) -> str:
    """Expand ESPHome `substitutions:` (`${var}` and `$var`) before scanning YAML sections."""
    subs: dict[str, str] = {}
    in_subs = False
    for raw_ln in uncommented.splitlines():
        if not raw_ln.strip():
            continue
        if not raw_ln[0].isspace() and raw_ln.strip().endswith(":"):
            in_subs = raw_ln.strip()[:-1].strip().lower() == "substitutions"
            continue
        if in_subs:
            m_kv = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*['\"]?([^'\"]*?)['\"]?\s*$", raw_ln)
            if m_kv:
                subs[m_kv.group(1)] = m_kv.group(2).strip()
    if not subs:
        return uncommented
    out = uncommented
    for _ in range(3):
        prev = out
        out = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", lambda m: subs.get(m.group(1), m.group(0)), out)
        out = re.sub(r"\$([A-Za-z_][A-Za-z0-9_]*)\b", lambda m: subs.get(m.group(1), m.group(0)), out)
        if out == prev:
            break
    return out


def _parse_flow_dict(flow_str: str) -> dict[str, str]:
    inner = flow_str.strip()
    if inner.startswith("{") and inner.endswith("}"):
        inner = inner[1:-1]
    res: dict[str, str] = {}
    for part in inner.split(","):
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        ks = k.strip().strip("\"'")
        vs = v.strip().strip("\"'")
        if ks:
            res[ks] = vs
    return res


def parse_firmware_spec(
    firmware_path: str | Path,
    *,
    mcu_family_hint: str | None = None,
) -> FirmwareSpec:
    """Parse GPIO bindings, I²C bus pins/addresses, and target MCU family from YAML/C/JSON."""
    p = Path(firmware_path).resolve()
    text = p.read_text(encoding="utf-8", errors="replace")
    suffix = p.suffix.lower()
    uncommented = _strip_all_comments(text, suffix)
    fam, is_xiao = _detect_family_from_text(uncommented if suffix != ".json" else text)
    if fam == "generic" and mcu_family_hint and mcu_family_hint != "generic":
        fam = mcu_family_hint

    if suffix == ".json":
        obj = json.loads(text)
        usb_jtag = False
        if isinstance(obj, dict):
            if "uses_usb_serial_jtag" in obj:
                usb_jtag = bool(obj["uses_usb_serial_jtag"])
            elif isinstance(obj.get("usb"), str) and "USB_SERIAL_JTAG" in obj["usb"].upper():
                usb_jtag = True
            elif isinstance(obj.get("logger"), dict):
                usb_jtag = "USB_SERIAL_JTAG" in str(obj["logger"].get("hardware_uart") or "").upper()
        spec = FirmwareSpec(
            source_path=str(p).replace("\\", "/"),
            mcu_family=fam,
            is_xiao_carrier=is_xiao,
            uses_usb_serial_jtag=usb_jtag,
        )
        if isinstance(obj, dict):
            if obj.get("board"):
                b_fam, b_xiao = _detect_family_from_text(str(obj["board"]))
                if b_fam != "generic":
                    spec.mcu_family = b_fam
                if b_xiao:
                    spec.is_xiao_carrier = True
            d_map_json = XIAO_D_TO_GPIO.get(spec.mcu_family, XIAO_D_TO_GPIO["esp32s3"])
            for role, pin_val in (obj.get("pins") or {}).items():
                g = _resolve_pin_token(str(pin_val), d_map_json)
                if g is None:
                    continue
                role_s = str(role)
                role_l = role_s.lower()
                spec.gpios[g].append(role_s)
                if role_l == "sda" or role_l.endswith("_sda") or role_l.startswith("sda_"):
                    spec.i2c_sda_gpio = g
                elif role_l == "scl" or role_l.endswith("_scl") or role_l.startswith("scl_"):
                    spec.i2c_scl_gpio = g
            for dev, addr_val in (obj.get("i2c_addresses") or {}).items():
                if isinstance(addr_val, dict):
                    addr = int(str(addr_val.get("address")).strip().strip("\"'"), 0)
                    bus_id = str(addr_val.get("i2c_id") or "default").strip()
                else:
                    addr = int(str(addr_val).strip().strip("\"'"), 0)
                    bus_id = "default"
                spec.i2c_addresses.append((addr, str(dev)))
                spec.i2c_address_buses.append((bus_id, addr, str(dev)))
        return spec

    spec = FirmwareSpec(
        source_path=str(p).replace("\\", "/"),
        mcu_family=fam,
        is_xiao_carrier=is_xiao,
        uses_usb_serial_jtag=bool(
            re.search(r"hardware_uart\s*:\s*['\"]?USB_SERIAL_JTAG['\"]?|\bUSB_SERIAL_JTAG\b", uncommented, re.IGNORECASE)
        ),
    )
    d_map = XIAO_D_TO_GPIO.get(spec.mcu_family, XIAO_D_TO_GPIO["esp32s3"])

    if suffix in {".yaml", ".yml"}:
        expanded_yaml = _expand_yaml_substitutions(uncommented)
        d_map = XIAO_D_TO_GPIO.get(_detect_family_from_text(expanded_yaml)[0], d_map)
        cur_id = "yaml_item"
        cur_platform = ""
        cur_section = ""
        cur_i2c_id = "default"
        cur_bus_sda: int | None = None
        cur_bus_scl: int | None = None
        cur_item_addr: int | None = None
        cur_item_dev = ""
        pin_block_indent: int | None = None
        pin_block_key = "pin"
        pin_block_has_expander = False
        pin_block_pending_num: int | None = None
        pin_key_re = re.compile(
            rf"^(?:-\s*)?({YAML_EXPLICIT_PIN_KEYS})\s*:\s*(.*?)\s*$",
            re.IGNORECASE,
        )

        def _flush_pin_block() -> None:
            nonlocal pin_block_indent, pin_block_has_expander, pin_block_pending_num
            if pin_block_indent is not None and pin_block_pending_num is not None and not pin_block_has_expander:
                spec.gpios[pin_block_pending_num].append(f"{cur_id}.{pin_block_key}")
                if pin_block_key.lower() == "sda_pin" and spec.i2c_sda_gpio is None:
                    spec.i2c_sda_gpio = pin_block_pending_num
                elif pin_block_key.lower() == "scl_pin" and spec.i2c_scl_gpio is None:
                    spec.i2c_scl_gpio = pin_block_pending_num
            pin_block_indent = None
            pin_block_has_expander = False
            pin_block_pending_num = None

        def _flush_item_addr() -> None:
            nonlocal cur_item_addr, cur_item_dev, cur_i2c_id
            _flush_pin_block()
            if cur_item_addr is not None:
                spec.i2c_addresses.append((cur_item_addr, cur_item_dev or cur_platform or cur_id))
                spec.i2c_address_buses.append((cur_i2c_id or "default", cur_item_addr, cur_item_dev or cur_platform or cur_id))
                cur_item_addr = None
                cur_item_dev = ""
            cur_i2c_id = "default"

        def _flush_i2c_bus() -> None:
            nonlocal cur_bus_sda, cur_bus_scl
            if cur_section == "i2c" and (cur_bus_sda is not None or cur_bus_scl is not None):
                spec.i2c_buses.append((cur_bus_sda, cur_bus_scl, cur_id))
                cur_bus_sda, cur_bus_scl = None, None

        for raw_ln in expanded_yaml.splitlines():
            if not raw_ln.strip():
                continue
            indent = len(raw_ln) - len(raw_ln.lstrip(" "))
            if pin_block_indent is not None and indent <= pin_block_indent:
                _flush_pin_block()

            # Top-level `i2c: {sda: GPIO5, scl: GPIO6, id: bus_a}` inline flow mapping
            if not raw_ln[0].isspace():
                m_top_flow = re.match(r"^([A-Za-z0-9_]+)\s*:\s*(\{.*\})\s*$", raw_ln.strip())
                if m_top_flow and m_top_flow.group(1).lower() == "i2c":
                    _flush_item_addr()
                    _flush_i2c_bus()
                    cur_section = "i2c"
                    fmap = _parse_flow_dict(m_top_flow.group(2))
                    bid = fmap.get("id") or "i2c"
                    bsda = _resolve_pin_token(fmap["sda"], d_map) if "sda" in fmap else None
                    bscl = _resolve_pin_token(fmap["scl"], d_map) if "scl" in fmap else None
                    if bsda is not None:
                        if spec.i2c_sda_gpio is None:
                            spec.i2c_sda_gpio = bsda
                        spec.gpios[bsda].append(f"{bid}.sda")
                    if bscl is not None:
                        if spec.i2c_scl_gpio is None:
                            spec.i2c_scl_gpio = bscl
                        spec.gpios[bscl].append(f"{bid}.scl")
                    if bsda is not None or bscl is not None:
                        spec.i2c_buses.append((bsda, bscl, bid))
                    cur_section = ""
                    continue

            if not raw_ln[0].isspace() and raw_ln.strip().endswith(":"):
                _flush_item_addr()
                _flush_i2c_bus()
                cur_section = raw_ln.strip()[:-1].strip().lower()
                cur_platform = ""
                cur_id = cur_section or "yaml_item"
                continue

            ln = raw_ln.strip()
            if ln.startswith("-"):
                _flush_item_addr()
                cur_platform = ""
                if cur_section == "i2c":
                    _flush_i2c_bus()
                    cur_id = f"i2c_{len(spec.i2c_buses)}"
                    m_bus_flow = re.match(r"^-\s*(\{.*\})\s*$", ln)
                    if m_bus_flow:
                        fmap = _parse_flow_dict(m_bus_flow.group(1))
                        bid = fmap.get("id") or cur_id
                        bsda = _resolve_pin_token(fmap["sda"], d_map) if "sda" in fmap else None
                        bscl = _resolve_pin_token(fmap["scl"], d_map) if "scl" in fmap else None
                        if bsda is not None:
                            if spec.i2c_sda_gpio is None:
                                spec.i2c_sda_gpio = bsda
                            spec.gpios[bsda].append(f"{bid}.sda")
                        if bscl is not None:
                            if spec.i2c_scl_gpio is None:
                                spec.i2c_scl_gpio = bscl
                            spec.gpios[bscl].append(f"{bid}.scl")
                        if bsda is not None or bscl is not None:
                            spec.i2c_buses.append((bsda, bscl, bid))
                        continue

            if pin_block_indent is not None and indent > pin_block_indent:
                m_sub_k = re.match(r"^([A-Za-z0-9_]+)\s*:\s*(.*?)\s*$", ln)
                if m_sub_k:
                    sk = m_sub_k.group(1).lower()
                    sv = m_sub_k.group(2).strip().strip("\"'")
                    if sk in YAML_EXPANDER_KEYS:
                        pin_block_has_expander = True
                    elif sk == "number":
                        pin_block_pending_num = _resolve_pin_token(sv, d_map)
                continue

            m_plat = re.match(r"^(?:-\s*)?platform\s*:\s*['\"]?([A-Za-z0-9_]+)['\"]?", ln)
            if m_plat:
                cur_platform = m_plat.group(1)
                cur_id = cur_platform
                continue
            m_i2c_id = re.match(r"^(?:-\s*)?i2c_id\s*:\s*['\"]?([A-Za-z0-9_]+)['\"]?", ln, re.IGNORECASE)
            if m_i2c_id:
                cur_i2c_id = m_i2c_id.group(1)
                continue
            m_id = re.match(r"^(?:-\s*)?id\s*:\s*['\"]?([A-Za-z0-9_]+)['\"]?", ln)
            if m_id:
                cur_id = m_id.group(1)
                continue
            m_sda = re.match(r"^(?:-\s*)?sda\s*:\s*['\"]?([A-Za-z0-9_]+)['\"]?\s*$", ln, re.IGNORECASE)
            if m_sda:
                g = _resolve_pin_token(m_sda.group(1), d_map)
                if g is not None:
                    if spec.i2c_sda_gpio is None:
                        spec.i2c_sda_gpio = g
                    cur_bus_sda = g
                    spec.gpios[g].append(f"{cur_id}.sda" if cur_section == "i2c" else "i2c.sda")
                continue
            m_scl = re.match(r"^(?:-\s*)?scl\s*:\s*['\"]?([A-Za-z0-9_]+)['\"]?\s*$", ln, re.IGNORECASE)
            if m_scl:
                g = _resolve_pin_token(m_scl.group(1), d_map)
                if g is not None:
                    if spec.i2c_scl_gpio is None:
                        spec.i2c_scl_gpio = g
                    cur_bus_scl = g
                    spec.gpios[g].append(f"{cur_id}.scl" if cur_section == "i2c" else "i2c.scl")
                continue
            m_pin = pin_key_re.match(ln)
            if m_pin:
                key_name = m_pin.group(1)
                rhs_val = m_pin.group(2).strip()
                if not rhs_val:
                    pin_block_indent = indent
                    pin_block_key = key_name
                    pin_block_has_expander = False
                    pin_block_pending_num = None
                    continue
                if rhs_val.startswith("{") and rhs_val.endswith("}"):
                    fmap = _parse_flow_dict(rhs_val)
                    if not any(ek in {fk.lower() for fk in fmap} for ek in YAML_EXPANDER_KEYS):
                        raw_num = fmap.get("number") or fmap.get("pin") or ""
                        g = _resolve_pin_token(raw_num, d_map)
                        if g is not None:
                            spec.gpios[g].append(f"{cur_id}.{key_name}")
                            if key_name.lower() == "sda_pin" and spec.i2c_sda_gpio is None:
                                spec.i2c_sda_gpio = g
                            elif key_name.lower() == "scl_pin" and spec.i2c_scl_gpio is None:
                                spec.i2c_scl_gpio = g
                    continue
                g = _resolve_pin_token(rhs_val, d_map)
                if g is not None:
                    spec.gpios[g].append(f"{cur_id}.{key_name}")
                    if key_name.lower() == "sda_pin" and spec.i2c_sda_gpio is None:
                        spec.i2c_sda_gpio = g
                    elif key_name.lower() == "scl_pin" and spec.i2c_scl_gpio is None:
                        spec.i2c_scl_gpio = g
                continue
            m_addr = re.match(r"^(?:-\s*)?address\s*:\s*['\"]?(0x[0-9A-Fa-f]+|\d+)['\"]?\s*$", ln)
            if m_addr and cur_platform.lower() not in NON_I2C_YAML_PLATFORMS and cur_section not in NON_I2C_YAML_PLATFORMS:
                addr_int = int(m_addr.group(1), 0)
                if 0x03 <= addr_int <= 0x77:
                    cur_item_addr = addr_int
                    cur_item_dev = cur_platform or cur_id

        _flush_item_addr()
        _flush_i2c_bus()
        if len(spec.i2c_buses) == 1:
            sole_bus = spec.i2c_buses[0][2] or "default"
            spec.i2c_address_buses = [
                (sole_bus if bid == "default" else bid, addr, dev)
                for bid, addr, dev in spec.i2c_address_buses
            ]
        return spec

    # C / C++ / Arduino / ESP-IDF header & source parser (block comments already stripped)
    def _record_c_sym(sym_name: str, raw_rhs: str) -> None:
        rhs = raw_rhs.strip().rstrip(",").strip()
        while rhs.startswith("(") and rhs.endswith(")"):
            rhs = rhs[1:-1].strip()
        up_sym = sym_name.upper()
        m_hex_or_int = re.fullmatch(r"(0x[0-9A-Fa-f]+|\d+)[UuLl]*", rhs)
        if ("ADDR" in up_sym or "ADDRESS" in up_sym) and m_hex_or_int:
            addr_v = int(m_hex_or_int.group(1), 0)
            if 0x03 <= addr_v <= 0x77:
                spec.i2c_addresses.append((addr_v, sym_name))
            return

        cleaned_cast = re.sub(r"^\(\s*[A-Za-z_][A-Za-z0-9_:]*\s*\)\s*", "", rhs).strip()
        cleaned_cast = re.sub(r"^static_cast<\s*[A-Za-z0-9_:]+\s*>\s*\((.*)\)$", r"\1", cleaned_cast).strip()
        explicit_pin_rhs = bool(
            re.match(r"^(?:GPIO_?NUM_\d+|GPIO\d+|XIAO_D\d+|D\d+)$", cleaned_cast, re.IGNORECASE)
        )
        if not explicit_pin_rhs:
            if NON_PIN_C_SYM_RE.search(up_sym) or not PIN_C_TOKEN_RE.search(up_sym):
                return

        g = _resolve_pin_token(rhs, d_map)
        if g is None:
            return
        spec.gpios[g].append(sym_name)
        if re.search(r"(?:^|_)SDA(?:_|$)", up_sym):
            spec.i2c_sda_gpio = g
        elif re.search(r"(?:^|_)SCL(?:_|$)", up_sym):
            spec.i2c_scl_gpio = g

    in_enum = False
    for raw_ln in uncommented.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if re.match(r"^(?:typedef\s+)?enum(?:\s+[A-Za-z_][A-Za-z0-9_]*)?\s*\{?", ln):
            in_enum = "{" in ln or not ln.endswith(";")
        if in_enum:
            for enum_item in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^,}]+)", ln):
                _record_c_sym(enum_item.group(1), enum_item.group(2))
            if "}" in ln:
                in_enum = False
            continue
        m_def = re.match(
            r"^#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.+?)\s*$",
            ln,
        )
        if m_def:
            _record_c_sym(m_def.group(1), m_def.group(2))
            continue
        m_ce = re.match(
            r"^(?:(?:static|inline|extern)\s+)*(?:constexpr|const)\s+(?:unsigned\s+)?(?:int|short|long|byte|uint8_t|uint16_t|uint32_t|int32_t|gpio_num_t|PinName|auto)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+)\s*;",
            ln,
        )
        if m_ce:
            _record_c_sym(m_ce.group(1), m_ce.group(2))

    return spec


def _extract_hardware_gpio_nets(
    snapshot: ProjectSnapshot,
    mcu_family: str,
) -> tuple[dict[int, str], dict[str, set[str]], bool]:
    """Resolve `gpio_num -> pcb_net_name` across XIAO headers/module OR direct SoC/WROOM pads."""
    gpio_to_net: dict[int, str] = {}
    net_to_des: dict[str, set[str]] = defaultdict(set)
    pads_by_des: dict[str, dict[str, str]] = defaultdict(dict)

    populated_des = {
        c.designator
        for c in snapshot.authoritative_components()
        if c.designator and c.add_into_bom and c.mount_type != "DNP"
    }
    for pad in snapshot.placed_pads:
        if pad.designator:
            pads_by_des[pad.designator][pad.pad_num] = (pad.net_name or "").strip()
            if pad.net_name and (not populated_des or pad.designator in populated_des):
                net_to_des[pad.net_name.strip()].add(pad.designator)

    usb_dp_re = re.compile(r"(?:^|[^A-Z0-9])(?:USB_?DP|USB_?D\+|D\+)(?:$|[^A-Z0-9])", re.IGNORECASE)
    usb_dm_re = re.compile(r"(?:^|[^A-Z0-9])(?:USB_?D[MN]|USB_?D-|D-)(?:$|[^A-Z0-9])", re.IGNORECASE)
    has_hw_usb = any(usb_dp_re.search(n) or usb_dm_re.search(n) for n in net_to_des)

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
            if populated_des and pad.designator not in populated_des:
                continue
            nu = (pad.net_name or "").upper()
            for tok, gnum in XIAO_ESP32S3_BACKSIDE_GPIO.items():
                if tok in nu:
                    gpio_to_net.setdefault(gnum, pad.net_name)
            if usb_dp_re.search(nu):
                gpio_to_net.setdefault(20, pad.net_name)
            elif usb_dm_re.search(nu):
                gpio_to_net.setdefault(19, pad.net_name)

    # 4. Direct SoC / module pad numbers or embedded SYMBOL Pin Name -> Pin Number (prefer SCH SYMBOL over PCB copy!)
    symbols: dict[str, WalSubDocument] = {}
    for doc in snapshot.pcb_documents():
        for k, v in doc.subdocs_by_type("SYMBOL").items():
            prev = symbols.get(k)
            if prev is None or v.max_ticket >= prev.max_ticket:
                symbols[k] = v
    sch_symbols: dict[str, WalSubDocument] = {}
    for doc in snapshot.sch_documents():
        for k, v in doc.subdocs_by_type("SYMBOL").items():
            prev = sch_symbols.get(k)
            if prev is None or v.max_ticket >= prev.max_ticket:
                sch_symbols[k] = v
    symbols.update(sch_symbols)

    def _comp_blob(c: ComponentMeta) -> str:
        return " ".join([c.manufacturer_part, c.value, c.device_name, c.footprint]).strip()

    def _is_non_mcu_peripheral(c: ComponentMeta) -> bool:
        for token in (c.manufacturer_part, c.value, c.device_name):
            if token and NON_MCU_IC_PREFIX_RE.search(token.strip()):
                return True
        return False

    has_explicit_mcu_comp = any(
        c.designator.upper().startswith(("U", "IC", "MCU", "MOD"))
        and MCU_PART_KEYWORD_RE.search(_comp_blob(c))
        and not _is_non_mcu_peripheral(c)
        for c in list(snapshot.sch_components) + list(snapshot.authoritative_components())
    )

    auth_by_des = {c.designator: c for c in snapshot.authoritative_components() if c.designator}

    for comp in snapshot.sch_components:
        if not comp.designator.upper().startswith(("U", "IC", "MCU", "MOD")) or not comp.symbol_uuid:
            continue
        if _is_non_mcu_peripheral(comp):
            continue
        if has_explicit_mcu_comp and not MCU_PART_KEYWORD_RE.search(_comp_blob(comp)):
            continue
        eff_des = comp.designator
        if eff_des not in pads_by_des:
            m_mp = MULTIPART_DES_RE.match(eff_des)
            if m_mp and m_mp.group(1) in pads_by_des:
                eff_des = m_mp.group(1)
        sdoc = symbols.get(comp.symbol_uuid)
        if sdoc is None or eff_des not in pads_by_des:
            continue
        pin_num_by_id: dict[str, str] = {}
        pin_name_by_id: dict[str, str] = {}
        for attr in sdoc.by_type("ATTR"):
            ap = attr.payload
            pid = str(ap.get("parentId") or "")
            k = str(ap.get("key") or ap.get("name") or "").strip().lower()
            v = str(ap.get("value") or "").strip()
            if k == "pin number":
                pin_num_by_id[pid] = v
            elif k == "pin name":
                pin_name_by_id[pid] = v
        for pid, pname in pin_name_by_id.items():
            m = re.search(r"(?:^|(?<![A-Za-z0-9]))(?:GPIO|IO)_?(\d+)(?![A-Za-z0-9])", pname, re.IGNORECASE)
            pnum = pin_num_by_id.get(pid, "")
            if m and pnum in pads_by_des[eff_des]:
                gpio_to_net.setdefault(int(m.group(1)), pads_by_des[eff_des][pnum])

    for pad in snapshot.placed_pads:
        if not pad.designator.upper().startswith(("U", "IC", "MCU", "MOD")):
            continue
        acomp = auth_by_des.get(pad.designator)
        if acomp is not None:
            if _is_non_mcu_peripheral(acomp):
                continue
            if has_explicit_mcu_comp and not MCU_PART_KEYWORD_RE.search(_comp_blob(acomp)):
                continue
        m = re.match(r"^(?:GPIO|IO)_?(\d+)$", pad.pad_num.strip(), re.IGNORECASE)
        if m:
            gpio_to_net.setdefault(int(m.group(1)), (pad.net_name or "").strip())

    return gpio_to_net, net_to_des, has_hw_usb


def _is_high_rail(net_name: str) -> bool:
    return bool(HIGH_RAIL_RE.match((net_name or "").strip()))


def _is_gnd_rail(net_name: str) -> bool:
    return (net_name or "").strip().upper() in GND_RAIL_SET


def _audit_strapping_pins(
    snapshot: ProjectSnapshot,
    mcu_family: str,
    gpio_to_net: dict[int, str],
    net_to_des: dict[str, set[str]],
) -> tuple[list[Finding], list[Finding]]:
    """Verify cold-boot strapping pin pull-ups/pull-downs and direct rail ties (excluding DNP parts)."""
    findings: list[Finding] = []
    observations: list[Finding] = []

    populated_des = {
        c.designator
        for c in snapshot.authoritative_components()
        if c.designator and c.add_into_bom and c.mount_type != "DNP"
    }
    comp_to_nets: dict[str, set[str]] = defaultdict(set)
    for pad in snapshot.placed_pads:
        if pad.designator and pad.net_name and pad.designator in populated_des:
            comp_to_nets[pad.designator].add(pad.net_name.strip())

    def _pull_sources_to_high(net: str) -> list[str]:
        if not net:
            return []
        if _is_high_rail(net):
            return [f"DIRECT_TIE({net})"]
        hits: list[str] = []
        for des in sorted(net_to_des.get(net, set())):
            if des not in populated_des or not des.upper().startswith("R"):
                continue
            other = comp_to_nets.get(des, set()) - {net}
            if any(_is_high_rail(o) for o in other):
                hits.append(des)
        return hits

    def _pull_sources_to_gnd(net: str) -> list[str]:
        if not net:
            return []
        if _is_gnd_rail(net):
            return [f"DIRECT_TIE({net})"]
        hits: list[str] = []
        for des in sorted(net_to_des.get(net, set())):
            if des not in populated_des or not des.upper().startswith("R"):
                continue
            other = comp_to_nets.get(des, set()) - {net}
            if any(_is_gnd_rail(o) for o in other):
                hits.append(des)
        return hits

    if mcu_family == "esp32s3":
        net45 = gpio_to_net.get(45, "")
        pu45 = _pull_sources_to_high(net45)
        if pu45:
            findings.append(
                Finding(
                    rule_id="FW-STRAPPING-01",
                    severity="P0",
                    category="firmware_strapping",
                    message=(
                        f"ESP32-S3 strapping pin GPIO45 (net '{net45}') is externally pulled/tied high via {pu45} "
                        "(switches VDD_SPI flash voltage from 3.3V to 1.8V at cold boot and bricks boot; see ESP32-S3 Datasheet §2.8)."
                    ),
                    net=net45,
                    evidence={"gpio": 45, "pullup_sources": pu45},
                )
            )
        net46 = gpio_to_net.get(46, "")
        pu46 = _pull_sources_to_high(net46)
        if pu46:
            findings.append(
                Finding(
                    rule_id="FW-STRAPPING-01",
                    severity="P0",
                    category="firmware_strapping",
                    message=(
                        f"ESP32-S3 strapping pin GPIO46 (net '{net46}') has external pull-up/tie {pu46} "
                        "(must sample LOW at reset; ESP32-S3 Datasheet §2.8)."
                    ),
                    net=net46,
                    evidence={"gpio": 46, "pullup_sources": pu46},
                )
            )
        net0 = gpio_to_net.get(0, "")
        pd0 = _pull_sources_to_gnd(net0)
        if pd0:
            findings.append(
                Finding(
                    rule_id="FW-STRAPPING-01",
                    severity="P0",
                    category="firmware_strapping",
                    message=(
                        f"ESP32-S3 strapping pin GPIO0 (net '{net0}') has permanent pull-down/tie {pd0} to GND "
                        "(forces Download Boot at every cold power-on)."
                    ),
                    net=net0,
                    evidence={"gpio": 0, "pulldown_sources": pd0},
                )
            )
    elif mcu_family in {"esp32c3", "esp32c6"}:
        net9 = gpio_to_net.get(9, "")
        pd9 = _pull_sources_to_gnd(net9)
        if pd9:
            findings.append(
                Finding(
                    rule_id="FW-STRAPPING-01",
                    severity="P0",
                    category="firmware_strapping",
                    message=f"{mcu_family.upper()} strapping pin GPIO9 (net '{net9}') has permanent pull-down/tie {pd9} (forces Download Boot).",
                    net=net9,
                    evidence={"gpio": 9, "pulldown_sources": pd9},
                )
            )
        net8 = gpio_to_net.get(8, "")
        pd8 = _pull_sources_to_gnd(net8)
        if pd8:
            findings.append(
                Finding(
                    rule_id="FW-STRAPPING-01",
                    severity="P0",
                    category="firmware_strapping",
                    message=(
                        f"{mcu_family.upper()} strapping pin GPIO8 (net '{net8}') has permanent pull-down/tie {pd8} to GND "
                        "(GPIO8 must be HIGH at reset for valid SPI/Download Boot; see Datasheet §3.3)."
                    ),
                    net=net8,
                    evidence={"gpio": 8, "pulldown_sources": pd8},
                )
            )
        net2 = gpio_to_net.get(2, "")
        pd2 = _pull_sources_to_gnd(net2)
        if pd2:
            is_hard_tie2 = any(s.startswith("DIRECT_TIE") for s in pd2)
            target_list = findings if is_hard_tie2 else observations
            target_list.append(
                Finding(
                    rule_id="FW-STRAPPING-01",
                    severity="P0" if is_hard_tie2 else "P1",
                    category="firmware_strapping",
                    message=(
                        f"{mcu_family.upper()} strapping pin GPIO2 (net '{net2}') is pulled/tied to GND via {pd2} "
                        "(Datasheet §3.3 requires GPIO2 HIGH / pulled up during reset to prevent boot glitch)."
                    ),
                    net=net2,
                    evidence={"gpio": 2, "pulldown_sources": pd2},
                )
            )

    return findings, observations


def run_firmware_gate(
    snapshot: ProjectSnapshot,
    firmware_path: str | Path,
) -> GateResult:
    """Run Gate 3B (`G3B-FIRMWARE`) hardware-to-firmware GPIO, I²C & strapping parity check."""
    inv_errors = snapshot.input_validation_errors()
    if inv_errors:
        return GateResult(
            gate_id="G3B-FIRMWARE",
            title="Hardware ↔ Firmware Pin & Strapping Alignment Gate",
            status="FAIL",
            hard_blocking=True,
            findings=[
                Finding(
                    rule_id="FW-00-INVALID-PROJECT",
                    severity="P0",
                    category="invalid_project_input",
                    message=err,
                    location=snapshot.root_path,
                )
                for err in inv_errors
            ],
        )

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

    hw_family_hint: str | None = None
    for c in snapshot.authoritative_components():
        det, _ = _detect_family_from_text(f"{c.manufacturer_part} {c.value} {c.footprint}")
        if det != "generic":
            hw_family_hint = det
            break

    try:
        spec = parse_firmware_spec(p, mcu_family_hint=hw_family_hint)
    except Exception as exc:  # noqa: BLE001
        return GateResult(
            gate_id="G3B-FIRMWARE",
            title="Hardware ↔ Firmware Pin & Strapping Alignment Gate",
            status="FAIL",
            hard_blocking=True,
            findings=[
                Finding(
                    rule_id="FW-00-PARSE-ERROR",
                    severity="P0",
                    category="firmware_input",
                    message=f"Failed to parse firmware file '{p.name}': {exc}",
                    location=str(p).replace("\\", "/"),
                )
            ],
        )

    if not spec.gpios and not spec.i2c_addresses:
        return GateResult(
            gate_id="G3B-FIRMWARE",
            title="Hardware ↔ Firmware Pin & Strapping Alignment Gate",
            status="FAIL",
            hard_blocking=True,
            findings=[
                Finding(
                    rule_id="FW-00-EMPTY-SPEC",
                    severity="P0",
                    category="firmware_input",
                    message=(
                        f"Firmware file '{p.name}' yielded 0 GPIO bindings and 0 I²C addresses "
                        "(fail-closed against empty or unsupported firmware format)."
                    ),
                    location=spec.source_path,
                )
            ],
        )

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

    sf, so = _audit_strapping_pins(snapshot, eff_family, gpio_to_net, net_to_des)
    findings.extend(sf)
    observations.extend(so)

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

    mcu_like_holders = {"JX1", "JX2", "J_XIAO_L", "J_XIAO_R", "J_MCU_L", "J_MCU_R"}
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

    buses_to_check = list(spec.i2c_buses) or [(spec.i2c_sda_gpio, spec.i2c_scl_gpio, "i2c")]
    populated_r = {
        c.designator
        for c in snapshot.authoritative_components()
        if c.designator and c.designator.upper().startswith("R") and c.add_into_bom and c.mount_type != "DNP"
    }
    for sda_g, scl_g, bus_name in buses_to_check:
        if sda_g is not None and sda_g in gpio_to_net:
            sda_net = gpio_to_net[sda_g]
            if "SCL" in sda_net.upper() and "SDA" not in sda_net.upper():
                findings.append(
                    Finding(
                        rule_id="FW-I2C-SWAP-01",
                        severity="P0",
                        category="firmware_i2c",
                        message=(
                            f"Firmware `{bus_name}.sda` (GPIO{sda_g}) is wired to hardware clock net '{sda_net}' "
                            "(SDA/SCL pins are swapped between firmware and schematic!)."
                        ),
                        location=spec.source_path,
                        net=sda_net,
                    )
                )
            if sda_net and not (net_to_des.get(sda_net, set()) & populated_r):
                observations.append(
                    Finding(
                        rule_id="FW-I2C-PULLUP-01",
                        severity="P1",
                        category="firmware_i2c",
                        message=f"I²C SDA net '{sda_net}' (GPIO{sda_g}) has no populated external pull-up resistor R* on PCB.",
                        location=spec.source_path,
                        net=sda_net,
                    )
                )
        if scl_g is not None and scl_g in gpio_to_net:
            scl_net = gpio_to_net[scl_g]
            if "SDA" in scl_net.upper() and "SCL" not in scl_net.upper():
                findings.append(
                    Finding(
                        rule_id="FW-I2C-SWAP-01",
                        severity="P0",
                        category="firmware_i2c",
                        message=(
                            f"Firmware `{bus_name}.scl` (GPIO{scl_g}) is wired to hardware data net '{scl_net}' "
                            "(SDA/SCL pins are swapped between firmware and schematic!)."
                        ),
                        location=spec.source_path,
                        net=scl_net,
                    )
                )
            if scl_net and not (net_to_des.get(scl_net, set()) & populated_r):
                observations.append(
                    Finding(
                        rule_id="FW-I2C-PULLUP-01",
                        severity="P1",
                        category="firmware_i2c",
                        message=f"I²C SCL net '{scl_net}' (GPIO{scl_g}) has no populated external pull-up resistor R* on PCB.",
                        location=spec.source_path,
                        net=scl_net,
                    )
                )

    by_bus_addr: dict[tuple[str, int], list[str]] = defaultdict(list)
    if spec.i2c_address_buses:
        for bus_id, addr, dev in spec.i2c_address_buses:
            by_bus_addr[(bus_id, addr)].append(dev)
    else:
        for addr, dev in spec.i2c_addresses:
            by_bus_addr[("default", addr)].append(dev)
    for (bus_id, addr), devs in sorted(by_bus_addr.items()):
        if len(devs) > 1:
            findings.append(
                Finding(
                    rule_id="FW-I2C-ADDR-01",
                    severity="P0",
                    category="firmware_i2c_address",
                    message=(
                        f"Duplicate I²C 7-bit slave address 0x{addr:02X} on bus '{bus_id}' "
                        f"shared by multiple firmware devices {devs}."
                    ),
                    location=spec.source_path,
                    evidence={"bus_id": bus_id, "address_hex": f"0x{addr:02X}", "devices": devs},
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
            "mcu_family": eff_family,
            "firmware_pins_checked": len(spec.gpios),
            "hardware_gpios_resolved": len(gpio_to_net),
            "i2c_devices_checked": len(spec.i2c_addresses),
            "uses_usb_serial_jtag": spec.uses_usb_serial_jtag,
        },
    )
