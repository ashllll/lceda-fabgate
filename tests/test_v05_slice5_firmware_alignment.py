"""TDD Slice 5: Hardware ↔ Firmware Zero-Trust Alignment Gate (`firmware_gate.py` / `G3B-FIRMWARE`).

Verifies:
- Clean alignment on real Case 2 4-layer PWM Fan Controller + ESPHome YAML (`0` P0)
- `FW-I2C-SWAP-01` (`P0`): Firmware `sda`/`scl` swapped relative to hardware `I2C_SDA`/`I2C_SCL` nets
- `FW-I2C-ADDR-01` (`P0`): Duplicate 7-bit I²C slave address collision (`0x48` on two sensors)
- `FW-PIN-01` (`P0`): Firmware references an unrouted / non-existent MCU GPIO
- `FW-USB-PIN-01` (`P0`): Firmware hijacks ESP32-S3 native USB `GPIO19`/`GPIO20` while `USB_SERIAL_JTAG` or USB D+/D- is active
- `FW-STRAPPING-01` (`P0`): ESP32-S3 `GPIO45` (`VDD_SPI` 1.8V selector) pulled high to `3V3` at cold boot, plus C/C++ `#define` parsing
"""

from __future__ import annotations

from pathlib import Path

from lceda_fabgate.cli import main as cli_main
from lceda_fabgate.wal_parser import ComponentMeta, PlacedPad, ProjectSnapshot, load_project


CASE2_CLEAN_ESPHOME_YAML = """\
esphome:
  name: xiao-pwm-fan

esp32:
  board: seeed_xiao_esp32s3
  framework:
    type: esp-idf

logger:
  hardware_uart: USB_SERIAL_JTAG

i2c:
  sda: GPIO5
  scl: GPIO6
  frequency: 100kHz

switch:
  - platform: gpio
    id: fan_power_switch
    pin: GPIO1

output:
  - platform: ledc
    id: fan_pwm_out
    pin:
      number: GPIO2
      inverted: true

sensor:
  - platform: sht4x
    address: 0x44
  - platform: adc
    id: ntc_voltage
    pin: GPIO9
  - platform: pulse_meter
    id: fan_rpm
    pin:
      number: GPIO4
  - platform: rotary_encoder
    id: ec11_encoder
    pin_a: GPIO7
    pin_b: GPIO8

binary_sensor:
  - platform: gpio
    id: ec11_button
    pin:
      number: GPIO44

display:
  - platform: ssd1306_i2c
    address: 0x3C
"""


def test_real_case2_aligns_cleanly_with_esphome_firmware(tmp_path: Path) -> None:
    from lceda_fabgate.firmware_gate import run_firmware_gate

    fw = tmp_path / "xiao_pwm_fan.yaml"
    fw.write_text(CASE2_CLEAN_ESPHOME_YAML, encoding="utf-8")

    snap = load_project("cases/case2_pwm_fan_v5_autofix/project")
    gate = run_firmware_gate(snap, fw)
    assert gate.status == "PASS", f"Unexpected findings: {[(f.rule_id, f.message) for f in gate.findings]}"
    assert gate.metrics["firmware_pins_checked"] >= 9


def test_firmware_gate_catches_i2c_swap_dup_addr_unrouted_pin_and_usb_hijack(tmp_path: Path) -> None:
    from lceda_fabgate.firmware_gate import run_firmware_gate

    bad_yaml = """\
esp32:
  board: seeed_xiao_esp32s3

logger:
  hardware_uart: USB_SERIAL_JTAG

i2c:
  sda: GPIO6
  scl: GPIO5

switch:
  - platform: gpio
    id: ghost_relay
    pin: GPIO35
  - platform: gpio
    id: usb_clobber
    pin: GPIO19

sensor:
  - platform: tmp102
    address: 0x48
  - platform: ads1115
    address: 0x48
"""
    fw = tmp_path / "bad_fan.yaml"
    fw.write_text(bad_yaml, encoding="utf-8")

    snap = load_project("cases/case2_pwm_fan_v5_autofix/project")
    gate = run_firmware_gate(snap, fw)
    assert gate.status == "FAIL"
    p0_rules = {f.rule_id for f in gate.findings if f.severity == "P0"}
    assert {"FW-I2C-SWAP-01", "FW-I2C-ADDR-01", "FW-PIN-01", "FW-USB-PIN-01"} <= p0_rules


def test_c_header_and_esp32s3_gpio45_vdd_spi_strapping_pullup_blocked(tmp_path: Path) -> None:
    from lceda_fabgate.firmware_gate import run_firmware_gate

    hdr = tmp_path / "board_pins.h"
    hdr.write_text(
        "#pragma once\n"
        "// Target: ESP32-S3\n"
        "#define PIN_STATUS_LED GPIO_NUM_45\n"
        "#define PIN_UNROUTED   GPIO_NUM_14\n",
        encoding="utf-8",
    )

    def _p(des: str, num: str, net: str) -> PlacedPad:
        return PlacedPad(
            source_file="pcb/PCB1.epcb2",
            record_id=f"{des}_{num}",
            pad_num=num,
            designator=des,
            component_id=des,
            footprint_uuid="fp",
            footprint_title="FP",
            net_name=net,
            layer_id=1,
            world_x_mil=0.0,
            world_y_mil=0.0,
            width_mm=0.5,
            height_mm=0.5,
            pad_type="RECT",
            has_real_hole=False,
            top_paste_expansion=None,
            bottom_paste_expansion=None,
        )

    snap = ProjectSnapshot(
        project_name="DirectESP32S3",
        root_path=".",
        input_sha256="0" * 64,
        pcb_components=[
            ComponentMeta(record_id="u1", source_file="pcb/PCB1.epcb2", domain="PCB", designator="U1", manufacturer_part="ESP32-S3-WROOM-1"),
            ComponentMeta(record_id="r1", source_file="pcb/PCB1.epcb2", domain="PCB", designator="R1", value="4.7k"),
        ],
        placed_pads=[
            # GPIO45 externally pulled up to 3V3 -> switches internal flash VDD_SPI to 1.8V!
            _p("U1", "GPIO45", "STRAPPING_45_NET"),
            _p("R1", "1", "STRAPPING_45_NET"),
            _p("R1", "2", "3V3"),
            # GPIO14 completely disconnected (only 1 pad on U1, 0 external peers)
            _p("U1", "GPIO14", ""),
        ],
        pcb_nets={"STRAPPING_45_NET", "3V3"},
    )

    gate = run_firmware_gate(snap, hdr)
    assert gate.status == "FAIL"
    p0_rules = {f.rule_id for f in gate.findings if f.severity == "P0"}
    assert "FW-STRAPPING-01" in p0_rules
    assert "FW-PIN-01" in p0_rules


def test_cli_check_firmware_subcommand_and_audit_flag(tmp_path: Path) -> None:
    fw = tmp_path / "clean.yaml"
    fw.write_text(CASE2_CLEAN_ESPHOME_YAML, encoding="utf-8")
    rc = cli_main(["check-firmware", "cases/case2_pwm_fan_v5_autofix/project", "--firmware", str(fw)])
    assert rc == 0
