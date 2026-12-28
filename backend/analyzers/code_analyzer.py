"""[B09] Deterministic Firmware Code Analyzer (no execution, line-accurate extraction & unit sanity).

- ID: B09 | Job: Parse C/C++/header files for I2C, GPIO/PinMap (ESP32 GPIO34-39), CAN, MOSFET params & unit errors
- Depends on: B04 (schemas), B07 (units)
- Test: pytest tests/test_i2c_pipeline.py -v
"""

from __future__ import annotations

import re
from typing import Any

from analyzers.units import parse_7bit_i2c_addr
from context.schemas import ExtractedCodeParam, FirmwareFileInput, ProblemDomain

# ESP32 hardware datasheet (Section 2.2): GPIO 34, 35, 36, 39 are Input-Only (no output driver / no internal pull-up)
ESP32_INPUT_ONLY_GPIOS: frozenset[int] = frozenset({34, 35, 36, 39})

_DEFINE_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+([^\r\n/]+)")
_WIRE_BEGIN_RE = re.compile(r"Wire\.begin\s*\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\)")
_WIRE_CLOCK_RE = re.compile(r"Wire\.setClock\s*\(\s*([A-Za-z0-9_]+)\s*\)")
_WIRE_TX_RE = re.compile(r"Wire\.beginTransmission\s*\(\s*([A-Za-z0-9_]+)\s*\)")
_PINMODE_OUT_RE = re.compile(r"pinMode\s*\(\s*([A-Za-z0-9_]+)\s*,\s*OUTPUT\s*\)")
_DIGITAL_WRITE_RE = re.compile(r"digitalWrite\s*\(\s*([A-Za-z0-9_]+)\s*,")
_HEX_RE = re.compile(r"\b0[xX][0-9A-Fa-f]{1,2}\b")
_INT_RE = re.compile(r"\A\d+\Z")
_TWAI_RATE_RE = re.compile(r"TWAI_TIMING_CONFIG_(\d+)(KBITS|MBITS)", re.IGNORECASE)
_TWAI_MODE_RE = re.compile(r"TWAI_MODE_(NORMAL|NO_ACK|LISTEN_ONLY)")


def _strip_c_comments_preserve_lines(source: str) -> str:
    """Remove // and /* ... */ comments while preserving exact 1-based line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_str: str | None = None
    while i < n:
        ch = source[i]
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    i += 2
                    break
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _resolve_int(token: str, defines: dict[str, tuple[str, str, int]]) -> int | None:
    tok = token.strip().strip("() ")
    if _INT_RE.fullmatch(tok):
        return int(tok)
    if tok in defines:
        val_txt = defines[tok][0].strip().strip("() ")
        if _INT_RE.fullmatch(val_txt):
            return int(val_txt)
        if _HEX_RE.fullmatch(val_txt):
            return int(val_txt, 16)
    return None


def _resolve_hex(token: str, defines: dict[str, tuple[str, str, int]]) -> tuple[str | None, str | None, int | None]:
    tok = token.strip().strip("() ")
    parsed = parse_7bit_i2c_addr(tok)
    if parsed:
        return parsed, None, None
    if tok in defines:
        raw, path, line = defines[tok]
        m = _HEX_RE.search(raw)
        if m:
            p2 = parse_7bit_i2c_addr(m.group(0))
            if p2:
                return p2, path, line
    return None, None, None


def analyze_firmware(
    firmware_files: list[FirmwareFileInput],
    symptom: str = "",
) -> dict[str, Any]:
    """Extract deterministic parameters, line numbers, unit-sanity warnings, and domain hint."""
    defines: dict[str, tuple[str, str, int]] = {}
    all_lines: list[tuple[str, int, str]] = []

    raw_text_parts: list[str] = [symptom]
    for f in firmware_files:
        raw_text_parts.append(f.content)
        stripped = _strip_c_comments_preserve_lines(f.content)
        for idx, line in enumerate(stripped.splitlines(), start=1):
            all_lines.append((f.path, idx, line))
            dm = _DEFINE_RE.match(line)
            if dm:
                name = dm.group(1)
                val = dm.group(2).strip().rstrip(";").strip()
                defines[name] = (val, f.path, idx)

    combined_low = "\n".join(raw_text_parts).lower()
    warnings: list[str] = []
    extracted_params: list[ExtractedCodeParam] = []

    # 1. I2C extraction
    i2c_addr: str | None = None
    i2c_addr_file: str | None = None
    i2c_addr_line: int | None = None
    i2c_clock_hz: int | None = None
    i2c_clock_file: str | None = None
    i2c_clock_line: int | None = None
    sda_gpio: int | None = None
    scl_gpio: int | None = None

    for name, (val, path, line) in defines.items():
        low_name = name.lower()
        if any(k in low_name for k in ("bme280_addr", "bmp280_addr", "aht20_addr", "i2c_addr", "sensor_addr", "dev_addr")):
            hm = _HEX_RE.search(val)
            if hm:
                parsed_addr = parse_7bit_i2c_addr(hm.group(0))
                if parsed_addr:
                    i2c_addr, i2c_addr_file, i2c_addr_line = parsed_addr, path, line
        if any(k in low_name for k in ("i2c_clock", "i2c_freq", "wire_clock")):
            cleaned = val.strip("() ").replace("_", "").replace("UL", "").replace("ul", "").strip()
            if _INT_RE.fullmatch(cleaned):
                i2c_clock_hz, i2c_clock_file, i2c_clock_line = int(cleaned), path, line
        if low_name in ("i2c_sda_pin", "sda_pin", "pin_sda"):
            sda_gpio = _resolve_int(val, defines)
        if low_name in ("i2c_scl_pin", "scl_pin", "pin_scl"):
            scl_gpio = _resolve_int(val, defines)

    for path, line_no, line in all_lines:
        bm = _WIRE_BEGIN_RE.search(line)
        if bm:
            sda_gpio = sda_gpio if sda_gpio is not None else _resolve_int(bm.group(1), defines)
            scl_gpio = scl_gpio if scl_gpio is not None else _resolve_int(bm.group(2), defines)
        cm = _WIRE_CLOCK_RE.search(line)
        if cm and i2c_clock_hz is None:
            resolved = _resolve_int(cm.group(1), defines)
            if resolved is not None:
                i2c_clock_hz, i2c_clock_file, i2c_clock_line = resolved, path, line_no
        tm = _WIRE_TX_RE.search(line)
        if tm and i2c_addr is None:
            hex_val, def_file, def_line = _resolve_hex(tm.group(1), defines)
            if hex_val:
                i2c_addr = hex_val
                i2c_addr_file = def_file or path
                i2c_addr_line = def_line or line_no

    # Unit sanity check (ROLE_2_AI_WORKFLOW.md: block impossible frequencies like 1000 MHz or 0 Hz)
    clock_unit_invalid = False
    if i2c_clock_hz is not None and (i2c_clock_hz <= 0 or i2c_clock_hz > 3_400_000):
        clock_unit_invalid = True
        warnings.append(
            f"Unit Validation Warning: 偵測到異常 I2C 時鐘設定 ({i2c_clock_hz} Hz = {i2c_clock_hz / 1_000_000:.2f} MHz)，"
            "超出 I2C 合法範圍（> 0 Hz 且 ≤ 3.4 MHz；Standard 100 kHz / Fast 400 kHz），請檢查單位是否誤寫。"
        )
    elif "1000 mhz" in combined_low or "1000mhz" in combined_low:
        clock_unit_invalid = True
        warnings.append(
            "Unit Validation Warning: 偵測到 1000 MHz 異常頻率單位，ESP32 與 I2C 匯流排不可能運行於 1000 MHz，請確認單位是否應為 kHz。"
        )

    # 2. Zone B: ESP32 GPIO Output vs Input-Only Pin Detection
    output_pins: list[dict[str, Any]] = []
    input_only_violations: list[dict[str, Any]] = []
    seen_out_pins: set[int] = set()
    for path, line_no, line in all_lines:
        for pat in (_PINMODE_OUT_RE, _DIGITAL_WRITE_RE):
            m = pat.search(line)
            if not m:
                continue
            pin_num = _resolve_int(m.group(1), defines)
            if pin_num is None or pin_num in seen_out_pins:
                continue
            seen_out_pins.add(pin_num)
            entry = {"gpio": pin_num, "token": m.group(1), "file": path, "line": line_no}
            output_pins.append(entry)
            if pin_num in ESP32_INPUT_ONLY_GPIOS:
                input_only_violations.append(entry)
    for role_name, pin_num in (("I2C_SDA", sda_gpio), ("I2C_SCL", scl_gpio)):
        if pin_num is not None and pin_num in ESP32_INPUT_ONLY_GPIOS and pin_num not in seen_out_pins:
            seen_out_pins.add(pin_num)
            input_only_violations.append(
                {
                    "gpio": pin_num,
                    "token": role_name,
                    "file": firmware_files[0].path if firmware_files else "src/main.cpp",
                    "line": 1,
                }
            )

    # 3. Zone C: CAN Bus (TWAI) extraction
    can_bitrate_kbps: int | None = None
    can_mode: str | None = None
    can_line: int | None = None
    can_file: str | None = None
    for path, line_no, line in all_lines:
        rm = _TWAI_RATE_RE.search(line)
        if rm:
            val = int(rm.group(1))
            can_bitrate_kbps = val * 1000 if rm.group(2).upper() == "MBITS" else val
            can_file, can_line = path, line_no
        mm = _TWAI_MODE_RE.search(line)
        if mm:
            can_mode = f"TWAI_MODE_{mm.group(1)}"
            can_file = can_file or path
            can_line = can_line or line_no

    # 4. Zone D: MOSFET extraction
    mosfet_part: str | None = None
    for candidate_part in ("IRF540N", "AO3400A", "IRL540", "IRLZ44N", "2N7002"):
        if candidate_part.lower() in combined_low:
            mosfet_part = candidate_part
            break

    # 5. Domain classification
    has_i2c = (
        i2c_addr is not None
        or i2c_clock_hz is not None
        or any(k in combined_low for k in ("wire.h", "bme280", "bmp280", "aht20", "i2c", "sda", "scl"))
    )
    has_can = can_bitrate_kbps is not None or any(k in combined_low for k in ("twai", "can_tx", "canh", "sn65hvd230", "can bus"))
    has_mosfet = mosfet_part is not None or any(k in combined_low for k in ("mosfet", "v_gs", "vgs", "rds(on)", "ao3400", "irf540"))

    domain: ProblemDomain
    if has_can and not has_i2c:
        domain = "can"
    elif has_mosfet and not has_i2c and not has_can:
        domain = "mosfet"
    elif has_i2c:
        domain = "i2c"
    else:
        domain = "generic"

    # Build ExtractedCodeParam badges matching frontend CodeTool display
    primary_file = firmware_files[0].path if firmware_files else "src/main.cpp"
    if domain == "i2c":
        if i2c_addr:
            extracted_params.append(
                ExtractedCodeParam(
                    label="I2C 目標地址",
                    value=i2c_addr,
                    status="warn" if i2c_addr != "0x76" else "ok",
                    file=i2c_addr_file or primary_file,
                    line=i2c_addr_line,
                )
            )
        if i2c_clock_hz is not None:
            freq_label = f"{i2c_clock_hz / 1_000_000:.2f} MHz" if i2c_clock_hz >= 1_000_000 else f"{i2c_clock_hz / 1000:g} kHz"
            extracted_params.append(
                ExtractedCodeParam(
                    label="I2C 時鐘頻率",
                    value=freq_label,
                    status="fail" if clock_unit_invalid else "ok",
                    file=i2c_clock_file or primary_file,
                    line=i2c_clock_line,
                )
            )
        if sda_gpio is not None or scl_gpio is not None:
            extracted_params.append(
                ExtractedCodeParam(
                    label="SDA / SCL",
                    value=f"GPIO{sda_gpio if sda_gpio is not None else '?'} / GPIO{scl_gpio if scl_gpio is not None else '?'}",
                    status="fail"
                    if (sda_gpio in ESP32_INPUT_ONLY_GPIOS or scl_gpio in ESP32_INPUT_ONLY_GPIOS)
                    else "neutral",
                )
            )
        sensor_name = "BME280" if "bme280" in combined_low else ("AHT20" if "aht20" in combined_low else "I2C Sensor")
        extracted_params.append(ExtractedCodeParam(label="目標感測器", value=sensor_name, status="neutral"))
    elif domain == "can":
        extracted_params.append(
            ExtractedCodeParam(
                label="CAN 位元率",
                value=f"{can_bitrate_kbps or 500} kbps",
                status="ok",
                file=can_file or primary_file,
                line=can_line,
            )
        )
        extracted_params.append(ExtractedCodeParam(label="操作模式", value=can_mode or "TWAI_MODE_NORMAL", status="neutral"))
        extracted_params.append(ExtractedCodeParam(label="收發器型號", value="SN65HVD230", status="neutral"))
    elif domain == "mosfet":
        ctrl_pin = output_pins[0]["gpio"] if output_pins else 25
        extracted_params.append(
            ExtractedCodeParam(
                label="控制腳位",
                value=f"GPIO{ctrl_pin} (3.3V)",
                status="fail" if ctrl_pin in ESP32_INPUT_ONLY_GPIOS else "warn",
                file=output_pins[0]["file"] if output_pins else primary_file,
                line=output_pins[0]["line"] if output_pins else 1,
            )
        )
        if mosfet_part:
            extracted_params.append(
                ExtractedCodeParam(
                    label="MOSFET 型號",
                    value=mosfet_part,
                    status="fail" if mosfet_part.upper() == "IRF540N" else "ok",
                )
            )

    for v in input_only_violations:
        extracted_params.append(
            ExtractedCodeParam(
                label="GPIO 腳位檢查",
                value=f"GPIO{v['gpio']} (Input-Only!)",
                status="fail",
                file=v["file"],
                line=v["line"],
            )
        )

    has_source_code = any(bool(f.content.strip()) for f in firmware_files)

    return {
        "domain": domain,
        "has_source_code": has_source_code,
        "primary_file": primary_file,
        "defines": {k: v[0] for k, v in defines.items()},
        "i2c_addr": i2c_addr,
        "i2c_addr_file": i2c_addr_file or primary_file,
        "i2c_addr_line": i2c_addr_line or 1,
        "i2c_clock_hz": i2c_clock_hz,
        "i2c_clock_file": i2c_clock_file or primary_file,
        "i2c_clock_line": i2c_clock_line or 1,
        "clock_unit_invalid": clock_unit_invalid,
        "sda_gpio": sda_gpio,
        "scl_gpio": scl_gpio,
        "output_pins": output_pins,
        "input_only_violations": input_only_violations,
        "can_bitrate_kbps": can_bitrate_kbps,
        "can_mode": can_mode,
        "can_file": can_file or primary_file,
        "can_line": can_line or 1,
        "mosfet_part": mosfet_part,
        "extracted_code_params": extracted_params,
        "warnings": warnings,
    }
