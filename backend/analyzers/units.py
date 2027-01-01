"""[B07] Deterministic SI, BS 1852 Engineering Unit & 7-bit I2C Address Parser.

- ID: B07 | Job: Parse resistance, capacitance, frequency, voltage (4k7, 470pF, 100kHz, 3V3) and strict 7-bit I2C hex addresses
- Depends on: none (pure stdlib)
- Test: pytest tests/test_i2c_pipeline.py -v
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import re

_SI_MULTIPLIERS: dict[str, float] = {
    "p": 1e-12,
    "n": 1e-9,
    "u": 1e-6,
    "µ": 1e-6,
    "μ": 1e-6,
    "m": 1e-3,
    "": 1.0,
    "k": 1e3,
    "K": 1e3,
    "M": 1e6,
    "G": 1e9,
}

_BS1852_RES_RE = re.compile(r"\A(\d*)([RrKkMm])(\d+)\Z")
_BS1852_CAP_RE = re.compile(r"\A(\d+)([pPnNuU])(\d+)\Z")
_BS1852_VOLT_RE = re.compile(r"\A(\d+)[Vv](\d+)\Z")
_STD_VALUE_RE = re.compile(
    r"\A([+-]?\d+(?:\.\d+)?)\s*([pnuµμmkKMG])?\s*(ohms?|ohm|Ω|ω|f|hz|v|a|w)?\Z",
    re.IGNORECASE,
)
_HEX_7BIT_RE = re.compile(r"\A0[xX]([0-9A-Fa-f]{1,2})\Z")


@dataclass(frozen=True)
class ParsedUnitValue:
    raw: str
    value: float
    unit: str


def parse_resistance_ohm(raw: str) -> float | None:
    """Parse resistor values like '4.7k', '4k7', '47kΩ', '120Ω', 'R47' -> ohms."""
    text = raw.strip().replace("Ω", "").replace("ω", "").replace("ohm", "").replace("OHM", "").strip()
    if not text:
        return None
    m_bs = _BS1852_RES_RE.fullmatch(text)
    if m_bs:
        whole, letter, frac = m_bs.group(1) or "0", m_bs.group(2), m_bs.group(3)
        base = float(f"{whole}.{frac}")
        mult = {"r": 1.0, "k": 1e3, "m": 1e6}[letter.lower()]
        val = base * mult
        return val if math.isfinite(val) and val > 0 else None

    m_std = _STD_VALUE_RE.fullmatch(raw.strip())
    if m_std:
        num = float(m_std.group(1))
        prefix = m_std.group(2) or ""
        unit = (m_std.group(3) or "").lower()
        if unit and unit not in ("ohm", "ohms", "Ω", "ω"):
            return None
        if prefix == "m":
            mult = 1e-3
        elif prefix == "M":
            mult = 1e6
        else:
            mult = _SI_MULTIPLIERS.get(prefix, 1.0)
        val = num * mult
        return val if math.isfinite(val) and val > 0 else None
    return None


def parse_capacitance_farad(raw: str) -> float | None:
    """Parse capacitor values like '470pF', '100nF', '4n7', '0.1uF' -> farads."""
    text = raw.strip()
    if not text:
        return None
    m_bs = _BS1852_CAP_RE.fullmatch(text)
    if m_bs:
        base = float(f"{m_bs.group(1)}.{m_bs.group(3)}")
        mult = {"p": 1e-12, "n": 1e-9, "u": 1e-6}[m_bs.group(2).lower()]
        val = base * mult
        return val if math.isfinite(val) and val > 0 else None

    m_std = _STD_VALUE_RE.fullmatch(text)
    if m_std:
        num = float(m_std.group(1))
        prefix = m_std.group(2) or ""
        unit = (m_std.group(3) or "").lower()
        if unit != "f":
            return None
        mult = _SI_MULTIPLIERS.get(prefix.lower() if prefix in ("P", "N", "U") else prefix, 1.0)
        val = num * mult
        return val if math.isfinite(val) and val > 0 else None
    return None


_SI_POWERS: dict[str, int] = {
    "p": -12,
    "n": -9,
    "u": -6,
    "µ": -6,
    "μ": -6,
    "m": -3,
    "": 0,
    "k": 3,
    "K": 3,
    "M": 6,
    "G": 9,
}


def parse_voltage_v(raw: str) -> float | None:
    """Parse voltage strings like '3.3V', '3V3', '5.0 V', '3300mV' -> volts (decimal-exact exponent scaling)."""
    text = raw.strip()
    if not text:
        return None
    m_bs = _BS1852_VOLT_RE.fullmatch(text)
    if m_bs:
        val = float(f"{m_bs.group(1)}.{m_bs.group(2)}")
        return val if math.isfinite(val) else None
    m_std = _STD_VALUE_RE.fullmatch(text)
    if m_std:
        prefix = m_std.group(2) or ""
        unit = (m_std.group(3) or "").lower()
        if unit != "v":
            return None
        norm_prefix = prefix.lower() if prefix in ("P", "N", "U") else prefix
        if norm_prefix not in _SI_POWERS:
            return None
        # Apply base-10 SI exponent directly before binary float conversion so e.g. 3300mV == 3.3 (no 3.3000000000000003 tail).
        val = float(f"{m_std.group(1)}e{_SI_POWERS[norm_prefix]}")
        return val if math.isfinite(val) else None
    return None


def parse_frequency_hz(raw: str) -> float | None:
    """Parse frequency strings like '100kHz', '400 kHz', '1000 MHz', '100000' -> Hz."""
    text = raw.strip()
    if not text:
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        val = float(text)
        return val if math.isfinite(val) and val > 0 else None
    m_std = _STD_VALUE_RE.fullmatch(text)
    if m_std:
        num = float(m_std.group(1))
        prefix = m_std.group(2) or ""
        unit = (m_std.group(3) or "").lower()
        if unit != "hz":
            return None
        mult = _SI_MULTIPLIERS.get(prefix, 1.0)
        val = num * mult
        return val if math.isfinite(val) and val > 0 else None
    return None


def parse_7bit_i2c_addr(raw: object) -> str | None:
    """Strictly parse a 7-bit I2C hex address ('0x00'..'0x7f'); rejects trailing text or PII."""
    if not isinstance(raw, str):
        return None
    m = _HEX_7BIT_RE.fullmatch(raw.strip())
    if not m:
        return None
    val = int(m.group(1), 16)
    if not (0x00 <= val <= 0x7F):
        return None
    return f"0x{val:02x}"
