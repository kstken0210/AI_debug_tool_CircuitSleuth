"""[B24] Deterministic KiCad S-Expression Parser (.net Netlist & .kicad_sch Schematic).

- ID: B24 | Job: Bounded iterative S-Expression parsing for KiCad .net (compiled pin-to-net topology -> canonical
  netlist.json schema) and .kicad_sch (placed component/label inventory only; NEVER fabricates wiring or unlocks
  pull-up hardware modification authorization).
- Depends on: B04 (schemas), B07 (units), B08 (redactor), B22 (jlc_bom value/DNP equivalence helpers)
- Test: pytest tests/test_kicad_parser.py -v
"""

from __future__ import annotations

import json
import re
from typing import Any

from analyzers.jlc_bom import (
    _DNP_MARK_TOKENS,
    _FALSE_TOKENS,
    _NOT_DNP_TOKENS,
    _TRUE_TOKENS,
    _electrical_values_agree,
)
from analyzers.redactor import (
    redact_local_paths_and_secrets,
    sanitize_identifier_for_storage,
    sanitize_upload_filename,
)
from analyzers.units import parse_capacitance_farad, parse_resistance_ohm, parse_voltage_v
from context.schemas import HardwareFilePayload

MAX_KICAD_BYTES = 2_000_000
MAX_SEXP_DEPTH = 64
MAX_SEXP_NODES = 120_000
MAX_KICAD_COMPONENTS = 500
MAX_KICAD_NETS = 500
MAX_KICAD_NET_NODES = 2_000
MAX_KICAD_RAW_SYMBOLS = MAX_KICAD_COMPONENTS * 4
MAX_KICAD_SCH_FILES = 4
MAX_KICAD_LABELS = 200

_KICAD_NET_HEAD_RE = re.compile(r"\A\s*\(\s*export\b", re.IGNORECASE)
_KICAD_SCH_HEAD_RE = re.compile(r"\A\s*\(\s*kicad_sch\b", re.IGNORECASE)
_IO_PIN_RE = re.compile(r"\AIO(\d{1,2})\Z", re.IGNORECASE)
_DNP_VALUE_RE = re.compile(r"(?:^|[\s_/(-])(?:dnp|dni|nf|open|not[\s_-]?fitted)(?:$|[\s_/)-])", re.IGNORECASE)
_AMBIGUOUS_VALUE_TOKENS = frozenset({"", "?", "??", "tbd", "n/a", "na", "~"})

_POWER_RAIL_ALIASES: dict[str, str] = {
    "+3V3": "3V3",
    "+3.3V": "3V3",
    "3.3V": "3V3",
    "+5V": "5V",
    "+5.0V": "5V",
    "5.0V": "5V",
    "+1V8": "1V8",
    "1.8V": "1V8",
    "+12V": "12V",
    "+24V": "24V",
}
_EXPLICIT_RAIL_VOLTAGES: dict[str, float] = {
    "3V3": 3.3,
    "3.3V": 3.3,
    "VCC_3V3": 3.3,
    "VDD_3V3": 3.3,
    "VDD3V3": 3.3,
    "5V": 5.0,
    "5V0": 5.0,
    "5.0V": 5.0,
    "VCC_5V": 5.0,
    "VDD_5V": 5.0,
    "VBUS": 5.0,
    "USB_5V": 5.0,
    "1V8": 1.8,
    "1.8V": 1.8,
    "VCC_1V8": 1.8,
    "VDD_1V8": 1.8,
    "4V2": 4.2,
    "VBAT_4V2": 4.2,
    "9V": 9.0,
    "12V": 12.0,
    "VCC_12V": 12.0,
    "VDD_12V": 12.0,
    "24V": 24.0,
    "VCC_24V": 24.0,
    "VDD_24V": 24.0,
}
_POWER_DOMAIN_NAME_RE = re.compile(
    r"\A(?:VDD|VCC|AVDD|DVDD|AVCC|DVCC|IOVDD|VCCA|VCCB|VDDA|VDDD|VDDIO|VBAT|VBUS|VIN|VSYS|VREF|PWR|RAIL)(?:[A-Z0-9]*)\Z",
    re.IGNORECASE,
)
_POWER_RAIL_EXTRA_PREFIXES = frozenset({"USB"})
_GENERIC_PINFUNC_SKIP = frozenset({"", "~", "nc", "passive", "input", "output", "bidirectional", "unconnected"})
_MCU_POWER_PINS = frozenset({"3V3", "3.3V", "VDD", "VCC", "VDDIO", "VDD3P3"})
_POWER_PIN_VOLT_RE = re.compile(r"\A(?:3V3|3\.3V|5V|1V8|2V8|3V0)(?:[A-Z0-9_]*)\Z", re.IGNORECASE)
_GND_TOKEN_RE = re.compile(
    r"\A(?:[ADPCSFMIL]?GND(?:[ADPIO0-9]|REF|PWR|ANA|DIG|ISO|IO)?|RFGND|[ADPI]?VSS(?:[ADPIO0-9]|IO|REF|CORE|MCU|USB|RF|BAT)?|IOVSS|0V|EARTH|PE|COM|CHASSIS|RTN)\Z",
    re.IGNORECASE,
)
_NEG_RAIL_MARKERS = frozenset({"NEG", "MINUS", "VEE", "VNEG", "AVEE", "DVEE"})
# Normalize Unicode minus/dash/full-width sign characters before rail sign & voltage inspection
_RAIL_MINUS_RE = re.compile(r"[\u2010-\u2015\u2212\uFE58\uFE63\uFF0D]")
# Match complete signed voltage-like literals (preserving sign, SI case, internal whitespace, leading-dot decimals like `.5V` / `.000000005gV`,
# trailing-dot decimals, and scientific notation like `5e-3V`). Intentionally accepts any single prefix letter `[A-Za-zµμ]?` so invalid
# or non-standard voltage fragments are captured and rejected by `parse_voltage_v` -> `None`, never silently ignored in compound rail names!
_LEAF_SIGNED_VOLTAGE_RE = re.compile(
    r"""(?<![A-Za-z0-9.+-])([+-]?\s*(?:(?:\d+[Vv]\d+)|(?:(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?\s*[A-Za-zµμ]?\s*[Vv])))(?![A-Za-z0-9.+-])"""
)
_UNCONNECTED_PIN_HINT_RE = re.compile(r"\Aunconnected-\([^-]+-(.+?)-Pad[^)]*\)\Z", re.IGNORECASE)
_UNCONNECTED_POWER_PIN_SENTINEL = "__UNCONNECTED_POWER_PIN__"
_NAMED_RAIL_ALIAS_VOLTAGES: dict[str, float] = {"VBUS": 5.0}
_PASSIVE_REF_PREFIXES = ("R", "C", "L", "D", "FB")


def _normalize_rail_signs(text: str) -> str:
    """Normalize Unicode minus/dash (`−`, `－`) and full-width plus (`＋`) to ASCII `-`/`+` so signed rails never lose sign."""
    return _RAIL_MINUS_RE.sub("-", text).replace("\uFF0B", "+")


def voltages_conflict(v1: float, v2: float, *, tol_v: float = 0.05) -> bool:
    """Symmetric decimal-safe voltage tolerance check (eliminates IEEE 754 asymmetry at exact 50 mV like 3.25 vs 3.35)."""
    return round(abs(v1 - v2), 9) > tol_v


def _extract_rail_leaf(net_name: str) -> str | None:
    """Return the sign-normalized, case-preserved leaf net name for KiCad hierarchical paths (`/Sheet/Net` -> `Net`); None on ambiguous `/`."""
    s = _normalize_rail_signs(net_name.strip())
    if not s:
        return None
    if s.startswith("/"):
        leaf = s.rsplit("/", 1)[-1].strip()
        return leaf or None
    if "/" in s:
        return None
    return s


def _is_power_domain_token(tok: str) -> bool:
    """Shared predicate for named power-domain tokens (`VCC`, `VDD`, `VDDIO`, `VDDIO2`, `VCCB`, `AVDD`, `VBUS`, etc.)."""
    return bool(_POWER_DOMAIN_NAME_RE.fullmatch(tok.strip()))


def is_power_domain_net_name(net_name: str) -> bool:
    """Return True if a net name identifies a power-supply domain (even when its voltage is unknown or ambiguous)."""
    if _is_ground_net(net_name):
        return False
    leaf = _extract_rail_leaf(net_name)
    if not leaf:
        s = _normalize_rail_signs(net_name.strip())
        if "/" in s:
            leaf = s.rsplit("/", 1)[-1].strip()
        if not leaf:
            return False
    if _parse_signed_voltage_token(leaf) is not None or _LEAF_SIGNED_VOLTAGE_RE.fullmatch(leaf):
        return True
    tokens = [tok for tok in re.split(r"[_\s]+", leaf) if tok]
    return any(_is_power_domain_token(tok) or tok.upper() in _NEG_RAIL_MARKERS for tok in tokens)


def _is_ground_net(net_name: str) -> bool:
    """Return True for ground return nets (`GND`, `AGND`, `VSSA`, `VSSIO`, `GND_5V`), never for signed voltage rails or `<POWER_DOMAIN>_GND`."""
    leaf = _extract_rail_leaf(net_name)
    if not leaf:
        return False
    if _parse_signed_voltage_token(leaf) is not None:
        return False
    if _GND_TOKEN_RE.fullmatch(leaf):
        return True
    # Split only on underscore/whitespace (never `-`), so `-5V` or `GND-5V` can never strip a minus sign
    tokens = [tok for tok in re.split(r"[_\s]+", leaf) if tok]
    if not tokens:
        return False
    if any(
        tok.upper() in _NEG_RAIL_MARKERS
        or _is_power_domain_token(tok)
        or tok.startswith("-")
        for tok in tokens
    ):
        return False
    return any(_GND_TOKEN_RE.fullmatch(tok) for tok in tokens)


def _is_device_power_pin(pin_label: str, pin_type: str = "") -> bool:
    """Return True if a KiCad pin is a supply input (`pintype="power_in"`) OR carries a power-pin name (e.g. VDD_AUX/VDDIO2/AVDD)."""
    if pin_type.strip().lower() == "power_in":
        return True
    base = re.sub(r"_P\d+\Z", "", pin_label.strip(), flags=re.IGNORECASE).upper()
    if not base or _is_ground_net(base):
        return False
    if base in _MCU_POWER_PINS or _is_power_domain_token(base) or bool(_POWER_PIN_VOLT_RE.fullmatch(base)):
        return True
    tokens = [tok for tok in re.split(r"[_\s]+", base) if tok]
    if not tokens:
        return False
    return _is_power_domain_token(tokens[0]) or any(_is_power_domain_token(tok) for tok in tokens)


class _QuotedStr(str):
    """Distinguishes quoted string literals from unquoted S-Expression keywords."""


class KicadParseError(ValueError):
    """Raised when a KiCad S-Expression exceeds safety bounds or violates syntax."""


def looks_like_kicad_netlist(text: str) -> bool:
    """Return True iff text starts with a KiCad S-Expression netlist `(export ...)` header."""
    if not isinstance(text, str) or not text or "\x00" in text or "\ufffd" in text:
        return False
    return bool(_KICAD_NET_HEAD_RE.match(text.lstrip("\ufeff")[:128]))


def looks_like_kicad_schematic(text: str) -> bool:
    """Return True iff text starts with a KiCad 6+ S-Expression schematic `(kicad_sch ...)` header."""
    if not isinstance(text, str) or not text or "\x00" in text or "\ufffd" in text:
        return False
    return bool(_KICAD_SCH_HEAD_RE.match(text.lstrip("\ufeff")[:128]))


def _clean_text(raw: str) -> str:
    return redact_local_paths_and_secrets(raw).text


def _clean_id(raw: str) -> str:
    safe, _, _ = sanitize_identifier_for_storage(raw)
    return safe


def _parse_sexp_iterative(
    text: str,
    *,
    max_bytes: int = MAX_KICAD_BYTES,
    max_depth: int = MAX_SEXP_DEPTH,
    max_nodes: int = MAX_SEXP_NODES,
) -> list[Any]:
    """Parse one top-level KiCad S-Expression iteratively with strict byte/depth/node caps (zero recursion)."""
    if not isinstance(text, str) or not text.strip():
        raise KicadParseError("KiCad 檔案內容為空。")
    if "\x00" in text or "\ufffd" in text:
        raise KicadParseError("KiCad 檔案含 NUL 或 U+FFFD 字元，已拒絕解析。")
    if len(text.encode("utf-8")) > max_bytes:
        raise KicadParseError(f"KiCad 檔案超過大小上限（{max_bytes:,} 位元組）。")

    src = text.lstrip("\ufeff")
    n = len(src)
    i = 0
    stack: list[list[Any]] = []
    root: list[Any] | None = None
    node_count = 0

    while i < n:
        ch = src[i]
        if ch.isspace():
            i += 1
            continue

        if ch == "(":
            if root is not None:
                raise KicadParseError("KiCad S-Expression 頂層出現多餘表式，語法不合法。")
            node_count += 1
            if node_count > max_nodes:
                raise KicadParseError(f"KiCad S-Expression 節點數超過上限（{max_nodes}）。")
            if len(stack) >= max_depth:
                raise KicadParseError(f"KiCad S-Expression 巢狀深度超過上限（{max_depth}）。")
            new_list: list[Any] = []
            if stack:
                stack[-1].append(new_list)
            stack.append(new_list)
            i += 1
            continue

        if ch == ")":
            if not stack:
                raise KicadParseError("KiCad S-Expression 出現多餘的右括號 ')'。")
            finished = stack.pop()
            if not stack:
                root = finished
            i += 1
            continue

        if not stack:
            raise KicadParseError("KiCad S-Expression 頂層存在非括號內容。")

        node_count += 1
        if node_count > max_nodes:
            raise KicadParseError(f"KiCad S-Expression 節點數超過上限（{max_nodes}）。")

        if ch == '"':
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = src[i]
                if c == "\\":
                    if i + 1 >= n:
                        raise KicadParseError("KiCad 字串結尾出現未完成跳脫字元。")
                    nxt = src[i + 1]
                    if nxt == "n":
                        buf.append("\n")
                    elif nxt == "r":
                        buf.append("\r")
                    elif nxt == "t":
                        buf.append("\t")
                    else:
                        buf.append(nxt)
                    i += 2
                    continue
                if c == '"':
                    closed = True
                    i += 1
                    break
                buf.append(c)
                i += 1
            if not closed:
                raise KicadParseError("KiCad S-Expression 存在未閉合的雙引號字串。")
            stack[-1].append(_QuotedStr("".join(buf)))
            continue

        start = i
        while i < n and not src[i].isspace() and src[i] not in ("(", ")"):
            if src[i] == '"':
                raise KicadParseError("KiCad 未引號 token 內含異常雙引號。")
            i += 1
        stack[-1].append(src[start:i])

    if stack:
        raise KicadParseError("KiCad S-Expression 括號未閉合（缺少 ')'）。")
    if root is None:
        raise KicadParseError("KiCad 檔案未包含有效 S-Expression 根節點。")
    return root


def _is_tagged(node: Any, tag: str) -> bool:
    return (
        isinstance(node, list)
        and bool(node)
        and isinstance(node[0], str)
        and not isinstance(node[0], _QuotedStr)
        and node[0].lower() == tag
    )


def _find_child(parent: list[Any], tag: str) -> list[Any] | None:
    for item in parent[1:]:
        if _is_tagged(item, tag):
            return item
    return None


def _iter_children(parent: list[Any], tag: str) -> list[list[Any]]:
    return [item for item in parent[1:] if _is_tagged(item, tag)]


def _scalar_arg(node: list[Any] | None) -> str | None:
    if node is None or len(node) < 2:
        return None
    val = node[1]
    return str(val) if isinstance(val, str) else None


def _infer_component_type(ref: str, value: str, lib_part: str = "") -> str:
    ru = ref.strip().upper()
    blob = f"{value} {lib_part}".lower()
    if any(k in blob for k in ("esp32", "stm32", "atmega", "attiny", "rp2040", "nrf52", "samd")):
        return "mcu"
    if any(k in blob for k in ("bme280", "bmp280", "mpu6050", "sht3", "ina219", "bh1750")):
        return "sensor"
    if any(k in blob for k in ("irf540", "ao3400", "irlz", "irl540", "2n7002", "mosfet", "nmos", "pmos")):
        return "mosfet"
    if ru.startswith("R"):
        return "resistor"
    if ru.startswith("C"):
        return "capacitor"
    if ru.startswith(("Q", "M")):
        return "mosfet"
    if ru.startswith(("J", "P", "CON")):
        return "connector"
    if ru.startswith(("SW", "BTN", "KEY")):
        return "switch"
    if ru.startswith(("D", "LED")):
        return "diode"
    if ru.startswith("L"):
        return "inductor"
    if ru.startswith("U"):
        return "ic"
    return "unknown"


def _parse_flag_bool(raw: str | None, *, positive_means_populated: bool) -> bool | None:
    if raw is None:
        return None
    tok = raw.strip().lower()
    if not tok:
        return None
    if positive_means_populated:
        if tok in _TRUE_TOKENS:
            return True
        if tok in _FALSE_TOKENS:
            return False
    else:
        if tok in _DNP_MARK_TOKENS:
            return False
        if tok in _NOT_DNP_TOKENS:
            return True
    return None


def _extract_comp_populated_and_lcsc(comp_node: list[Any], value: str) -> tuple[bool | None, str | None, bool]:
    """Resolve KiCad .net component populated/DNP flags and LCSC metadata conservatively.

    Returns (populated_or_None, lcsc_or_None, has_internal_conflict).
    """
    pop_votes: list[bool] = []
    lcsc: str | None = None

    for child in comp_node[1:]:
        if not isinstance(child, list) or not child or not isinstance(child[0], str) or isinstance(child[0], _QuotedStr):
            continue
        tag = child[0].lower()
        if tag == "dnp":
            if len(child) == 1:
                pop_votes.append(False)
            else:
                v = _parse_flag_bool(_scalar_arg(child), positive_means_populated=False)
                if v is not None:
                    pop_votes.append(v)
        elif tag == "exclude_from_board":
            pop_votes.append(False)
        elif tag == "property":
            pname = (_scalar_arg(_find_child(child, "name")) or "").strip().lower()
            pval = _scalar_arg(_find_child(child, "value"))
            if pname in ("dnp", "dni", "do not populate", "not fitted"):
                # KiCad 7/8 emits `(property (name "dnp") (value ""))` when a part is marked DNP
                if pval is not None and pval.strip() == "":
                    pop_votes.append(False)
                else:
                    v = _parse_flag_bool(pval, positive_means_populated=False)
                    if v is not None:
                        pop_votes.append(v)
            elif pname in ("populated", "populate", "fitted", "mounted"):
                v = _parse_flag_bool(pval, positive_means_populated=True)
                if v is not None:
                    pop_votes.append(v)
            elif pname in ("lcsc", "lcsc part", "lcsc part #", "lcsc_part", "supplier part") and pval and pval.strip():
                lcsc = lcsc or _clean_text(pval.strip())
        elif tag == "fields":
            for fld in _iter_children(child, "field"):
                fname = (_scalar_arg(_find_child(fld, "name")) or "").strip().lower()
                fval = next((str(x) for x in fld[1:] if isinstance(x, str)), None)
                if fname in ("dnp", "dni", "do not populate", "not fitted"):
                    v = _parse_flag_bool(fval, positive_means_populated=False)
                    if v is not None:
                        pop_votes.append(v)
                elif fname in ("populated", "populate", "fitted", "mounted"):
                    v = _parse_flag_bool(fval, positive_means_populated=True)
                    if v is not None:
                        pop_votes.append(v)
                elif fname in ("lcsc", "lcsc part", "lcsc part #", "lcsc_part", "supplier part") and fval and fval.strip():
                    lcsc = lcsc or _clean_text(fval.strip())

    val_clean = value.strip()
    if _DNP_VALUE_RE.search(val_clean):
        pop_votes.append(False)

    unique_votes = set(pop_votes)
    if len(unique_votes) > 1:
        return None, lcsc, True
    if len(unique_votes) == 1:
        return next(iter(unique_votes)), lcsc, False
    if val_clean.lower() in _AMBIGUOUS_VALUE_TOKENS:
        return None, lcsc, False
    # In KiCad .net exports, non-DNP components with a concrete value omit `(dnp)` and are populated on board
    return True, lcsc, False


def _candidate_net_name(raw_name: str) -> str:
    cleaned = raw_name.strip()
    if cleaned.startswith("/") and "/" not in cleaned[1:]:
        cleaned = cleaned[1:].strip()
    up = cleaned.upper()
    if up in _POWER_RAIL_ALIASES:
        return _POWER_RAIL_ALIASES[up]
    return cleaned


def _safe_rail_voltage_float(raw: Any) -> tuple[float | None, bool]:
    """Safely convert a net_voltages numeric entry without OverflowError; returns (value, is_invalid)."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None, True
    try:
        fv = float(raw)
    except OverflowError:
        return None, True
    import math

    if not math.isfinite(fv) or fv < 0.0 or fv > 1000.0:
        return None, True
    return fv, False


def _parse_signed_voltage_token(tok: str) -> float | None:
    """Parse a single signed rail voltage token (`+5V`, `5V`, `- 5V`, `−5V`, `3.3 V`, `5uV`, `VBUS`) preserving sign AND SI prefix case!"""
    raw = _normalize_rail_signs(tok.strip())
    if not raw:
        return None
    sign = 1.0
    if raw.startswith("-"):
        sign = -1.0
        raw = raw[1:].strip()
    elif raw.startswith("+"):
        raw = raw[1:].strip()
    if not raw:
        return None
    raw_up = raw.upper()
    if raw_up in _EXPLICIT_RAIL_VOLTAGES:
        return sign * _EXPLICIT_RAIL_VOLTAGES[raw_up]
    # Pass original-case string to `parse_voltage_v` so `5uV` (5e-6 V) and `5mV` (0.005 V) NEVER lose SI scale!
    pv = parse_voltage_v(raw)
    if pv is not None and 0.0 < pv <= 1000.0:
        return sign * pv
    return None


def rail_voltage_from_net_name(
    net_name: str,
    net_voltages: dict[str, Any] | None = None,
    *,
    strict_power_prefix: bool = False,
) -> float | None:
    """Resolve explicit rail voltage from exact `net_voltages` or unambiguous case-preserved leaf rail naming.

    Preserves negative signs (`-5V`, `VCC_- 5V` -> `-5.0`), SI prefix case (`VCC_5uV` -> `5e-6 V`, `VCC_5mV` -> `0.005 V`),
    internal whitespace (`VCC_5V_3.3 V` -> ambiguous `None`), and KiCad hierarchy leaf (`/5V/VDD` -> `None`).
    """
    if isinstance(net_voltages, dict):
        if net_name in net_voltages:
            fv, invalid = _safe_rail_voltage_float(net_voltages[net_name])
            return None if invalid else fv
        stripped = net_name.strip()
        if stripped in net_voltages:
            fv, invalid = _safe_rail_voltage_float(net_voltages[stripped])
            return None if invalid else fv

    leaf = _extract_rail_leaf(net_name)
    if not leaf:
        return None
    direct = _parse_signed_voltage_token(leaf)
    if direct is not None:
        return direct

    # Split tokens on underscore/whitespace ONLY for ground/prefix/neg-marker classification
    tokens = [tok for tok in re.split(r"[_\s]+", leaf) if tok]
    if any(_GND_TOKEN_RE.fullmatch(tok) for tok in tokens):
        return None
    if strict_power_prefix and not any(
        _is_power_domain_token(tok)
        or tok.upper() in _POWER_RAIL_EXTRA_PREFIXES
        or tok.upper() in _NEG_RAIL_MARKERS
        for tok in tokens
    ):
        return None
    has_neg_marker = any(tok.upper() in _NEG_RAIL_MARKERS for tok in tokens)

    # Match complete signed voltage expressions directly on the case-preserved leaf so `- 5V` and `3.3 V` stay intact!
    found_voltages: set[float] = set()
    for m_v in _LEAF_SIGNED_VOLTAGE_RE.finditer(leaf):
        expr = m_v.group(1)
        tv = _parse_signed_voltage_token(expr)
        if tv is None:
            # Out-of-range or zero voltage literal (e.g. `5MV`, `5kV`, `0V`) makes the rail invalid/ambiguous -> abort!
            return None
        found_voltages.add(-abs(tv) if has_neg_marker else tv)

    for tok in tokens:
        alias_v = _NAMED_RAIL_ALIAS_VOLTAGES.get(tok.upper())
        if alias_v is not None:
            found_voltages.add(-alias_v if has_neg_marker else alias_v)

    if len(found_voltages) == 1:
        return next(iter(found_voltages))
    return None


def _rail_voltage_from_net_name(net_name: str) -> float | None:
    """Positive digital logic rail voltage (0.5 V..48 V) for KiCad auto-inference; rejects sub-logic/negative rails (`5uV`, `5mV`, `-5V`)."""
    v = rail_voltage_from_net_name(net_name)
    return v if v is not None and 0.5 <= v <= 48.0 else None


def _canonical_pinfunc(pin_func: str, comp_type: str, comp_part: str) -> str | None:
    pf_raw = _clean_text(pin_func.strip())
    pf_low = pf_raw.lower()
    if not pf_raw or pf_low in _GENERIC_PINFUNC_SKIP or pf_low.startswith("pin_"):
        return None
    pf_clean = pf_raw.replace(".", "_")
    if comp_type == "mcu" or "esp32" in comp_part.lower():
        m_io = _IO_PIN_RE.fullmatch(pf_clean)
        if m_io:
            pf_clean = f"GPIO{m_io.group(1)}"
    return pf_clean


def _normalize_pin_label(
    *,
    ref: str,
    comp_type: str,
    comp_part: str,
    pin_num: str,
    pin_func: str,
    shared_funcs: set[str],
    ambiguous_phys_pins: set[str],
) -> str:
    """Format a safe, unambiguous KiCad pin label (never hides same-physical-pin conflicts or collides distinct pins)."""
    num_clean = _clean_id(pin_num.strip()).replace(".", "_") or "PIN"
    ru = ref.strip().upper()
    # Keep 2-pin passives strictly by physical pin number so circuit_analyzer's 2-pin pull-up check always passes
    if comp_type in ("resistor", "capacitor", "inductor", "diode") or ru.startswith(_PASSIVE_REF_PREFIXES):
        return num_clean

    # If the same physical pin appeared on multiple nets or with conflicting pinfunction labels, pin strictly by pin number!
    if num_clean.upper() in ambiguous_phys_pins:
        return num_clean

    pf_clean = _canonical_pinfunc(pin_func, comp_type, comp_part)
    if pf_clean is None:
        return num_clean

    # Disambiguate repeated semantic pinfunctions on distinct physical pins (e.g. multiple GND pins on ESP32)
    if pf_clean.upper() in shared_funcs:
        return f"{pf_clean}_P{num_clean}"
    return pf_clean


def _infer_unambiguous_vcc(
    *,
    nets: dict[str, list[str]],
    comp_by_ref: dict[str, dict[str, Any]],
    power_in_nets_by_ref: dict[str, set[str]] | None = None,
) -> float | None:
    """Infer explicit supply voltage ONLY when deterministically unambiguous across pull-ups AND all device supply domains.

    Uses both KiCad `(pintype "power_in")` metadata and power-pin names (`VDDIO2`, `AVDD`, `VDD`, etc.) on every
    MCU/sensor/I2C-bus device so multi-rail or ambiguous I/O domains NEVER fabricate a single `vcc_v`!
    """
    comp_nets: dict[str, set[str]] = {}
    i2c_bus_refs: set[str] = set()
    for net_name, pins in nets.items():
        net_u = net_name.strip().upper()
        for pin_str in pins:
            ref_u = pin_str.split(".", 1)[0].strip().upper()
            if ref_u:
                comp_nets.setdefault(ref_u, set()).add(net_name)
                if net_u in ("SDA", "SCL"):
                    i2c_bus_refs.add(ref_u)

    # Priority 1: if ANY active (not confirmed-DNP) I2C pull-up resistor exists, EVERY branch's non-bus supply rail MUST be known & identical!
    i2c_pullup_refs: list[str] = []
    for ref_u, comp in comp_by_ref.items():
        if comp.get("type") == "resistor" or ref_u.startswith("R"):
            if comp.get("populated") is False and not comp.get("populated_conflict"):
                continue
            attached = comp_nets.get(ref_u, set())
            attached_upper = {n.upper() for n in attached}
            if "SDA" in attached_upper or "SCL" in attached_upper:
                i2c_pullup_refs.append(ref_u)

    # Collect non-ground supply nets on ALL MCU/sensor components AND ALL non-passive I2C-bus devices!
    def _is_checked_supply_device(ref_u: str) -> bool:
        comp = comp_by_ref.get(ref_u, {})
        ctype = str(comp.get("type", "")).lower()
        if ctype in ("mcu", "sensor"):
            return True
        if ref_u in i2c_bus_refs and ctype not in ("resistor", "capacitor", "inductor", "diode") and not ref_u.startswith(_PASSIVE_REF_PREFIXES):
            return True
        return False

    device_power_nets: set[str] = set()
    for net_name, pins in nets.items():
        if _is_ground_net(net_name):
            continue
        for pin_str in pins:
            if "." not in pin_str:
                continue
            ref_raw, pin_raw = pin_str.split(".", 1)
            ref_u = ref_raw.strip().upper()
            if _is_checked_supply_device(ref_u) and _is_device_power_pin(pin_raw):
                device_power_nets.add(net_name)
    if power_in_nets_by_ref:
        for ref_u, p_nets in power_in_nets_by_ref.items():
            if _is_checked_supply_device(ref_u):
                for n in p_nets:
                    if not _is_ground_net(n):
                        device_power_nets.add(n)

    if i2c_pullup_refs:
        pullup_voltages: set[float] = set()
        for ref_u in i2c_pullup_refs:
            non_bus_nets = [n for n in comp_nets.get(ref_u, set()) if n.upper() not in ("SDA", "SCL")]
            if len(non_bus_nets) != 1:
                return None
            v = _rail_voltage_from_net_name(non_bus_nets[0])
            if v is None:
                # Unknown supply rail (e.g. generic `VDD`/`VCC`) on any pull-up branch -> NEVER fall through to unrelated rails!
                return None
            pullup_voltages.add(v)
        if len(pullup_voltages) != 1:
            return None
        inferred_pu_v = next(iter(pullup_voltages))
        # Block auto-inferred vcc_v if ANY checked device power rail (`power_in` or VDDIO2/AVDD/VDD) is unknown OR disagrees!
        for n in device_power_nets:
            mv = _rail_voltage_from_net_name(n)
            if mv is None or voltages_conflict(mv, inferred_pu_v):
                return None
        return inferred_pu_v

    # Priority 2: when no I2C pull-ups exist, inspect device power pins; any unknown or disagreeing rail aborts!
    if device_power_nets:
        dev_voltages: set[float] = set()
        for n in device_power_nets:
            v = _rail_voltage_from_net_name(n)
            if v is None:
                return None
            dev_voltages.add(v)
        return next(iter(dev_voltages)) if len(dev_voltages) == 1 else None

    # Priority 3: single unambiguous positive power rail across the entire netlist (only if no generic unknown VDD/VCC rail exists)
    if any(n.strip().upper() in ("VCC", "VDD", "VDDIO") for n in nets):
        return None
    all_rail_voltages = {v for n in nets if (v := _rail_voltage_from_net_name(n)) is not None}
    if len(all_rail_voltages) == 1:
        return next(iter(all_rail_voltages))
    return None


def _allocate_lossless_net_names(raw_nets: list[tuple[str, list[tuple[str, str, str]]]]) -> tuple[list[str], list[str]]:
    """Assign collision-free final net names without ever merging or overwriting distinct KiCad nets."""
    warnings: list[str] = []
    sanitized_raws: list[str] = []
    for raw_name, _ in raw_nets:
        sanitized_raws.append(_clean_id(raw_name.strip()) or "UNNAMED_NET")

    cand_names = [_candidate_net_name(s) for s in sanitized_raws]
    cand_counts: dict[str, int] = {}
    raw_counts: dict[str, int] = {}
    for raw_s, cand in zip(sanitized_raws, cand_names):
        cand_counts[cand.upper()] = cand_counts.get(cand.upper(), 0) + 1
        raw_counts[raw_s.upper()] = raw_counts.get(raw_s.upper(), 0) + 1

    # Reserve ALL raw & candidate base names up front so generated suffixes can NEVER collide with later/earlier nets (e.g. X_3, X, X)
    reserved_lower: set[str] = {s.lower() for s in sanitized_raws}
    used_exact: set[str] = set()
    final_names: list[str] = []

    for raw_s, cand in zip(sanitized_raws, cand_names):
        # Allow normalization to `cand` only if no other distinct net maps to `cand` OR literally uses `cand` as its raw name
        other_uses_cand = (cand_counts.get(cand.upper(), 0) > 1) or (
            cand.upper() != raw_s.upper() and raw_counts.get(cand.upper(), 0) > 0
        )
        preferred = raw_s if other_uses_cand else cand
        if preferred not in used_exact:
            final_name = preferred
        else:
            suffix = 2
            while True:
                proposal = f"{preferred}_{suffix}"
                if proposal not in used_exact and proposal.lower() not in reserved_lower:
                    final_name = proposal
                    break
                suffix += 1
            warnings.append(f"KiCad 網表存在重複網路名稱 '{preferred}'，已為重複項目保留獨立識別名 '{final_name}'。")
        used_exact.add(final_name)
        reserved_lower.add(final_name.lower())
        final_names.append(final_name)

    return final_names, warnings


def parse_kicad_netlist(text: str, *, filename: str = "board.net") -> dict[str, Any]:
    """Deterministically compile a KiCad S-Expression `.net` file into CircuitSleuth's canonical netlist schema."""
    safe_filename = sanitize_upload_filename(filename, fallback="board.net")
    warnings: list[str] = []
    try:
        root = _parse_sexp_iterative(text)
    except KicadParseError as exc:
        return {"valid": False, "netlist": None, "warnings": [f"KiCad 網表 {safe_filename} 解析失敗：{exc}"]}

    if not _is_tagged(root, "export"):
        return {
            "valid": False,
            "netlist": None,
            "warnings": [f"檔案 {safe_filename} 頂層節點不是 KiCad `(export ...)` 網表，已標記為 unparsed。"],
        }

    comps_sections = _iter_children(root, "components")
    nets_sections = _iter_children(root, "nets")
    if len(comps_sections) > 1 or len(nets_sections) > 1:
        return {
            "valid": False,
            "netlist": None,
            "warnings": [f"KiCad 網表 {safe_filename} 含重複的 components 或 nets 區段，結構不合法。"],
        }
    if not comps_sections or not nets_sections:
        return {
            "valid": False,
            "netlist": None,
            "warnings": [f"KiCad 網表 {safe_filename} 缺少完整的 components 或 nets 拓撲區段，已標記為 unparsed。"],
        }

    comps_section = comps_sections[0]
    nets_section = nets_sections[0]

    components: list[dict[str, Any]] = []
    comp_by_ref: dict[str, dict[str, Any]] = {}
    comp_nodes = _iter_children(comps_section, "comp")
    if len(comp_nodes) > MAX_KICAD_COMPONENTS:
        return {
            "valid": False,
            "netlist": None,
            "warnings": [f"KiCad 網表 {safe_filename} 元件數超過上限（{MAX_KICAD_COMPONENTS}），已拒絕解析。"],
        }

    for cnode in comp_nodes:
        raw_ref = (_scalar_arg(_find_child(cnode, "ref")) or "").strip()
        if not raw_ref or raw_ref.startswith("#"):
            continue
        ref_safe = _clean_id(raw_ref).replace(".", "_")
        raw_value = (_scalar_arg(_find_child(cnode, "value")) or "").strip()
        clean_value = _clean_text(raw_value)
        raw_fp = (_scalar_arg(_find_child(cnode, "footprint")) or "").strip()
        clean_fp = _clean_text(raw_fp)
        libsrc = _find_child(cnode, "libsource")
        raw_lib_part = (_scalar_arg(_find_child(libsrc, "part")) or "").strip() if libsrc is not None else ""
        clean_lib_part = _clean_text(raw_lib_part)
        part_label = clean_value or clean_lib_part
        ctype = _infer_component_type(ref_safe, part_label, clean_lib_part)
        populated, lcsc, pop_conflict = _extract_comp_populated_and_lcsc(cnode, raw_value)
        if pop_conflict:
            warnings.append(f"KiCad 網表元件 {ref_safe} 同時出現互相矛盾的 Populated 與 DNP 屬性，已保留為未知貼片狀態並封鎖確認授權。")

        entry: dict[str, Any] = {
            "ref": ref_safe,
            "part": part_label,
            "type": ctype,
            # Always emit explicit `populated` (True/False/None) so unknown/conflicting KiCad parts NEVER silently default to populated!
            "populated": populated,
        }
        if pop_conflict:
            entry["populated_conflict"] = True
        if clean_fp:
            entry["footprint"] = clean_fp
        if lcsc:
            entry["lcsc"] = lcsc

        ref_u = ref_safe.upper()
        if ref_u in comp_by_ref:
            prev = comp_by_ref[ref_u]
            val_disagrees = not _electrical_values_agree(ref_u, str(prev.get("part", "")), part_label)
            pop_disagrees = (
                prev.get("populated") != entry.get("populated")
                or bool(prev.get("populated_conflict"))
                or bool(entry.get("populated_conflict"))
            )
            if val_disagrees or pop_disagrees:
                prev["populated"] = None
                prev["populated_conflict"] = True
                warnings.append(
                    f"KiCad 網表 {safe_filename} 偵測到重複且互相矛盾的元件位號 {ref_safe}（規格或 DNP 狀態衝突），已標記為未知裝配狀態並封鎖硬體授權。"
                )
            else:
                if not prev.get("footprint") and clean_fp:
                    prev["footprint"] = clean_fp
                if not prev.get("lcsc") and lcsc:
                    prev["lcsc"] = lcsc
                warnings.append(f"KiCad 網表 {safe_filename} 偵測到重複元件位號 {ref_safe}，已保留一致定義。")
            continue
        comp_by_ref[ref_u] = entry
        components.append(entry)

    # First pass over KiCad nets:
    # 1. Count ALL raw `(node ...)` items and validate required `(ref)` + `(pin)` BEFORE any net/virtual filtering!
    # 2. Record raw physical pin -> distinct raw net identities BEFORE omitting single-pin `unconnected-(...)` nets!
    raw_nets: list[tuple[str, list[tuple[str, str, str, str]], int]] = []
    unconnected_power_in_nets_by_ref: dict[str, set[str]] = {}
    comp_func_pins: dict[str, dict[str, set[str]]] = {}
    phys_pin_funcs: dict[tuple[str, str], set[str]] = {}
    phys_pin_all_raw_nets: dict[tuple[str, str], dict[int, str]] = {}
    total_net_nodes = 0

    net_nodes = _iter_children(nets_section, "net")
    if len(net_nodes) > MAX_KICAD_NETS:
        return {
            "valid": False,
            "netlist": None,
            "warnings": [f"KiCad 網表 {safe_filename} 網路數超過上限（{MAX_KICAD_NETS}），已拒絕解析。"],
        }

    for raw_net_idx, nnode in enumerate(net_nodes):
        raw_name = (_scalar_arg(_find_child(nnode, "name")) or "").strip()
        pnodes = _iter_children(nnode, "node")
        node_items: list[tuple[str, str, str, str]] = []
        for pnode in pnodes:
            # Enforce MAX_KICAD_NET_NODES BEFORE filtering nameless nets or virtual `#PWR`/`#FLG` nodes!
            total_net_nodes += 1
            if total_net_nodes > MAX_KICAD_NET_NODES:
                return {
                    "valid": False,
                    "netlist": None,
                    "warnings": [f"KiCad 網表 {safe_filename} 腳位連線數超過上限（{MAX_KICAD_NET_NODES}），已拒絕解析。"],
                }
            raw_ref = (_scalar_arg(_find_child(pnode, "ref")) or "").strip()
            raw_pin = (_scalar_arg(_find_child(pnode, "pin")) or "").strip()
            if not raw_ref or not raw_pin:
                return {
                    "valid": False,
                    "netlist": None,
                    "warnings": [
                        f"KiCad 網表 {safe_filename} 含缺少元件位號 (ref) 或腳位編號 (pin) 的節點，已拒絕補造並標記為 unparsed。"
                    ],
                }
            if raw_ref.startswith("#"):
                continue
            ref_safe = _clean_id(raw_ref).replace(".", "_")
            pin_num_clean = _clean_id(raw_pin).replace(".", "_")
            pin_func = (_scalar_arg(_find_child(pnode, "pinfunction")) or "").strip()
            pin_type = (_scalar_arg(_find_child(pnode, "pintype")) or "").strip()
            node_items.append((ref_safe, pin_num_clean, pin_func, pin_type))

        if not raw_name:
            if pnodes:
                return {
                    "valid": False,
                    "netlist": None,
                    "warnings": [f"KiCad 網表 {safe_filename} 含缺少網路名稱 (name) 卻帶節點的網路區段，結構不合法。"],
                }
            continue
        if not node_items:
            continue

        # Record EVERY raw physical pin membership BEFORE omitting single-pin `unconnected-(...)` nets!
        sanitized_net_label = _clean_id(raw_name) or "UNNAMED_NET"
        for ref_safe, pin_num_clean, pin_func, _pin_type in node_items:
            ref_u = ref_safe.upper()
            pin_u = pin_num_clean.upper()
            phys_pin_all_raw_nets.setdefault((ref_u, pin_u), {})[raw_net_idx] = sanitized_net_label

        if raw_name.lower().startswith("unconnected-(") and len(node_items) <= 1:
            # Preserve unconnected power-input/power-named pins as an opaque UNKNOWN-supply sentinel BEFORE omitting
            # single-pin `unconnected-(...)` from topology, so a floating pin name like `VDD_5V_AUX` NEVER acts as 5V evidence!
            m_hint = _UNCONNECTED_PIN_HINT_RE.match(raw_name.strip())
            hint_pin = m_hint.group(1).strip() if m_hint else ""
            for ref_safe, _pin_num_clean, pin_func, pin_type in node_items:
                if _is_device_power_pin(pin_func, pin_type) or (hint_pin and _is_device_power_pin(hint_pin)):
                    unconnected_power_in_nets_by_ref.setdefault(ref_safe.upper(), set()).add(_UNCONNECTED_POWER_PIN_SENTINEL)
            continue
        raw_nets.append((raw_name, node_items, raw_net_idx))

        for ref_safe, pin_num_clean, pin_func, _pin_type in node_items:
            ref_u = ref_safe.upper()
            pin_u = pin_num_clean.upper()
            comp = comp_by_ref.get(ref_u, {})
            pf_canon = _canonical_pinfunc(pin_func, str(comp.get("type", "")), str(comp.get("part", "")))
            if pf_canon is not None:
                comp_func_pins.setdefault(ref_u, {}).setdefault(pf_canon.upper(), set()).add(pin_u)
                phys_pin_funcs.setdefault((ref_u, pin_u), set()).add(pf_canon.upper())

    if not components or not raw_nets:
        return {
            "valid": False,
            "netlist": None,
            "warnings": [f"KiCad 網表 {safe_filename} 缺少有效元件或連線網路拓撲，已標記為 unparsed。"],
        }

    final_net_names, name_warns = _allocate_lossless_net_names(
        [(rn, [(r, p, pf) for r, p, pf, _ in ni]) for rn, ni, _ in raw_nets]
    )
    warnings.extend(name_warns)
    raw_idx_to_final_name: dict[int, str] = {
        raw_idx: fname for fname, (_, _, raw_idx) in zip(final_net_names, raw_nets)
    }

    # Identify physical pins appearing on >1 distinct raw KiCad net (including `unconnected-(...)`, different pinfunction, or case-distinct nets!)
    ambiguous_phys_by_ref: dict[str, set[str]] = {}
    explicit_pin_conflicts: list[dict[str, Any]] = []
    for (ref_u, pin_u), raw_net_map in sorted(phys_pin_all_raw_nets.items()):
        has_multi_net = len(raw_net_map) > 1
        has_multi_func = len(phys_pin_funcs.get((ref_u, pin_u), set())) > 1
        if has_multi_net or has_multi_func:
            ambiguous_phys_by_ref.setdefault(ref_u, set()).add(pin_u)
        if has_multi_net:
            # Preserve distinct raw net identities even if filtered/retained nets collide with `#net<idx>` literals!
            base_labels = {raw_idx_to_final_name.get(ridx, lbl) for ridx, lbl in raw_net_map.items()}
            resolved_labels: list[str] = []
            seen_labels: set[str] = set()
            for ridx, lbl in sorted(raw_net_map.items()):
                disp = raw_idx_to_final_name.get(ridx, lbl)
                if disp in seen_labels:
                    suffix_num = ridx
                    cand = f"{disp}#net{suffix_num}"
                    while cand in seen_labels or cand in base_labels:
                        suffix_num += 1
                        cand = f"{disp}#net{suffix_num}"
                    disp = cand
                seen_labels.add(disp)
                resolved_labels.append(disp)
            explicit_pin_conflicts.append({"pin": f"{ref_u}.{pin_u}", "nets": sorted(resolved_labels)})

    nets: dict[str, list[str]] = {}
    power_in_nets_by_ref: dict[str, set[str]] = {
        ref_u: set(p_nets) for ref_u, p_nets in unconnected_power_in_nets_by_ref.items()
    }
    for final_net_name, (_, node_items, _) in zip(final_net_names, raw_nets):
        formatted_pins: list[str] = []
        seen_pins: set[str] = set()
        for ref_safe, pin_num_clean, pin_func, pin_type in node_items:
            ref_u = ref_safe.upper()
            if pin_type.strip().lower() == "power_in":
                power_in_nets_by_ref.setdefault(ref_u, set()).add(final_net_name)
            comp = comp_by_ref.get(ref_u, {})
            shared_funcs = {fn for fn, pnums in comp_func_pins.get(ref_u, {}).items() if len(pnums) > 1}
            pin_label = _normalize_pin_label(
                ref=ref_safe,
                comp_type=str(comp.get("type", "")),
                comp_part=str(comp.get("part", "")),
                pin_num=pin_num_clean,
                pin_func=pin_func,
                shared_funcs=shared_funcs,
                ambiguous_phys_pins=ambiguous_phys_by_ref.get(ref_u, set()),
            )
            full_pin = f"{ref_safe}.{pin_label}"
            if full_pin not in seen_pins:
                seen_pins.add(full_pin)
                formatted_pins.append(full_pin)
        if formatted_pins:
            nets[final_net_name] = formatted_pins

    netlist_obj: dict[str, Any] = {
        "source_format": "kicad_net",
        "components": components,
        "nets": nets,
    }
    if explicit_pin_conflicts:
        netlist_obj["pin_net_conflicts"] = explicit_pin_conflicts
    inferred_vcc = _infer_unambiguous_vcc(
        nets=nets,
        comp_by_ref=comp_by_ref,
        power_in_nets_by_ref=power_in_nets_by_ref,
    )
    if inferred_vcc is not None:
        netlist_obj["vcc_v"] = inferred_vcc

    return {
        "valid": True,
        "netlist": netlist_obj,
        "components_count": len(components),
        "nets_count": len(nets),
        "warnings": [_clean_text(w) for w in warnings],
    }


def _extract_sch_symbol_ref(sym_node: list[Any], props: dict[str, str]) -> str:
    """Resolve concrete component Reference from a placed KiCad .kicad_sch `(symbol ...)` node."""
    ref = (props.get("reference") or "").strip()
    if ref and not ref.endswith("?"):
        return ref
    inst_node = _find_child(sym_node, "instances")
    if inst_node is not None:
        for proj_node in _iter_children(inst_node, "project"):
            for path_node in _iter_children(proj_node, "path"):
                inst_ref = (_scalar_arg(_find_child(path_node, "reference")) or "").strip()
                if inst_ref and not inst_ref.endswith("?"):
                    return inst_ref
    return ref


def _extract_sch_symbol_populated(sym_node: list[Any], props: dict[str, str], value: str) -> tuple[bool | None, bool]:
    """Resolve KiCad .kicad_sch `(dnp yes/no)`, `(on_board yes/no)`, and DNP/Populated properties conservatively."""
    votes: list[bool] = []
    dnp_node = _find_child(sym_node, "dnp")
    if dnp_node is not None:
        v = _parse_flag_bool(_scalar_arg(dnp_node), positive_means_populated=False)
        if v is not None:
            votes.append(v)

    on_board_node = _find_child(sym_node, "on_board")
    if on_board_node is not None:
        ob = _parse_flag_bool(_scalar_arg(on_board_node), positive_means_populated=True)
        if ob is False:
            votes.append(False)

    for k in ("dnp", "dni", "do not populate", "not fitted"):
        if k in props and props[k].strip():
            v = _parse_flag_bool(props[k], positive_means_populated=False)
            if v is not None:
                votes.append(v)
    for k in ("populated", "populate", "fitted", "mounted"):
        if k in props and props[k].strip():
            v = _parse_flag_bool(props[k], positive_means_populated=True)
            if v is not None:
                votes.append(v)

    if _DNP_VALUE_RE.search(value.strip()):
        votes.append(False)

    unique_votes = set(votes)
    if len(unique_votes) > 1:
        return None, True
    if len(unique_votes) == 1:
        return next(iter(unique_votes)), False
    return None, False


def parse_kicad_schematic(
    text: str,
    *,
    filename: str = "board.kicad_sch",
    provenance: str | None = None,
) -> dict[str, Any]:
    """Parse placed symbols, power rails, and net labels from a KiCad 6+ `.kicad_sch` file (NO fake wiring)."""
    safe_filename = sanitize_upload_filename(filename, fallback="board.kicad_sch")
    warnings: list[str] = []
    try:
        root = _parse_sexp_iterative(text)
    except KicadParseError as exc:
        return {
            "valid": False,
            "source_format": "kicad_sch",
            "source_name": safe_filename,
            "provenance": provenance,
            "entries": {},
            "designator_count": 0,
            "power_rails": [],
            "net_labels": [],
            "duplicate_conflicts": [],
            "warnings": [f"KiCad 原理圖 {safe_filename} 解析失敗：{exc}"],
        }

    if not _is_tagged(root, "kicad_sch"):
        return {
            "valid": False,
            "source_format": "kicad_sch",
            "source_name": safe_filename,
            "provenance": provenance,
            "entries": {},
            "designator_count": 0,
            "power_rails": [],
            "net_labels": [],
            "duplicate_conflicts": [],
            "warnings": [f"檔案 {safe_filename} 頂層節點不是 KiCad 6+ `(kicad_sch ...)` 原理圖，已標記為 unparsed。"],
        }

    if len(_iter_children(root, "lib_symbols")) > 1:
        return {
            "valid": False,
            "source_format": "kicad_sch",
            "source_name": safe_filename,
            "provenance": provenance,
            "entries": {},
            "designator_count": 0,
            "power_rails": [],
            "net_labels": [],
            "duplicate_conflicts": [],
            "warnings": [f"KiCad 原理圖 {safe_filename} 含重複的 lib_symbols 區段，結構不合法。"],
        }

    entries: dict[str, dict[str, Any]] = {}
    power_rails_set: set[str] = set()
    net_labels_set: set[str] = set()
    duplicate_conflicts: list[str] = []
    raw_symbol_count = 0
    placed_count = 0
    unannotated_refs: list[str] = []

    # Iterate ONLY direct top-level children so `(lib_symbols ...)` templates are NEVER mistaken for placed parts!
    for child in root[1:]:
        if not isinstance(child, list) or not child or not isinstance(child[0], str) or isinstance(child[0], _QuotedStr):
            continue
        tag = child[0].lower()

        if tag in ("label", "global_label", "hierarchical_label"):
            lbl = _scalar_arg(child)
            if lbl and lbl.strip() and len(net_labels_set) < MAX_KICAD_LABELS:
                net_labels_set.add(_clean_text(lbl.strip()))
            continue

        if tag != "symbol":
            continue

        # Bound total raw `(symbol ...)` blocks BEFORE skipping `#PWR`/`#FLG` virtual power symbols
        raw_symbol_count += 1
        if raw_symbol_count > MAX_KICAD_RAW_SYMBOLS:
            return {
                "valid": False,
                "source_format": "kicad_sch",
                "source_name": safe_filename,
                "provenance": provenance,
                "entries": {},
                "designator_count": 0,
                "power_rails": [],
                "net_labels": [],
                "duplicate_conflicts": [],
                "warnings": [f"KiCad 原理圖 {safe_filename} 符號區塊數超過上限（{MAX_KICAD_RAW_SYMBOLS}），已拒絕解析。"],
            }

        # Require real KiCad 6+ placed symbol structure: non-empty `(lib_id "...")` AND placement `(at ...)`!
        lib_id_val = (_scalar_arg(_find_child(child, "lib_id")) or "").strip()
        at_node = _find_child(child, "at")
        if not lib_id_val or at_node is None:
            continue

        props: dict[str, str] = {}
        for pnode in _iter_children(child, "property"):
            if len(pnode) >= 3 and isinstance(pnode[1], str) and isinstance(pnode[2], str):
                props[pnode[1].strip().lower()] = pnode[2].strip()

        ref_raw = _extract_sch_symbol_ref(child, props)
        val_raw = (props.get("value") or "").strip()
        val_clean = _clean_text(val_raw)
        fp_clean = _clean_text((props.get("footprint") or "").strip())
        lcsc_clean = _clean_text(
            (
                props.get("lcsc")
                or props.get("lcsc part")
                or props.get("lcsc part #")
                or props.get("lcsc_part")
                or props.get("supplier part")
                or ""
            ).strip()
        )

        if not ref_raw:
            continue

        # Virtual power/flag symbols (`#PWR01`, `#FLG01`) record power rails without polluting component BOM inventory
        if ref_raw.startswith("#"):
            if val_clean and ref_raw.upper().startswith("#PWR") and len(power_rails_set) < MAX_KICAD_LABELS:
                power_rails_set.add(val_clean)
            continue

        if ref_raw.endswith("?"):
            unannotated_refs.append(_clean_id(ref_raw))
            continue

        placed_count += 1
        if placed_count > MAX_KICAD_COMPONENTS:
            return {
                "valid": False,
                "source_format": "kicad_sch",
                "source_name": safe_filename,
                "provenance": provenance,
                "entries": {},
                "designator_count": 0,
                "power_rails": [],
                "net_labels": [],
                "duplicate_conflicts": [],
                "warnings": [f"KiCad 原理圖 {safe_filename} 放置元件數超過上限（{MAX_KICAD_COMPONENTS}），已拒絕解析。"],
            }

        ref_u = _clean_id(ref_raw).upper()
        pop_val, pop_conflict = _extract_sch_symbol_populated(child, props, val_raw)
        if pop_conflict:
            duplicate_conflicts.append(f"{ref_u} 在 {safe_filename} 同時出現互相矛盾的 DNP 與 Populated 屬性")

        new_entry: dict[str, Any] = {
            "ref": ref_u,
            "value": val_clean,
            "footprint": fp_clean or None,
            "lcsc": lcsc_clean or None,
            "populated": pop_val,
            "resistance_ohm": parse_resistance_ohm(val_raw) if val_raw else None,
            "capacitance_f": parse_capacitance_farad(val_raw) if val_raw else None,
            "source_file": safe_filename,
            "provenance": provenance,
            "has_duplicate_conflict": bool(pop_conflict),
        }

        if ref_u in entries:
            prev = entries[ref_u]
            val_disagrees = not _electrical_values_agree(ref_u, prev["value"], val_clean)
            pop_disagrees = (
                prev["populated"] is not None
                and pop_val is not None
                and prev["populated"] != pop_val
            )
            if val_disagrees or pop_disagrees or pop_conflict:
                prev["has_duplicate_conflict"] = True
                duplicate_conflicts.append(
                    f"{ref_u} 在 {safe_filename} 出現重複且矛盾的元件定義（'{prev['value']}' vs '{val_clean}'）"
                )
            else:
                if not prev["value"] and val_clean:
                    prev["value"] = val_clean
                    prev["resistance_ohm"] = new_entry["resistance_ohm"]
                    prev["capacitance_f"] = new_entry["capacitance_f"]
                if not prev["footprint"] and fp_clean:
                    prev["footprint"] = fp_clean
                if not prev["lcsc"] and lcsc_clean:
                    prev["lcsc"] = lcsc_clean
                if prev["populated"] is None and pop_val is not None:
                    prev["populated"] = pop_val
        else:
            entries[ref_u] = new_entry

    if unannotated_refs:
        warnings.append(
            f"KiCad 原理圖 {safe_filename} 含 {len(unannotated_refs)} 個未編號元件（如 {', '.join(unannotated_refs[:3])}），已略過並建議先於 KiCad 執行 Annotate Schematic。"
        )

    if not entries:
        return {
            "valid": False,
            "source_format": "kicad_sch",
            "source_name": safe_filename,
            "provenance": provenance,
            "entries": {},
            "designator_count": 0,
            "power_rails": sorted(power_rails_set),
            "net_labels": sorted(net_labels_set),
            "duplicate_conflicts": [],
            "warnings": [_clean_text(w) for w in warnings] + [f"KiCad 原理圖 {safe_filename} 未包含任何有效已編號放置元件，已標記為 unparsed。"],
        }

    if duplicate_conflicts:
        warnings.append(f"KiCad 原理圖 {safe_filename} 偵測到重複／矛盾元件定義（{'; '.join(duplicate_conflicts[:3])}）。")

    return {
        "valid": True,
        "source_format": "kicad_sch",
        "source_name": safe_filename,
        "provenance": provenance,
        "entries": entries,
        "designator_count": len(entries),
        "power_rails": sorted(power_rails_set),
        "net_labels": sorted(net_labels_set),
        "duplicate_conflicts": [_clean_text(c) for c in duplicate_conflicts],
        "warnings": [_clean_text(w) for w in warnings],
    }


def _hydrate_canonical_sch_json(raw_json: str, *, filename: str, provenance: str | None) -> dict[str, Any] | None:
    """Reload a pre-parsed redacted canonical KiCad schematic JSON stored by /evidence."""
    try:
        obj = json.loads(raw_json.lstrip("\ufeff"))
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict) or obj.get("source_format") != "kicad_sch":
        return None
    raw_entries = obj.get("entries")
    if not isinstance(raw_entries, dict) or not raw_entries:
        return None
    clean_entries: dict[str, dict[str, Any]] = {}
    for ref_u, item in raw_entries.items():
        if not isinstance(ref_u, str) or not isinstance(item, dict):
            continue
        val_str = str(item.get("value", "")).strip()
        pop = item.get("populated")
        clean_entries[ref_u.upper()] = {
            "ref": ref_u.upper(),
            "value": val_str,
            "footprint": str(item["footprint"]) if item.get("footprint") else None,
            "lcsc": str(item["lcsc"]) if item.get("lcsc") else None,
            "populated": pop if isinstance(pop, bool) else None,
            "resistance_ohm": parse_resistance_ohm(val_str) if val_str else None,
            "capacitance_f": parse_capacitance_farad(val_str) if val_str else None,
            "source_file": str(item.get("source_file") or filename),
            "provenance": provenance or item.get("provenance"),
            "has_duplicate_conflict": bool(item.get("has_duplicate_conflict")),
        }
    if not clean_entries:
        return None
    return {
        "valid": True,
        "source_format": "kicad_sch",
        "source_name": filename,
        "provenance": provenance,
        "entries": clean_entries,
        "designator_count": len(clean_entries),
        "power_rails": [str(x) for x in (obj.get("power_rails") or []) if isinstance(x, str)][:MAX_KICAD_LABELS],
        "net_labels": [str(x) for x in (obj.get("net_labels") or []) if isinstance(x, str)][:MAX_KICAD_LABELS],
        "duplicate_conflicts": [str(x) for x in (obj.get("duplicate_conflicts") or []) if isinstance(x, str)],
        "warnings": [str(x) for x in (obj.get("warnings") or []) if isinstance(x, str)],
    }


def extract_parsed_kicad_schematics(hardware_files: list[HardwareFilePayload]) -> dict[str, Any]:
    """Single-source-of-truth KiCad .kicad_sch inventory extraction across hardware_files (NEVER sets has_netlist)."""
    merged_entries: dict[str, dict[str, Any]] = {}
    source_names: list[str] = []
    power_rails: set[str] = set()
    net_labels: set[str] = set()
    duplicate_conflicts: list[str] = []
    warnings: list[str] = []
    processed = 0

    for hf in hardware_files:
        if hf.parse_status in ("unsupported", "unparsed"):
            continue
        name_l = hf.name.strip().lower()
        kind_l = str(hf.kind or "").strip().lower()
        content = hf.content or ""
        is_sch = kind_l == "kicad_sch" or name_l.endswith(".kicad_sch") or looks_like_kicad_schematic(content)
        if not is_sch or not content.strip():
            continue
        if processed >= MAX_KICAD_SCH_FILES:
            warnings.append(f"KiCad 原理圖檔案數量超過上限（{MAX_KICAD_SCH_FILES} 份），已略過額外檔案：{hf.name}。")
            continue
        processed += 1

        parsed = _hydrate_canonical_sch_json(content, filename=hf.name, provenance=hf.provenance)
        if parsed is None:
            parsed = parse_kicad_schematic(content, filename=hf.name, provenance=hf.provenance)
        warnings.extend(parsed.get("warnings", []))
        if not parsed.get("valid"):
            continue

        source_names.append(hf.name)
        power_rails.update(parsed.get("power_rails", []))
        net_labels.update(parsed.get("net_labels", []))
        duplicate_conflicts.extend(parsed.get("duplicate_conflicts", []))

        for ref_u, entry in parsed["entries"].items():
            if ref_u in merged_entries:
                prev = merged_entries[ref_u]
                val_disagrees = not _electrical_values_agree(ref_u, prev["value"], entry["value"])
                pop_disagrees = (
                    prev["populated"] is not None
                    and entry["populated"] is not None
                    and prev["populated"] != entry["populated"]
                )
                if val_disagrees or pop_disagrees or entry.get("has_duplicate_conflict"):
                    prev["has_duplicate_conflict"] = True
                    duplicate_conflicts.append(
                        f"{ref_u} 在多份 KiCad 原理圖間互相矛盾（{prev['source_file']} vs {entry['source_file']}）"
                    )
                else:
                    if not prev["value"] and entry["value"]:
                        prev["value"] = entry["value"]
                        prev["resistance_ohm"] = entry["resistance_ohm"]
                        prev["capacitance_f"] = entry["capacitance_f"]
                        prev["source_file"] = entry["source_file"]
                    if not prev["footprint"] and entry["footprint"]:
                        prev["footprint"] = entry["footprint"]
                    if not prev["lcsc"] and entry["lcsc"]:
                        prev["lcsc"] = entry["lcsc"]
                    if prev["populated"] is None and entry["populated"] is not None:
                        prev["populated"] = entry["populated"]
            else:
                merged_entries[ref_u] = dict(entry)

    return {
        "has_kicad_sch": bool(source_names and merged_entries),
        "source_names": source_names,
        "entries": merged_entries,
        "component_count": len(merged_entries),
        "power_rails": sorted(power_rails)[:MAX_KICAD_LABELS],
        "net_labels": sorted(net_labels)[:MAX_KICAD_LABELS],
        "duplicate_conflicts": list(dict.fromkeys(duplicate_conflicts)),
        "warnings": list(dict.fromkeys(warnings)),
    }
