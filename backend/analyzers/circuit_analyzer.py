"""[B10] Deterministic Hardware Netlist & EDA Topology Analyzer.

- ID: B10 | Job: Parse netlist.json (Zone A I2C pull-up/SDO/Cb, Zone B pinmap, Zone C CAN 120Ω, Zone D MOSFET)
- Depends on: B04 (schemas), B07 (units)
- Test: pytest tests/test_i2c_pipeline.py -v
"""

from __future__ import annotations

import json
import re
from typing import Any

from analyzers.jlc_bom import evaluate_bom_against_netlist, extract_parsed_bom
from analyzers.kicad_parser import (
    _is_ground_net,
    _safe_rail_voltage_float,
    extract_parsed_kicad_schematics,
    is_power_domain_net_name,
    looks_like_kicad_netlist,
    parse_kicad_netlist,
    rail_voltage_from_net_name,
    voltages_conflict,
)
from analyzers.units import parse_7bit_i2c_addr, parse_capacitance_farad, parse_resistance_ohm
from context.schemas import HardwareFilePayload
from engineering.physics import calc_i2c_sink_current_ma

_GPIO_RE = re.compile(r"GPIO(\d{1,2})\b", re.IGNORECASE)
_PWR_NETS = frozenset(
    {
        "3V3", "+3V3", "3.3V", "+3.3V", "VDD", "VCC", "VDDIO", "VCC_3V3", "VDD_3V3", "VDD3V3",
        "5V", "+5V", "5.0V", "+5.0V", "5V0", "+5V0", "VCC_5V", "VDD_5V", "VBUS", "USB_5V",
        "1V8", "+1V8", "1.8V", "+1.8V", "VCC_1V8", "VDD_1V8",
        "4V2", "+4V2", "VBAT_4V2", "9V", "+9V",
        "12V", "+12V", "VCC_12V", "VDD_12V", "24V", "+24V", "VCC_24V", "VDD_24V",
    }
)
_NON_POWER_BUS_NETS = frozenset({"SDA", "SCL", "CANH", "CANL"})


def _is_bus_signal_net(net_exact: str) -> bool:
    """Return True for flat OR hierarchical I2C/CAN bus signal nets (`SDA`, `/Remote/SDA`, `SCL`, `/Remote/SCL`, etc.)."""
    s = net_exact.strip()
    if not s:
        return False
    leaf_u = s.rsplit("/", 1)[-1].strip().upper()
    return leaf_u in _NON_POWER_BUS_NETS


def _is_power_rail_net(net_exact: str) -> bool:
    """Return True ONLY for genuinely named supply rails (never I2C/CAN flat/hierarchical bus signals, ground, or arbitrary `net_voltages` signals)."""
    if _is_bus_signal_net(net_exact) or _is_ground_net(net_exact):
        return False
    s = net_exact.strip()
    net_u = s.upper()
    if net_u in _PWR_NETS:
        return True
    if s.startswith("/"):
        leaf_u = s.rsplit("/", 1)[-1].strip().upper()
        if leaf_u in _PWR_NETS:
            return True
    v = rail_voltage_from_net_name(net_exact, None, strict_power_prefix=True)
    return v is not None and v != 0.0
# Normalize Unicode hyphens/dashes (e.g. U+2011 non-breaking hyphen in `open‑drain`) before open-phrase matching
_UNICODE_DASH_RE = re.compile(r"[\u2010-\u2015\u2212\uFE58\uFE63\uFF0D]")
# Split composite clauses on half-width & full-width delimiters while keeping `label=value` intact so `SDO=1` is never mistaken for `1 ohm`!
_QA_CLAUSE_SPLIT_RE = re.compile(
    r"[;,()\[\]{}|/\uFF0F\uFF1B\uFF0C\u3001\uFF08\uFF09\u3010\u3011\uFF3B\uFF3D\uFF5B\uFF5D\uFF5C\u3002]+"
)
_QA_PHRASE_SPLIT_RE = re.compile(
    r"[;,=()\[\]{}|/\uFF0F\uFF1B\uFF0C\u3001\uFF08\uFF09\u3010\u3011\uFF3B\uFF3D\uFF5B\uFF5D\uFF5C\u3002\uFF1D:\uFF1A]+"
)
_QA_KV_SEP_RE = re.compile(r"[=\uFF1D:\uFF1A]")
# Split newline-separated `label=value` / `label: value` fields while preserving intra-value newlines like `4.7\nkΩ`!
_QA_NL_KV_BOUNDARY_RE = re.compile(r"\r?\n(?=[ \t]*[^\r\n=\uFF1D:\uFF1A]+[=\uFF1D:\uFF1A])")
_QA_VALUE_UNIT_RE = re.compile(r"\A(?:[pnuµμmkKMG]?(?:ohms?|ohm|Ω|ω|f|hz|v|a|w)|[kKMG])\Z", re.IGNORECASE)
_QA_VALUE_SI_PREFIX_RE = re.compile(r"\A[pnuµμmkKMG]\Z")
_QA_VALUE_BASE_UNIT_RE = re.compile(r"\A(?:ohms?|ohm|Ω|ω|f|hz|v|a|w)\Z", re.IGNORECASE)
_QA_DESIGNATOR_ONLY_RE = re.compile(r"\A[RrCcUuQqDdLlJjMm]\d{1,2}\Z")
_QA_PULLUP_KEY_RE = re.compile(
    r"(?:^|_)(?:pu|rp|rpu|r\d+|r|res|resistor|pullup|pull_up|r_?pullup|ohm|resistance)(?:$|_)|pull.?up|上拉|電阻|电阻",
    re.IGNORECASE,
)
_QA_COMPOSITE_SDO_KEY_RE = re.compile(r"sdo", re.IGNORECASE)
_QA_NON_RESISTANCE_KEY_RE = re.compile(r"(?:cap|c_bus|baud|addr|sdo|vcc|vdd|volt|pin|gpio|freq|clk|clock)", re.IGNORECASE)
_QA_SDO_GND_RE = re.compile(r"\bsdo\s*[=\uFF1D:\uFF1A]\s*(?:gnd|vss)\b", re.IGNORECASE)
_QA_SDO_VDD_RE = re.compile(r"\bsdo\s*[=\uFF1D:\uFF1A]\s*(?:vdd|3v3|vcc)\b", re.IGNORECASE)
_QA_BARE_NUMBER_RE = re.compile(r"\A[+-]?\d+(?:\.\d+)?\Z")
# Exclude I2C electrical pin-mode phrases (`open-drain`, `open-collector`, etc.) before checking explicit OPEN pull-up state
_QA_NON_PULLUP_OPEN_PHRASE_RE = re.compile(
    r"\bopen[\s-]+(?:drain|collector|source|loop)\b",
    re.IGNORECASE,
)
_QA_EXPLICIT_OPEN_PULLUP_RE = re.compile(
    r"(?:未接外部上拉|無外部上拉|無上拉|沒接上拉|未安裝上拉|上拉未裝|\bopen\b)",
    re.IGNORECASE,
)


def _split_between_kv_seps(mid: str) -> tuple[str, str]:
    """Split text between two `=`/`:` separators (`<val_k> <key_{k+1}>`) so multi-word follow-on labels
    like `SDO=GND pull up = R47` or `CAP=470 pF pull up = M1` preserve the full `pull up` key."""
    toks = mid.split()
    if len(toks) <= 1:
        return "", mid.strip()
    val_len = 1
    if (
        len(toks) >= 4
        and _QA_BARE_NUMBER_RE.fullmatch(toks[0])
        and _QA_VALUE_SI_PREFIX_RE.fullmatch(toks[1])
        and _QA_VALUE_BASE_UNIT_RE.fullmatch(toks[2])
    ):
        val_len = 3
    elif len(toks) >= 3 and _QA_BARE_NUMBER_RE.fullmatch(toks[0]) and _QA_VALUE_UNIT_RE.fullmatch(toks[1]):
        val_len = 2
    return " ".join(toks[:val_len]), " ".join(toks[val_len:])


def _split_qa_clauses(val_str: str) -> list[str]:
    """Split a composite QA answer into `label=value` / standalone clauses across half-width & full-width
    delimiters (`;`, `；`, `,`, `，`, `、`, `/`, `／`, brackets, `|`, `。`), newline-delimited `label=value`
    fields, and same-line multi-KV fields (including multi-word labels like `SDO=GND pull up = R47`) —
    while strictly preserving intra-value newlines (`4.7\\nkΩ`)."""
    clauses: list[str] = []
    for coarse in _QA_CLAUSE_SPLIT_RE.split(val_str):
        if not coarse.strip():
            continue
        for nl_seg in _QA_NL_KV_BOUNDARY_RE.split(coarse):
            seg = nl_seg.strip()
            if not seg:
                continue
            parts = _QA_KV_SEP_RE.split(seg)
            if len(parts) <= 2:
                clauses.append(seg)
                continue
            cur_key = parts[0].strip()
            for mid in parts[1:-1]:
                val_part, next_key = _split_between_kv_seps(mid)
                if cur_key or val_part:
                    clauses.append(f"{cur_key}={val_part}" if cur_key else val_part)
                cur_key = next_key
            last_val = parts[-1].strip()
            if cur_key or last_val:
                clauses.append(f"{cur_key}={last_val}" if cur_key else last_val)
    return clauses


def _extract_qa_resistance_ohm(qa_answers: dict[str, str]) -> float | None:
    """Extract first valid positive pull-up resistance per QA entry using `units.parse_resistance_ohm` directly:
    - Dedicated pull-up keys (e.g. `pu`, `pullup`, `resistor`) pass the whole trimmed answer directly to
      `parse_resistance_ohm` first (catching BS1852 values like `M1`, `R47` and bare numbers like `1000000000`).
    - Composite answers (e.g. `q_sdo_pullup: "SDO=GND； pullup=4.7k"` or `"SDO=1; SDA OPEN; SCL OPEN"`) split
      across half/full-width delimiters and newline `label=value` boundaries so non-resistance fields like `SDO=1`
      are NEVER mistaken for `1 Ω`, while explicit pull-up clauses (`pullup=4.7\\nkΩ`, `pullup=R47`) parse cleanly."""
    for qa_k, qa_v in qa_answers.items():
        val_str = str(qa_v)
        stripped_val = val_str.strip()
        if not stripped_val:
            continue
        key_str = str(qa_k)
        is_pu_key = bool(_QA_PULLUP_KEY_RE.search(key_str))
        is_dedicated_pu_key = is_pu_key and not bool(_QA_COMPOSITE_SDO_KEY_RE.search(key_str))
        is_non_res_key = bool(_QA_NON_RESISTANCE_KEY_RE.search(key_str)) and not is_pu_key

        # Dedicated pull-up field: pass whole answer directly to shared `parse_resistance_ohm` first!
        if is_dedicated_pu_key:
            whole_parsed = parse_resistance_ohm(stripped_val)
            if whole_parsed is not None and whole_parsed > 0:
                return whole_parsed

        pending_clauses = _split_qa_clauses(val_str)
        c_idx = 0
        while c_idx < len(pending_clauses):
            clause = pending_clauses[c_idx].strip()
            c_idx += 1
            if not clause:
                continue
            clause_is_pu = is_dedicated_pu_key
            m_kv = _QA_KV_SEP_RE.search(clause)
            if m_kv:
                lhs_s = clause[: m_kv.start()].strip()
                rhs_s = clause[m_kv.end() :].strip()
                lhs_is_pu = bool(_QA_PULLUP_KEY_RE.search(lhs_s))
                lhs_is_non_res = bool(_QA_NON_RESISTANCE_KEY_RE.search(lhs_s)) and not lhs_is_pu
                if lhs_is_non_res:
                    # Never parse `SDO=1`, `ADDR=0x76`, `CAP=470pF`, `VCC=3.3` as pull-up resistance!
                    # If a subsequent newline carries an unlabeled value (e.g. `SDO=GND\n4.7\nkΩ`), keep scanning it!
                    if "\n" in rhs_s:
                        after_nl = rhs_s.split("\n", 1)[1].strip()
                        if after_nl:
                            pending_clauses.insert(c_idx, after_nl)
                    continue
                if lhs_is_pu:
                    clause_is_pu = True
                    direct_rhs = parse_resistance_ohm(rhs_s)
                    if direct_rhs is None:
                        direct_rhs = parse_resistance_ohm(rhs_s.strip(".:!?\"'"))
                    if direct_rhs is not None and direct_rhs > 0:
                        return direct_rhs
                clause = rhs_s

            words = [w.strip(".:!?\"'") for w in clause.split() if w.strip(".:!?\"'")]
            n = len(words)
            i = 0
            while i < n:
                w = words[i]
                # 3-word `<num> <SI-prefix> <ohm|Ω>` (e.g. `47 k Ω`, `1\nG Ω`, `-47 k Ω`)
                if i + 2 < n:
                    w1, w2 = words[i + 1], words[i + 2]
                    if re.fullmatch(r"[pnuµμmkKMG]", w1) and re.fullmatch(r"(?:ohms?|ohm|Ω|ω)", w2, re.IGNORECASE):
                        parsed = parse_resistance_ohm(f"{w} {w1} {w2}")
                        if parsed is not None and parsed > 0:
                            return parsed
                        i += 3
                        continue
                # 2-word `<value> <unit>` (e.g. `47 kΩ`, `1 GΩ`, `-47 kΩ`, `M047 Ω`)
                if i + 1 < n:
                    nxt = words[i + 1]
                    if re.fullmatch(r"[pnuµμmkKMG]?(?:ohms?|ohm|Ω|ω)", nxt, re.IGNORECASE):
                        parsed = parse_resistance_ohm(f"{w} {nxt}")
                        if parsed is not None and parsed > 0:
                            return parsed
                        i += 2
                        continue
                    if re.fullmatch(r"[kKMG]", nxt) and not (
                        i + 2 < n and re.fullmatch(r"(?:hz|bps|bit|v|a|w|f|s|db)", words[i + 2], re.IGNORECASE)
                    ):
                        parsed = parse_resistance_ohm(f"{w} {nxt}")
                        if parsed is not None and parsed > 0:
                            return parsed
                        i += 2
                        continue
                # 1-word candidate
                if any(ch.isalpha() or ch in "Ωωµμ" for ch in w):
                    skip_designator = (not clause_is_pu) and bool(_QA_DESIGNATOR_ONLY_RE.fullmatch(w))
                    if not skip_designator and not re.fullmatch(r"[+-]?\d+(?:\.\d+)?m", w):
                        parsed = parse_resistance_ohm(w)
                        if parsed is not None and parsed > 0:
                            return parsed
                elif (clause_is_pu or (not is_non_res_key and not is_pu_key and n == 1)) and _QA_BARE_NUMBER_RE.fullmatch(w):
                    parsed = parse_resistance_ohm(w)
                    if parsed is not None and parsed > 0:
                        return parsed
                i += 1
    return None


def _extract_qa_capacitance_farad(qa_answers: dict[str, str]) -> float | None:
    """Extract first valid bus capacitance per QA entry using `units.parse_capacitance_farad` directly
    (preserves intra-answer newlines like `470 P\\nF`, tries 3-word / 2-word / 1-word forms)."""
    for qa_v in qa_answers.values():
        val_str = str(qa_v)
        if not val_str.strip():
            continue
        for phrase in _QA_PHRASE_SPLIT_RE.split(val_str):
            words = [w.strip(".:!?\"'") for w in phrase.split() if w.strip(".:!?\"'")]
            n = len(words)
            i = 0
            while i < n:
                w = words[i]
                # 3-word `<num> <SI-prefix> F` (e.g. `470 P F`, `470 P\nF`, `0.47 N F`)
                if i + 2 < n:
                    w1, w2 = words[i + 1], words[i + 2]
                    if re.fullmatch(r"[pnuµμmkKMG]", w1, re.IGNORECASE) and re.fullmatch(r"f", w2, re.IGNORECASE):
                        parsed = parse_capacitance_farad(f"{w} {w1} {w2}")
                        if parsed is not None and parsed > 0:
                            return parsed
                        i += 3
                        continue
                # 2-word `<num> <unit>` (e.g. `470 PF`, `0.00000000047 F`)
                if i + 1 < n:
                    nxt = words[i + 1]
                    if re.fullmatch(r"[pnuµμmkKMG]?f", nxt, re.IGNORECASE):
                        parsed = parse_capacitance_farad(f"{w} {nxt}")
                        if parsed is not None and parsed > 0:
                            return parsed
                        i += 2
                        continue
                if any(ch.isalpha() or ch in "µμ" for ch in w):
                    parsed = parse_capacitance_farad(w)
                    if parsed is not None and parsed > 0:
                        return parsed
                i += 1
    return None


def has_netlist_topology(obj: Any) -> bool:
    """Require at least one valid component (dict with non-empty ref) or one valid net connection."""
    if not isinstance(obj, dict):
        return False
    comps = obj.get("components")
    if isinstance(comps, list) and any(
        isinstance(c, dict) and isinstance(c.get("ref"), str) and bool(c["ref"].strip())
        for c in comps
    ):
        return True
    nets = obj.get("nets")
    if isinstance(nets, dict) and any(
        isinstance(net_name, str)
        and bool(net_name.strip())
        and isinstance(pins, list)
        and any(isinstance(p, str) and bool(p.strip()) for p in pins)
        for net_name, pins in nets.items()
    ):
        return True
    return False


def has_valid_netlist_value(raw: dict[str, Any] | str | None) -> bool:
    """Shared topology validator for dict or JSON-string netlist_json across /evidence and /analyze."""
    if isinstance(raw, dict):
        return has_netlist_topology(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw.lstrip("\ufeff"))
        except json.JSONDecodeError:
            return False
        return has_netlist_topology(parsed)
    return False


def is_parsed_netlist_entry(item: dict[str, Any] | HardwareFilePayload) -> bool:
    """Single-source predicate identifying a validated netlist entry (netlist.json or KiCad .net)."""
    if isinstance(item, HardwareFilePayload):
        status = item.parse_status
        kind = item.kind
        name = item.name
    else:
        status = item.get("parse_status")
        kind = item.get("kind", "")
        name = item.get("name", "")
    if status != "parsed":
        return False
    kind_l = str(kind or "").strip().lower()
    name_l = str(name or "").strip().lower()
    if kind_l in ("bom", "kicad_sch"):
        return False
    return kind_l == "netlist" or name_l.endswith((".json", ".net"))


def normalize_hardware_files(
    hardware_files: list[dict[str, Any] | HardwareFilePayload],
) -> list[HardwareFilePayload]:
    """Single-source-of-truth hardware_files normalization matching pipeline.py (preserves order & Pydantic defaults)."""
    out: list[HardwareFilePayload] = []
    for hf in hardware_files:
        if isinstance(hf, HardwareFilePayload):
            out.append(hf)
        elif isinstance(hf, dict):
            out.append(HardwareFilePayload.model_validate(hf))
    return out


def has_valid_hardware_netlist(hardware_files: list[dict[str, Any] | HardwareFilePayload]) -> bool:
    """Shared Layer 2 validator calling the exact same normalization & extract_parsed_netlist as /analyze."""
    nl, _, _ = extract_parsed_netlist(normalize_hardware_files(hardware_files), None)
    return nl is not None


def filter_valid_manual_measurements(manual_measurements: list[Any] | None) -> list[dict[str, Any]]:
    """Keep only substantive manual measurements carrying a non-empty measured value (rejects empty `{}`)."""
    out: list[dict[str, Any]] = []
    if not manual_measurements:
        return out
    for item in manual_measurements:
        dumped: dict[str, Any] | None = None
        if isinstance(item, dict):
            dumped = item
        elif hasattr(item, "model_dump"):
            dumped = item.model_dump()
        if dumped is not None:
            raw_val = dumped.get("value")
            if raw_val is not None and str(raw_val).strip():
                out.append(dumped)
    return out


def has_layer2_evidence(
    *,
    hardware_files: list[dict[str, Any] | HardwareFilePayload],
    netlist_json: dict[str, Any] | str | None = None,
    qa_answers: dict[str, str] | None = None,
    manual_measurements: list[dict[str, Any]] | None = None,
) -> bool:
    """Single source of truth for Layer 2 evidence shared across /evidence, Zone A, Zone B/C/D, and generic."""
    has_qa = bool(qa_answers and any(str(v).strip() for v in qa_answers.values()))
    has_mm = bool(filter_valid_manual_measurements(manual_measurements))
    if has_qa or has_mm:
        return True
    hw_models = normalize_hardware_files(hardware_files)
    nl, _, _ = extract_parsed_netlist(hw_models, netlist_json)
    if nl is not None:
        return True
    bom = extract_parsed_bom(hw_models)
    if bom["has_bom"]:
        return True
    sch = extract_parsed_kicad_schematics(hw_models)
    return bool(sch["has_kicad_sch"])


def extract_parsed_netlist(
    hardware_files: list[HardwareFilePayload],
    netlist_json: dict[str, Any] | str | None,
) -> tuple[dict[str, Any] | None, str | None, list[str]]:
    """Single-source-of-truth netlist extraction (JSON netlist + KiCad .net) shared by circuit_analyzer and circuit_graph."""
    warnings: list[str] = []
    if isinstance(netlist_json, dict) and netlist_json:
        if has_netlist_topology(netlist_json):
            return netlist_json, "netlist.json", warnings
        warnings.append("提供的 netlist_json 未包含有效 components 或 nets 拓撲，已忽略不完整網表。")
    if isinstance(netlist_json, str) and netlist_json.strip():
        try:
            parsed = json.loads(netlist_json.lstrip("\ufeff"))
            if has_netlist_topology(parsed):
                return parsed, "netlist.json", warnings
            warnings.append("提供的 netlist_json 未包含有效 components 或 nets 拓撲。")
        except json.JSONDecodeError:
            warnings.append("提供的 netlist_json 格式無法解析為 JSON 物件。")

    # Iterate from newest to oldest ONCE so the latest validated netlist in hardware_files always wins
    for hf in reversed(hardware_files):
        if hf.parse_status in ("unsupported", "unparsed"):
            continue
        name_l = hf.name.strip().lower()
        kind_l = str(hf.kind or "").strip().lower()
        if kind_l in ("bom", "kicad_sch"):
            continue
        is_nl_candidate = is_parsed_netlist_entry(hf) or (
            hf.parse_status is None and (kind_l == "netlist" or name_l.endswith((".json", ".net")))
        )
        if is_nl_candidate and hf.content and hf.content.strip():
            raw_content = hf.content.lstrip("\ufeff")
            if looks_like_kicad_netlist(raw_content):
                kicad_res = parse_kicad_netlist(raw_content, filename=hf.name)
                warnings.extend(kicad_res.get("warnings", []))
                if kicad_res.get("valid") and has_netlist_topology(kicad_res.get("netlist")):
                    return kicad_res["netlist"], hf.name, warnings
                continue
            try:
                parsed = json.loads(raw_content)
                if has_netlist_topology(parsed):
                    return parsed, hf.name, warnings
                warnings.append(f"硬體檔 {hf.name} 未包含有效 components 或 nets 拓撲。")
            except json.JSONDecodeError:
                if name_l.endswith(".net"):
                    warnings.append(f"KiCad 網表 {hf.name} 語法無法解析，已略過網表解析。")
                else:
                    warnings.append(f"硬體檔 {hf.name} 不是有效 JSON，已略過結構化網表解析。")
    return None, None, warnings


def analyze_circuit(
    *,
    hardware_files: list[HardwareFilePayload],
    netlist_json: dict[str, Any] | str | None = None,
    qa_answers: dict[str, str] | None = None,
    parsed_netlist: tuple[dict[str, Any] | None, str | None, list[str]] | None = None,
) -> dict[str, Any]:
    """Extract deterministic electrical topology from netlist.json and user QA answers."""
    if parsed_netlist is not None:
        netlist, source_name, warnings = parsed_netlist[0], parsed_netlist[1], list(parsed_netlist[2])
    else:
        netlist, source_name, warnings = extract_parsed_netlist(hardware_files, netlist_json)
    qa = qa_answers or {}
    qa_raw_blob = " ".join(str(v) for v in qa.values())
    qa_blob = qa_raw_blob.lower()

    result: dict[str, Any] = {
        "has_netlist": netlist is not None,
        "has_bom": False,
        "bom_source_names": [],
        "bom_designator_count": 0,
        "bom_enrichment": {},
        "has_bom_netlist_conflict": False,
        "bom_netlist_conflicts": [],
        "has_kicad_sch": False,
        "kicad_sch_source_names": [],
        "kicad_sch_component_count": 0,
        "kicad_sch_net_labels": [],
        "kicad_sch_power_rails": [],
        "kicad_sch_enrichment": {},
        "has_kicad_sch_netlist_conflict": False,
        "kicad_sch_netlist_conflicts": [],
        "has_qa_netlist_conflict": False,
        "qa_netlist_conflicts": [],
        "has_esp32_gpio_overvoltage": False,
        "has_i2c_pullup_topology": False,
        "has_sda_pullup_net": False,
        "has_scl_pullup_net": False,
        "sda_pullup_complete": False,
        "scl_pullup_complete": False,
        "has_pin_net_conflict": False,
        "pin_net_conflicts": [],
        "has_pullup_rail_voltage_conflict": False,
        "pullup_rail_voltage_conflicts": [],
        "sda_pullup_rail_voltages": [],
        "scl_pullup_rail_voltages": [],
        "has_can_topology": False,
        "source_name": source_name or "user_qa",
        "vcc_v": 3.3,
        "vcc_explicit": False,
        "sensor_expected_i2c_addr": None,
        "sdo_connection": None,
        "sdo_source": None,
        "pullup_ohm": None,
        "pullup_populated": None,
        "pullup_source": None,
        "pullup_ref": None,
        "pullup_sink_ma": None,
        "pullup_sink_ma_exact": None,
        "sda_pullup_ohms": [],
        "scl_pullup_ohms": [],
        "bus_cap_f": None,
        "bus_cap_source": None,
        "can_terminations_ohm": [],
        "mosfet_part": None,
        "wired_output_gpios": [],
        "components_count": 0,
        "nets_count": 0,
        "warnings": warnings,
    }

    components_for_bom: list[dict[str, Any]] = []
    all_pullup_refs: set[str] = set()
    if netlist is not None:
        vcc = netlist.get("vcc_v")
        if isinstance(vcc, (int, float)) and not isinstance(vcc, bool) and 0 < vcc <= 48:
            result["vcc_v"] = float(vcc)
            result["vcc_explicit"] = True

        components = netlist.get("components") if isinstance(netlist.get("components"), list) else []
        components_for_bom = components
        nets = netlist.get("nets") if isinstance(netlist.get("nets"), dict) else {}
        net_voltages = netlist.get("net_voltages") if isinstance(netlist.get("net_voltages"), dict) else {}
        result["components_count"] = len(components)
        result["nets_count"] = len(nets)

        # Build full physical pin -> net lookup & detect one-pin-on-multiple-nets contradictions using EXACT net identities
        # (so case-distinct nets like `SDA` vs `sda` NEVER silently collapse and hide a pin conflict!)
        comp_nets: dict[str, set[str]] = {}
        comp_exact_nets: dict[str, set[str]] = {}
        comp_pin_nets: dict[str, dict[str, set[str]]] = {}
        comp_pin_exact_nets: dict[str, dict[str, set[str]]] = {}
        comp_has_pinless: set[str] = set()
        pin_to_nets: dict[str, set[str]] = {}
        upper_nets: set[str] = set()
        for net_name, pins in nets.items():
            if not isinstance(net_name, str) or not net_name.strip() or not isinstance(pins, list):
                continue
            net_raw = net_name
            net_upper = net_raw.strip().upper()
            upper_nets.add(net_upper)
            for pin in pins:
                if not isinstance(pin, str) or not pin.strip():
                    continue
                pin_str = pin.strip()
                if "." in pin_str:
                    ref_raw, pin_raw = pin_str.split(".", 1)
                    ref_u = ref_raw.strip().upper()
                    pin_u = pin_raw.strip().upper()
                else:
                    ref_u = pin_str.upper()
                    pin_u = ""
                if not ref_u:
                    continue
                comp_nets.setdefault(ref_u, set()).add(net_upper)
                comp_exact_nets.setdefault(ref_u, set()).add(net_raw)
                if pin_u:
                    full_pin_key = f"{ref_u}.{pin_u}"
                    pin_to_nets.setdefault(full_pin_key, set()).add(net_raw)
                    comp_pin_nets.setdefault(ref_u, {}).setdefault(pin_u, set()).add(net_upper)
                    comp_pin_exact_nets.setdefault(ref_u, {}).setdefault(pin_u, set()).add(net_raw)
                else:
                    comp_has_pinless.add(ref_u)
                    pin_to_nets.setdefault(ref_u, set()).add(net_raw)
                # Detect SDO tied to GND or 3V3/VDD
                if pin_u == "SDO":
                    if net_upper in ("GND", "VSS"):
                        result["sdo_connection"] = "GND"
                        result["sdo_source"] = "netlist"
                        result["sensor_expected_i2c_addr"] = "0x76"
                    elif net_upper in _PWR_NETS:
                        result["sdo_connection"] = "VDD"
                        result["sdo_source"] = "netlist"
                        result["sensor_expected_i2c_addr"] = "0x77"
                # Detect Zone B GPIO wiring on output / LED / load nets
                if net_upper in ("PIN_SIG", "LED", "LED_OUT", "LOAD", "PWM_OUT", "MOS_G"):
                    gm = _GPIO_RE.search(pin_str)
                    if gm:
                        result["wired_output_gpios"].append({"net": net_name, "gpio": int(gm.group(1)), "pin": pin_str})

        conflict_by_pin: dict[str, set[str]] = {
            pkey: set(p_nets)
            for pkey, p_nets in pin_to_nets.items()
            if len(p_nets) > 1
        }
        # Merge explicit physical pin-net conflicts recorded by KiCad .net parser (catches same physical pin across distinct raw nets!)
        raw_explicit_conflicts = netlist.get("pin_net_conflicts")
        if isinstance(raw_explicit_conflicts, list):
            for item in raw_explicit_conflicts:
                if isinstance(item, dict) and isinstance(item.get("pin"), str) and isinstance(item.get("nets"), list):
                    c_nets = [str(n).strip() for n in item["nets"] if isinstance(n, str) and n.strip()]
                    if len(c_nets) > 1:
                        # Preserve distinct identity tags even if two raw nets happened to share a display string
                        uniq_nets: list[str] = []
                        for idx_n, n_lbl in enumerate(c_nets):
                            uniq_nets.append(n_lbl if n_lbl not in uniq_nets else f"{n_lbl}#{idx_n + 1}")
                        conflict_by_pin.setdefault(item["pin"].strip().upper(), set()).update(uniq_nets)

        pin_net_conflicts = [
            {"pin": pkey, "nets": sorted(p_nets)}
            for pkey, p_nets in sorted(conflict_by_pin.items())
        ]
        if pin_net_conflicts:
            result["has_pin_net_conflict"] = True
            result["pin_net_conflicts"] = pin_net_conflicts
            conflict_desc = ", ".join(f"{c['pin']}∈{'/'.join(c['nets'])}" for c in pin_net_conflicts[:5])
            warnings.append(f"網表偵測到實體腳位跨多條網路衝突（{conflict_desc}），已封鎖硬體上拉修改授權。")

        if "CANH" in upper_nets or "CANL" in upper_nets:
            result["has_can_topology"] = True

        sda_pullup_ohms: list[float] = []
        scl_pullup_ohms: list[float] = []
        sda_pullup_refs: set[str] = set()
        scl_pullup_refs: set[str] = set()
        sda_pullup_rail_voltages: set[float] = set()
        scl_pullup_rail_voltages: set[float] = set()
        active_pullup_power_nets: set[str] = set()
        unknown_voltage_pullup_nets: set[str] = set()
        unpop_sda_candidates: list[tuple[str, list[tuple[str, float | None]]]] = []
        unpop_scl_candidates: list[tuple[str, list[tuple[str, float | None]]]] = []
        pullup_rail_conflicts: list[str] = []
        sda_pullup_unknown = False
        scl_pullup_unknown = False
        sda_has_explicit_unpop = False
        scl_has_explicit_unpop = False
        for comp in components:
            if not isinstance(comp, dict):
                continue
            ref = str(comp.get("ref", "")).strip()
            ref_u = ref.upper()
            part = str(comp.get("part", ""))
            ctype = str(comp.get("type", "")).lower()
            note = str(comp.get("note", "")).lower()
            raw_populated = comp.get("populated")
            has_pop_conflict = bool(comp.get("populated_conflict"))
            explicit_unknown_pop = has_pop_conflict or ("populated" in comp and raw_populated is None)
            populated_known = isinstance(raw_populated, bool) and not has_pop_conflict
            # Preserve existing netlist.json default (`populated` omitted -> True), while explicit KiCad `populated: None`
            # or `populated_conflict: True` is NEVER treated as populated in I2C/CAN/capacitor calculations!
            populated = raw_populated if populated_known else (False if explicit_unknown_pop else True)
            is_definitely_unpopulated = populated_known and (populated is False)
            attached_nets = comp_nets.get(ref_u, set())

            if ctype == "sensor" or "bme280" in part.lower() or "bmp280" in part.lower():
                if comp.get("default_i2c_addr") and result["sensor_expected_i2c_addr"] is None:
                    strict_addr = parse_7bit_i2c_addr(comp.get("default_i2c_addr"))
                    if strict_addr:
                        result["sensor_expected_i2c_addr"] = strict_addr
                        if result["sdo_source"] is None:
                            result["sdo_source"] = "default"
                if comp.get("sdo_pin"):
                    sdo_val = str(comp["sdo_pin"]).upper()
                    if sdo_val in ("GND", "VSS"):
                        result["sdo_connection"] = "GND"
                        result["sdo_source"] = "netlist"
                        result["sensor_expected_i2c_addr"] = "0x76"
                    elif sdo_val in _PWR_NETS:
                        result["sdo_connection"] = "VDD"
                        result["sdo_source"] = "netlist"
                        result["sensor_expected_i2c_addr"] = "0x77"

            if ctype == "resistor" or ref_u.startswith("R"):
                ohm = parse_resistance_ohm(part)
                pin_map = comp_pin_nets.get(ref_u, {})
                exact_pin_map = comp_pin_exact_nets.get(ref_u, {})
                attached_exact_nets = comp_exact_nets.get(ref_u, set())
                pwr_pins = {p for p, ns in exact_pin_map.items() if any(_is_power_rail_net(n) for n in ns)}
                sda_pins = {p for p, ns in pin_map.items() if "SDA" in ns}
                scl_pins = {p for p, ns in pin_map.items() if "SCL" in ns}
                res_has_pin_conflict = (
                    any(len(ns) > 1 for ns in exact_pin_map.values())
                    or (ref_u in comp_has_pinless)
                )
                # A single discrete 2-terminal resistor can NEVER serve as two independent SDA & SCL pull-up branches
                shared_single_resistor_i2c = bool(sda_pins) and bool(scl_pins)
                branch_pwr_nets = sorted(n for n in attached_exact_nets if _is_power_rail_net(n))
                has_pwr = bool(branch_pwr_nets)
                wired_sda = "SDA" in attached_nets and has_pwr
                wired_scl = "SCL" in attached_nets and has_pwr
                # Defense-in-depth: for any populated or unknown-populated resistor attached to SDA/SCL,
                # block authorization if its other pin connects to (a) an ambiguous/unknown power-domain rail
                # (e.g. `VCC_3V3_5UV`, `VDD_AUX`, `VCC_GND`), OR (b) a non-bus/non-ground net with conflicting/invalid `net_voltages`!
                # Confirmed-unpopulated (`populated=False`, no conflict) extra resistors are physically OPEN and skipped here.
                if not is_definitely_unpopulated and ("SDA" in attached_nets or "SCL" in attached_nets):
                    for other_net in sorted(attached_exact_nets):
                        if other_net in branch_pwr_nets or _is_bus_signal_net(other_net) or _is_ground_net(other_net):
                            continue
                        if is_power_domain_net_name(other_net):
                            pullup_rail_conflicts.append(
                                f"電阻 {ref} 連接至電壓未明或有歧義的電源網路 {other_net.strip()}，無法確認上拉供電安全"
                            )
                            continue
                        if net_voltages and (other_net in net_voltages or other_net.strip() in net_voltages):
                            raw_ov = net_voltages[other_net] if other_net in net_voltages else net_voltages[other_net.strip()]
                            ov_f, ov_invalid = _safe_rail_voltage_float(raw_ov)
                            if (
                                ov_invalid
                                or ov_f is None
                                or ov_f <= 0.0
                                or (result["vcc_explicit"] and voltages_conflict(ov_f, result["vcc_v"]))
                            ):
                                pullup_rail_conflicts.append(
                                    f"電阻 {ref} 連接網路 {other_net.strip()} 的 net_voltages 與網表 vcc_v={result['vcc_v']:g} V 衝突或無效"
                                )
                if wired_sda and wired_scl:
                    shared_single_resistor_i2c = True
                    warnings.append(f"電阻 {ref} 同時接於 SDA 與 SCL（單一離散電阻不可充當兩路獨立上拉支路），已封鎖硬體上拉修改授權。")
                # Strictly require a clean 2-pin discrete resistor (1 power pin + 1 bus pin, zero extra/conflicting pins)
                valid_sda_pins = (
                    len(pin_map) == 2
                    and len(pwr_pins) == 1
                    and len(sda_pins) == 1
                    and pwr_pins != sda_pins
                    and not scl_pins
                    and not res_has_pin_conflict
                    and not shared_single_resistor_i2c
                )
                valid_scl_pins = (
                    len(pin_map) == 2
                    and len(pwr_pins) == 1
                    and len(scl_pins) == 1
                    and pwr_pins != scl_pins
                    and not sda_pins
                    and not res_has_pin_conflict
                    and not shared_single_resistor_i2c
                )
                wired_to_i2c_and_pwr = wired_sda or wired_scl
                is_i2c_pullup = wired_to_i2c_and_pwr or "pu" in ref.lower() or "pull" in note
                has_can_bus_nets = "CANH" in upper_nets or "CANL" in upper_nets
                is_can_term = (
                    ("CANH" in attached_nets and "CANL" in attached_nets)
                    or (has_can_bus_nets and "term" in ref.lower())
                    or (has_can_bus_nets and "120" in part and ("can" in str(netlist.get("zone", "")).lower() or "can" in note))
                )
                if is_i2c_pullup:
                    all_pullup_refs.add(ref_u)
                    result["pullup_ref"] = ref
                    if not explicit_unknown_pop:
                        result["pullup_populated"] = bool(populated)
                    result["pullup_source"] = "netlist"
                    if has_pop_conflict:
                        warnings.append(f"上拉電阻 {ref} 在網表中存在 Populated／DNP 矛盾，已排除確定阻值並封鎖硬體上拉修改授權。")
                    # Verify every active (not confirmed-unpopulated) pull-up branch's supply rail voltage against
                    # netlist vcc_v, net name, & peer branches. Confirmed-unpopulated (`populated=False`, no conflict)
                    # resistors never trigger false rail conflicts, and only credit `sda/scl_has_explicit_unpop` after
                    # verifying their supply rail voltage is deterministically compatible with `vcc_v` and peer rails!
                    unpop_rail_compatible = True
                    unpop_branch_rails: list[tuple[str, float | None]] = []
                    if wired_sda or wired_scl:
                        for pwr_net in branch_pwr_nets:
                            raw_nv_hit = pwr_net in net_voltages or pwr_net.strip() in net_voltages
                            branch_v: float | None = None
                            if raw_nv_hit:
                                raw_nv_val = net_voltages[pwr_net] if pwr_net in net_voltages else net_voltages[pwr_net.strip()]
                                nv_f, nv_invalid = _safe_rail_voltage_float(raw_nv_val)
                                if nv_invalid or nv_f is None or nv_f <= 0.0:
                                    unpop_rail_compatible = False
                                    if not is_definitely_unpopulated:
                                        pullup_rail_conflicts.append(
                                            f"上拉電阻 {ref} 連接供電軌 {pwr_net.strip()} 的 net_voltages 數值無效或 ≤ 0 V"
                                        )
                                    continue
                                name_v = rail_voltage_from_net_name(pwr_net, None, strict_power_prefix=True)
                                if name_v is not None and voltages_conflict(name_v, nv_f):
                                    unpop_rail_compatible = False
                                    if not is_definitely_unpopulated:
                                        pullup_rail_conflicts.append(
                                            f"上拉電阻 {ref} 連接供電軌 {pwr_net.strip()}（名稱 {name_v:g} V）與 net_voltages={nv_f:g} V 矛盾"
                                        )
                                branch_v = nv_f
                            else:
                                branch_v = rail_voltage_from_net_name(pwr_net, net_voltages, strict_power_prefix=True)
                            if is_definitely_unpopulated:
                                unpop_branch_rails.append((pwr_net, branch_v))
                                if branch_v is not None and (
                                    branch_v <= 0.0
                                    or (result["vcc_explicit"] and voltages_conflict(branch_v, result["vcc_v"]))
                                ):
                                    unpop_rail_compatible = False
                                continue
                            active_pullup_power_nets.add(pwr_net)
                            if branch_v is None:
                                unknown_voltage_pullup_nets.add(pwr_net)
                            else:
                                if wired_sda:
                                    sda_pullup_rail_voltages.add(branch_v)
                                if wired_scl:
                                    scl_pullup_rail_voltages.add(branch_v)
                                if branch_v <= 0.0:
                                    pullup_rail_conflicts.append(
                                        f"上拉電阻 {ref} 連接供電軌 {pwr_net.strip()} 電壓為 {branch_v:g} V（不可作有效上拉供電）"
                                    )
                                elif result["vcc_explicit"] and voltages_conflict(branch_v, result["vcc_v"]):
                                    pullup_rail_conflicts.append(
                                        f"上拉電阻 {ref} 連接供電軌 {pwr_net.strip()}（{branch_v:g} V）與網表 vcc_v={result['vcc_v']:g} V 矛盾"
                                    )
                    if wired_sda:
                        result["has_sda_pullup_net"] = True
                        if not valid_sda_pins or not populated_known:
                            sda_pullup_unknown = True
                        elif populated:
                            if ohm is not None:
                                sda_pullup_ohms.append(ohm)
                                sda_pullup_refs.add(ref_u)
                            else:
                                sda_pullup_unknown = True
                        elif unpop_rail_compatible and unpop_branch_rails:
                            unpop_sda_candidates.append((ref_u, list(unpop_branch_rails)))
                    if wired_scl:
                        result["has_scl_pullup_net"] = True
                        if not valid_scl_pins or not populated_known:
                            scl_pullup_unknown = True
                        elif populated:
                            if ohm is not None:
                                scl_pullup_ohms.append(ohm)
                                scl_pullup_refs.add(ref_u)
                            else:
                                scl_pullup_unknown = True
                        elif unpop_rail_compatible and unpop_branch_rails:
                            unpop_scl_candidates.append((ref_u, list(unpop_branch_rails)))
                    if populated and ohm is not None:
                        result["pullup_ohm"] = ohm
                if is_can_term:
                    result["has_can_topology"] = True
                    if populated and ohm is not None:
                        result["can_terminations_ohm"].append(ohm)

            if ctype == "capacitor" or ref_u.startswith("C"):
                cap_f = parse_capacitance_farad(part)
                is_bus_cap = "SDA" in attached_nets or "SCL" in attached_nets or "bus" in ref.lower() or "bus" in note
                if is_bus_cap and populated and cap_f is not None:
                    result["bus_cap_f"] = (result["bus_cap_f"] or 0.0) + cap_f
                    result["bus_cap_source"] = "netlist"

            if ctype in ("mosfet", "nmos", "transistor") or any(k in part.lower() for k in ("irf540", "ao3400", "irlz")):
                result["mosfet_part"] = part

        # Credit confirmed-unpopulated pull-up branches ONLY when every attached rail has a verifiable, compatible voltage
        # (never credit an unverified hierarchical `/Sheet/VDD` or distinct generic rail alongside `3V3` — even if `3V3` is also DNP!)
        # Also record rails of verified DNP branches that are actually used to complete a line's topology so active
        # branches on an unverified generic rail (`VDD`) cannot ignore a peer line completed via a different DNP rail (`3V3`).
        all_unpop_candidate_nets = {
            pn
            for _, rails in (*unpop_sda_candidates, *unpop_scl_candidates)
            for pn, _ in rails
        }

        def _unpop_branch_verified(rails: list[tuple[str, float | None]]) -> bool:
            for pn, bv in rails:
                if bv is not None:
                    continue
                if not result["vcc_explicit"] or "/" in pn:
                    return False
                if len((active_pullup_power_nets | all_unpop_candidate_nets) - {pn}) > 0:
                    return False
            return True

        used_unpop_power_nets: set[str] = set()
        for u_ref, u_rails in unpop_sda_candidates:
            if _unpop_branch_verified(u_rails):
                sda_has_explicit_unpop = True
                sda_pullup_refs.add(u_ref)
                if not sda_pullup_ohms:
                    used_unpop_power_nets.update(pn for pn, _ in u_rails)
                    sda_pullup_rail_voltages.update(bv for _, bv in u_rails if bv is not None)
        for u_ref, u_rails in unpop_scl_candidates:
            if _unpop_branch_verified(u_rails):
                scl_has_explicit_unpop = True
                scl_pullup_refs.add(u_ref)
                if not scl_pullup_ohms:
                    used_unpop_power_nets.update(pn for pn, _ in u_rails)
                    scl_pullup_rail_voltages.update(bv for _, bv in u_rails if bv is not None)

        # Store exact SDA/SCL pull-up lists, branch rail voltages, and unrounded worst-case sink current for safety-gate math
        result["sda_pullup_ohms"] = list(sda_pullup_ohms)
        result["scl_pullup_ohms"] = list(scl_pullup_ohms)
        result["sda_pullup_rail_voltages"] = sorted(sda_pullup_rail_voltages)
        result["scl_pullup_rail_voltages"] = sorted(scl_pullup_rail_voltages)
        all_branch_rail_vs = sda_pullup_rail_voltages | scl_pullup_rail_voltages
        if len(all_branch_rail_vs) > 1 and voltages_conflict(
            max(all_branch_rail_vs), min(all_branch_rail_vs), tol_v=0.0
        ):
            rail_labels = list(dict.fromkeys(f"{round(v, 9):g} V" for v in sorted(all_branch_rail_vs)))
            rail_list_txt = " / ".join(rail_labels)
            pullup_rail_conflicts.append(f"I2C 上拉支路跨接不同供電電壓（{rail_list_txt}）")
        topology_pullup_power_nets = active_pullup_power_nets | used_unpop_power_nets
        if unknown_voltage_pullup_nets and (
            len(topology_pullup_power_nets) > 1
            or any("/" in n for n in unknown_voltage_pullup_nets)
            or not result["vcc_explicit"]
        ):
            unk_txt = ", ".join(sorted(n.strip() for n in unknown_voltage_pullup_nets))
            pullup_rail_conflicts.append(f"I2C 上拉支路連接至未標明電壓的獨立供電軌（{unk_txt}），無法確認是否與系統供電一致")
        if pullup_rail_conflicts:
            dedup_rail_conflicts = list(dict.fromkeys(pullup_rail_conflicts))
            result["has_pullup_rail_voltage_conflict"] = True
            result["pullup_rail_voltage_conflicts"] = dedup_rail_conflicts
            for rc_msg in dedup_rail_conflicts:
                warnings.append(f"I2C 上拉供電軌電壓衝突（{rc_msg}），已封鎖硬體上拉修改授權。")

        eq_candidates: list[tuple[float, float]] = []
        for group, rail_vs in ((sda_pullup_ohms, sda_pullup_rail_voltages), (scl_pullup_ohms, scl_pullup_rail_voltages)):
            if group:
                inv = sum(1.0 / r for r in group if r > 0)
                if inv > 0:
                    eq_ohm = 1.0 / inv
                    eff_v = max([result["vcc_v"], *rail_vs])
                    eq_candidates.append((eq_ohm, eff_v))
        if eq_candidates:
            worst_eq_ohm = min(eq for eq, _ in eq_candidates)
            exact_ma = max(calc_i2c_sink_current_ma(eff_v, eq_ohm) for eq_ohm, eff_v in eq_candidates)
            result["pullup_ohm"] = round(worst_eq_ohm, 2)
            result["pullup_sink_ma_exact"] = exact_ma
            result["pullup_sink_ma"] = round(exact_ma, 2)
        elif result["pullup_ohm"] is not None:
            eff_v = max([result["vcc_v"], *all_branch_rail_vs])
            exact_ma = calc_i2c_sink_current_ma(eff_v, result["pullup_ohm"])
            result["pullup_sink_ma_exact"] = exact_ma
            result["pullup_sink_ma"] = round(exact_ma, 2)

        # Require TWO independent, disjoint SDA & SCL pull-up resistor branches, zero pin-net conflicts, and complete populated+ohm data
        no_conflict = not result["has_pin_net_conflict"]
        disjoint_branches = bool(sda_pullup_refs) and bool(scl_pullup_refs) and not (sda_pullup_refs & scl_pullup_refs)
        result["has_i2c_pullup_topology"] = bool(
            result["has_sda_pullup_net"] and result["has_scl_pullup_net"] and no_conflict and disjoint_branches
        )
        result["sda_pullup_complete"] = bool(
            no_conflict
            and disjoint_branches
            and result["has_sda_pullup_net"]
            and not sda_pullup_unknown
            and (bool(sda_pullup_ohms) or sda_has_explicit_unpop)
        )
        result["scl_pullup_complete"] = bool(
            no_conflict
            and disjoint_branches
            and result["has_scl_pullup_net"]
            and not scl_pullup_unknown
            and (bool(scl_pullup_ohms) or scl_has_explicit_unpop)
        )

    # BOM CSV read-only informational enrichment & conflict detection (NEVER unlocks pull-up math or sets wiring!)
    bom_info = extract_parsed_bom(hardware_files)
    result["has_bom"] = bom_info["has_bom"]
    result["bom_source_names"] = list(bom_info["source_names"])
    result["bom_designator_count"] = int(bom_info["designator_count"])
    warnings.extend(bom_info["warnings"])
    if bom_info["has_bom"]:
        if netlist is None:
            result["source_name"] = bom_info["source_names"][0]
        else:
            bom_eval = evaluate_bom_against_netlist(
                netlist_components=components_for_bom,
                pullup_refs=all_pullup_refs,
                bom_info=bom_info,
            )
            result["bom_enrichment"] = bom_eval["bom_enrichment"]
            result["has_bom_netlist_conflict"] = bom_eval["has_bom_netlist_conflict"]
            result["bom_netlist_conflicts"] = bom_eval["conflicts"]
            for conflict_msg in bom_eval["conflicts"]:
                warnings.append(f"BOM 與網表衝突（{conflict_msg}），已封鎖硬體上拉修改授權。")

    # KiCad .kicad_sch read-only placed-component/label inventory & conflict detection (NEVER unlocks pull-up math or sets wiring!)
    sch_info = extract_parsed_kicad_schematics(hardware_files)
    result["has_kicad_sch"] = sch_info["has_kicad_sch"]
    result["kicad_sch_source_names"] = list(sch_info["source_names"])
    result["kicad_sch_component_count"] = int(sch_info["component_count"])
    result["kicad_sch_net_labels"] = list(sch_info["net_labels"])
    result["kicad_sch_power_rails"] = list(sch_info["power_rails"])
    warnings.extend(sch_info["warnings"])
    if sch_info["has_kicad_sch"]:
        if netlist is None and not bom_info["has_bom"]:
            result["source_name"] = sch_info["source_names"][0]
        if netlist is not None:
            sch_eval = evaluate_bom_against_netlist(
                netlist_components=components_for_bom,
                pullup_refs=all_pullup_refs,
                bom_info=sch_info,
                source_label="KiCad 原理圖",
            )
            result["kicad_sch_enrichment"] = sch_eval["bom_enrichment"]
            result["has_kicad_sch_netlist_conflict"] = sch_eval["has_bom_netlist_conflict"]
            result["kicad_sch_netlist_conflicts"] = sch_eval["conflicts"]
            for conflict_msg in sch_eval["conflicts"]:
                warnings.append(f"KiCad 原理圖與網表衝突（{conflict_msg}），已封鎖硬體上拉修改授權。")

    # Supplement missing fields from explicit user QA answers (Layer 2 progressive intake)
    # Explicit QA SDO wiring (sdo=gnd / sdo=vdd, including full-width ＝ / ：) takes precedence over netlist default_i2c_addr!
    if qa_blob:
        if result["sdo_connection"] is None:
            if "sdo=gnd" in qa_blob or _QA_SDO_GND_RE.search(qa_blob):
                result["sdo_connection"] = "GND"
                result["sdo_source"] = "qa"
                if result["sensor_expected_i2c_addr"] not in (None, "0x76"):
                    warnings.append(
                        f"使用者明確回報 SDO=GND（0x76），與網表預設值 {result['sensor_expected_i2c_addr']} 不同，已改以明確 SDO 接線 0x76 為主。"
                    )
                result["sensor_expected_i2c_addr"] = "0x76"
            elif "sdo=vdd" in qa_blob or "sdo=3v3" in qa_blob or _QA_SDO_VDD_RE.search(qa_blob):
                result["sdo_connection"] = "VDD"
                result["sdo_source"] = "qa"
                if result["sensor_expected_i2c_addr"] not in (None, "0x77"):
                    warnings.append(
                        f"使用者明確回報 SDO=VDD（0x77），與網表預設值 {result['sensor_expected_i2c_addr']} 不同，已改以明確 SDO 接線 0x77 為主。"
                    )
                result["sensor_expected_i2c_addr"] = "0x77"
            elif result["sensor_expected_i2c_addr"] is None and "0x76" in qa_blob:
                # Mentioning address `0x76` alone does NOT confirm physical SDO pin wiring (keeps sdo_connection=None & q_sdo_pullup active!)
                result["sdo_source"] = "qa"
                result["sensor_expected_i2c_addr"] = "0x76"

    # Extract QA-reported pull-up state & resistance directly via shared `units.py` parsers
    # (normalizing Unicode dashes like U+2011 in `open‑drain`, preserving leading +/- signs, and covering ALL units.py SI/BS1852 forms!).
    # NEVER overwrite an explicit netlist pull-up state (including OPEN); flag `has_qa_netlist_conflict` to block hardware mods.
    if qa_blob:
        qa_norm_open = _UNICODE_DASH_RE.sub("-", qa_blob)
        qa_clean_for_open = _QA_NON_PULLUP_OPEN_PHRASE_RE.sub(" ", qa_norm_open)
        qa_says_open = bool(_QA_EXPLICIT_OPEN_PULLUP_RE.search(qa_clean_for_open))
        qa_pu_ohm = _extract_qa_resistance_ohm(qa)

        qa_pu_pop: bool | None = None
        if qa_pu_ohm is not None:
            qa_pu_pop = True
        elif qa_says_open:
            qa_pu_pop = False

        if qa_pu_pop is not None:
            if result["pullup_source"] == "netlist":
                nl_pop = result["pullup_populated"]
                nl_ohm = result["pullup_ohm"]
                contradicts = (
                    (nl_pop is False and qa_pu_pop is True)
                    or (nl_pop is True and qa_pu_pop is False)
                    or (nl_pop is True and qa_says_open)
                    or (
                        nl_pop is True
                        and qa_pu_pop is True
                        and nl_ohm is not None
                        and qa_pu_ohm is not None
                        and abs(nl_ohm - qa_pu_ohm) / max(nl_ohm, qa_pu_ohm, 1.0) > 0.05
                    )
                )
                if contradicts:
                    nl_desc = "未安裝 (OPEN)" if nl_pop is False else (f"{nl_ohm / 1000:g} kΩ" if nl_ohm is not None else "已安裝")
                    qa_desc = "未安裝 (OPEN)" if qa_pu_pop is False else (f"{qa_pu_ohm / 1000:g} kΩ" if qa_pu_ohm is not None else "已安裝")
                    c_msg = f"網表上拉為 {nl_desc}，但問答回報 {qa_desc}"
                    result["has_qa_netlist_conflict"] = True
                    result["qa_netlist_conflicts"].append(c_msg)
                    warnings.append(f"使用者問答與網表上拉狀態衝突（{c_msg}），已保留網表狀態並於釐清前封鎖硬體上拉修改授權。")
            elif result["pullup_ohm"] is None and result["pullup_populated"] is None:
                result["pullup_populated"] = qa_pu_pop
                if qa_pu_ohm is not None:
                    result["pullup_ohm"] = qa_pu_ohm
                result["pullup_source"] = "qa"

    if result["bus_cap_f"] is None and qa:
        parsed_cap = _extract_qa_capacitance_farad(qa)
        if parsed_cap is not None:
            result["bus_cap_f"] = parsed_cap
            result["bus_cap_source"] = "qa"

    return result
