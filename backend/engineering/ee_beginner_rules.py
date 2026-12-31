"""[B23] Deterministic EE & Beginner Mistake Rules (Classic ESP32 Strapping, ADC2+Wi-Fi, UART, Path-Bound Over-Voltage).

- ID: B23 | Job: Evaluate 4 conservative deterministic beginner EE rules on shared EvidenceLedger & shared normalized
  netlist index without breaking Zone A/B/C/D routing, existing 5V-vcc_v/3V3-net fixtures, or neutral circuit_graph rails.
- Depends on: B04 (schemas), B07 (units), B09 (code_analyzer), B12b (ledger), B15 (retriever citations)
- Test: pytest tests/test_pr2_extensions.py -v
"""

from __future__ import annotations

from collections import deque
import math
import re
from typing import Any

from analyzers.code_analyzer import (
    ESP32_CLASSIC_STRAPPING_GPIOS,
)
from analyzers.units import parse_resistance_ohm, parse_voltage_v
from context.schemas import (
    CodeLineHighlight,
    DeterministicFinding,
    FollowUpQuestion,
    RecommendedAction,
    WhatIfCausalItem,
)
from engineering.ledger import EvidenceLedger
from knowledge.retriever import OFFICIAL_CITATIONS_BY_DOC_ID

_ESP32_VARIANT_RE = re.compile(r"\besp32[-_\s]?(?:s2|s3|c2|c3|c6|h2|p4)\b", re.IGNORECASE)
_ESP32_CLASSIC_RE = re.compile(r"\b(?:esp32[-_\s]?wroom[-_\s]?32|esp32[-_\s]?wrover|esp32[-_\s]?d0wd|esp32)\b", re.IGNORECASE)
_OTHER_MCU_RE = re.compile(r"\b(?:stm32|atmega|attiny|rp2040|nrf52|pic\d+|msp430|teensy|samd)\b", re.IGNORECASE)
_GPIO_PIN_RE = re.compile(r"\A(?:GPIO|IO)(\d{1,2})\Z", re.IGNORECASE)
_SWITCH_TOKEN_RE = re.compile(r"(?:^|[^A-Z0-9])(BOOT|SW|BTN|KEY|SWITCH|BUTTON)(?:[^A-Z0-9]|$)", re.IGNORECASE)
_LEVEL_SHIFTER_PART_RE = re.compile(
    r"(?:TXS010[248]|TXB010[248]|BSS138|SN74LVC|74LVC|74AHC|PCA9306|ADG330|LEVEL[\s_-]?SHIFT|TRANSLATOR)",
    re.IGNORECASE,
)
_ZERO_OHM_RE = re.compile(r"\A(?:0+(?:\.0+)?\s*(?:r|ohm|ohms|Ω|ω)?|0r0*|jumper|short|link|bridge)\Z", re.IGNORECASE)
_GND_NETS = frozenset({"GND", "VSS", "AGND", "DGND", "PGND", "0V"})
_PWR_3V3_NETS = frozenset({"3V3", "3.3V", "VDD", "VDD3V3", "VCC_3V3", "VDDIO"})
_EXPLICIT_RAIL_VOLTAGES: dict[str, float] = {
    "5V": 5.0,
    "5V0": 5.0,
    "5.0V": 5.0,
    "VCC_5V": 5.0,
    "VDD_5V": 5.0,
    "VBUS": 5.0,
    "USB_5V": 5.0,
    "4V2": 4.2,
    "VBAT_4V2": 4.2,
    "9V": 9.0,
    "12V": 12.0,
    "24V": 24.0,
    "3V3": 3.3,
    "3.3V": 3.3,
    "VDD_3V3": 3.3,
    "VCC_3V3": 3.3,
    "1V8": 1.8,
    "1.8V": 1.8,
    "GND": 0.0,
    "VSS": 0.0,
    "AGND": 0.0,
    "DGND": 0.0,
    "0V": 0.0,
}
_POWER_PIN_NAMES = frozenset({"VCC", "VDD", "VIN", "5V", "5V0", "VBUS", "3V3", "3.3V", "GND", "VSS", "EN", "RST", "RESET"})
_UART_TX_PINS = frozenset({"TX", "TXD", "TX0", "TX1", "TX2", "UART_TX", "U0TXD", "U1TXD", "U2TXD"})
_UART_RX_PINS = frozenset({"RX", "RXD", "RX0", "RX1", "RX2", "UART_RX", "U0RXD", "U1RXD", "U2RXD"})
_LV_SIDE_PIN_RE = re.compile(r"(?:^|_)(?:LV\d*|VCCA|A\d+|3V3|LOW)(?:$|_)", re.IGNORECASE)
_HV_SIDE_PIN_RE = re.compile(r"(?:^|_)(?:HV\d*|VCCB|B\d+|5V|HIGH)(?:$|_)", re.IGNORECASE)
_ESP32_ABS_MAX_GPIO_V = 3.6
_UART_MAX_REASONABLE_BAUD = 5_000_000
_MAX_NODAL_UNKNOWNS = 64


def detect_classic_esp32_target(
    *,
    code_info: dict[str, Any],
    netlist_obj: dict[str, Any] | None,
    board_type: str = "",
) -> bool:
    """Return True strictly for identifiable classic ESP32 targets, excluding ESP32-S2/S3/C2/C3/C6/H2/P4."""
    texts: list[str] = [board_type]
    if isinstance(netlist_obj, dict) and isinstance(netlist_obj.get("components"), list):
        for comp in netlist_obj["components"]:
            if isinstance(comp, dict):
                texts.append(str(comp.get("part", "")))
                texts.append(str(comp.get("note", "")))
    blob = " ".join(texts)
    if _ESP32_VARIANT_RE.search(blob) or code_info.get("target_mcu_family") == "esp32_variant":
        return False
    if _ESP32_CLASSIC_RE.search(blob) or code_info.get("target_mcu_family") == "esp32_classic":
        return True
    return False


def _safe_voltage_float(v: Any) -> float | None:
    """Safely convert numeric net_voltages entries to bounded float (never OverflowError on 10**400)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        fv = float(v)
    except OverflowError:
        return None
    if not math.isfinite(fv) or fv < 0.0 or fv > 1000.0:
        return None
    return fv


def _parse_net_explicit_voltage(net_name: str, net_voltages: dict[str, Any]) -> float | None:
    """Return explicit voltage of a net from exact `net_voltages` key OR standard rail net name (NEVER global vcc_v).

    Uses exact net identity on `net_voltages` so case-distinct nets like 'SIG' vs 'sig' never alias each other!
    """
    if net_name in net_voltages:
        sv = _safe_voltage_float(net_voltages[net_name])
        if sv is not None:
            return sv
    up = net_name.strip().upper()
    if up in _EXPLICIT_RAIL_VOLTAGES:
        return _EXPLICIT_RAIL_VOLTAGES[up]
    cleaned = up.lstrip("+")
    direct = parse_voltage_v(cleaned)
    if direct is not None and direct >= 0.0:
        return direct
    for tok in re.split(r"[_\-\s]+", cleaned):
        if tok in _EXPLICIT_RAIL_VOLTAGES:
            return _EXPLICIT_RAIL_VOLTAGES[tok]
        pv = parse_voltage_v(tok)
        if pv is not None and pv >= 0.0:
            return pv
    return None


def _parse_resistor_or_zero_ohm(part: str, ctype: str = "") -> float | None:
    """Parse resistance in ohms, returning 0.0 for explicit 0-ohm resistors or jumpers."""
    text = part.strip()
    if ctype in ("jumper", "bridge", "link") or _ZERO_OHM_RE.fullmatch(text):
        return 0.0
    return parse_resistance_ohm(text)


def _build_netlist_index(netlist_obj: dict[str, Any] | None) -> dict[str, Any]:
    """Single shared, type-safe, deduplicated netlist topology index for all hardware beginner rules."""
    comps_by_ref: dict[str, dict[str, Any]] = {}
    net_to_pins: dict[str, list[tuple[str, str]]] = {}
    comp_pin_nets: dict[str, dict[str, set[str]]] = {}
    comp_nets: dict[str, set[str]] = {}
    net_voltages: dict[str, Any] = {}

    if not isinstance(netlist_obj, dict):
        return {
            "comps_by_ref": comps_by_ref,
            "net_to_pins": net_to_pins,
            "comp_pin_nets": comp_pin_nets,
            "comp_nets": comp_nets,
            "net_voltages": net_voltages,
            "resistor_edges": {},
            "ambiguous_resistors_by_net": {},
            "same_pin_conflicts_by_net": {},
        }

    raw_comps = netlist_obj.get("components")
    if isinstance(raw_comps, list):
        for comp in raw_comps:
            if isinstance(comp, dict):
                ref_u = str(comp.get("ref", "")).strip().upper()
                if ref_u:
                    comps_by_ref[ref_u] = comp

    raw_nets = netlist_obj.get("nets")
    comp_has_pinless: set[str] = set()
    if isinstance(raw_nets, dict):
        for net_name, pins in raw_nets.items():
            if not isinstance(net_name, str) or not net_name.strip() or not isinstance(pins, list):
                continue
            net_key = net_name.strip()
            # Deduplicate identical (ref, pin) entries on the same net so duplicate pins can never double-count resistors or TX peers!
            seen_pins: set[tuple[str, str]] = set()
            dedup_pins: list[tuple[str, str]] = []
            for pin_raw in pins:
                if not isinstance(pin_raw, str) or not pin_raw.strip():
                    continue
                ps = pin_raw.strip()
                if "." in ps:
                    r_raw, p_raw = ps.split(".", 1)
                    ref_u, pin_u = r_raw.strip().upper(), p_raw.strip().upper()
                else:
                    ref_u, pin_u = ps.upper(), ""
                if not ref_u:
                    continue
                pair = (ref_u, pin_u)
                if pair not in seen_pins:
                    seen_pins.add(pair)
                    dedup_pins.append(pair)
                comp_nets.setdefault(ref_u, set()).add(net_key)
                if pin_u:
                    comp_pin_nets.setdefault(ref_u, {}).setdefault(pin_u, set()).add(net_key)
                else:
                    comp_has_pinless.add(ref_u)
            net_to_pins[net_key] = dedup_pins

    if isinstance(netlist_obj.get("net_voltages"), dict):
        net_voltages = netlist_obj["net_voltages"]

    # Track physical same-pin conflicts across different nets (e.g. R_RAIL.1 listed on BOTH 3V3 and 5V!)
    same_pin_conflicts_by_net: dict[str, list[tuple[str, str, set[str]]]] = {}
    for ref_u, pmap in sorted(comp_pin_nets.items()):
        comp = comps_by_ref.get(ref_u)
        if comp is not None and not _is_populated_comp(comp):
            continue
        for pin_u, p_nets in sorted(pmap.items()):
            if len(p_nets) > 1:
                conflict_nets = set(p_nets)
                for net_k in conflict_nets:
                    same_pin_conflicts_by_net.setdefault(net_k, []).append((ref_u, pin_u, conflict_nets))

    # Build deduplicated 2-terminal populated resistor/jumper edges AND record any ambiguous multi-net or pinless resistor!
    resistor_edges: dict[str, list[tuple[str, str, float | None]]] = {}
    ambiguous_resistors_by_net: dict[str, list[tuple[str, set[str]]]] = {}
    for ref_u, comp in sorted(comps_by_ref.items()):
        if not _is_populated_comp(comp):
            continue
        ctype = str(comp.get("type", "")).lower()
        is_res_or_jmp = ctype in ("resistor", "jumper", "bridge", "link") or ref_u.startswith("R")
        if not is_res_or_jmp:
            continue
        pin_map = comp_pin_nets.get(ref_u, {})
        all_attached = set(comp_nets.get(ref_u, set()))
        if not all_attached:
            continue
        pin_names = sorted(pin_map.keys())
        is_clean_two_pin = (
            ref_u not in comp_has_pinless
            and len(pin_names) == 2
            and len(pin_map[pin_names[0]]) == 1
            and len(pin_map[pin_names[1]]) == 1
        )
        if is_clean_two_pin:
            na = next(iter(pin_map[pin_names[0]]))
            nb = next(iter(pin_map[pin_names[1]]))
            if all_attached != {na, nb}:
                is_clean_two_pin = False
        if not is_clean_two_pin:
            # NEVER silently drop a populated resistor with multi-net pins OR an extra bare/pinless net entry!
            for net_k in all_attached:
                ambiguous_resistors_by_net.setdefault(net_k, []).append((ref_u, all_attached))
            continue
        na = next(iter(pin_map[pin_names[0]]))
        nb = next(iter(pin_map[pin_names[1]]))
        if na == nb:
            continue
        ohm = _parse_resistor_or_zero_ohm(str(comp.get("part", "")), ctype)
        resistor_edges.setdefault(na, []).append((ref_u, nb, ohm))
        resistor_edges.setdefault(nb, []).append((ref_u, na, ohm))

    return {
        "comps_by_ref": comps_by_ref,
        "net_to_pins": net_to_pins,
        "comp_pin_nets": comp_pin_nets,
        "comp_nets": comp_nets,
        "net_voltages": net_voltages,
        "resistor_edges": resistor_edges,
        "ambiguous_resistors_by_net": ambiguous_resistors_by_net,
        "same_pin_conflicts_by_net": same_pin_conflicts_by_net,
    }


def _is_populated_comp(comp: dict[str, Any]) -> bool:
    raw = comp.get("populated")
    return raw if isinstance(raw, bool) else True


def _classic_esp32_refs(comps_by_ref: dict[str, dict[str, Any]], *, is_classic_esp32: bool) -> list[str]:
    """Locate classic ESP32 component refs; fall back to generic type=='mcu' refs when board/firmware confirms classic ESP32."""
    explicit: list[str] = []
    generic_mcus: list[str] = []
    for ref_u, comp in sorted(comps_by_ref.items()):
        part = str(comp.get("part", ""))
        ctype = str(comp.get("type", "")).lower()
        if _ESP32_VARIANT_RE.search(part) or _OTHER_MCU_RE.search(part):
            continue
        if _ESP32_CLASSIC_RE.search(part) or (ctype == "mcu" and "esp32" in part.lower()):
            explicit.append(ref_u)
        elif ctype == "mcu":
            generic_mcus.append(ref_u)
    if explicit:
        return explicit
    return generic_mcus if is_classic_esp32 else []


def _is_level_shifter_component(comp: dict[str, Any]) -> bool:
    part = str(comp.get("part", ""))
    ctype = str(comp.get("type", "")).lower()
    note = str(comp.get("note", ""))
    return ctype in ("level_shifter", "translator") or bool(_LEVEL_SHIFTER_PART_RE.search(f"{part} {note}"))


def _check_lv_side_level_shifter_on_net(net_key: str, idx: dict[str, Any]) -> bool:
    """Return True iff a populated side-verified level shifter bridges <=3.6V LV and >3.6V HV with `net_key` on LV side."""
    comps_by_ref = idx["comps_by_ref"]
    comp_pin_nets = idx["comp_pin_nets"]
    net_voltages = idx["net_voltages"]

    for ref_u, pin_u in idx["net_to_pins"].get(net_key, []):
        comp = comps_by_ref.get(ref_u)
        if not comp or not _is_populated_comp(comp) or not _is_level_shifter_component(comp):
            continue
        if not _LV_SIDE_PIN_RE.search(pin_u) or _HV_SIDE_PIN_RE.search(pin_u):
            continue
        pin_map = comp_pin_nets.get(ref_u, {})
        has_lv_rail = False
        has_hv_rail = False
        for p_name, p_nets in pin_map.items():
            for n in p_nets:
                v = _parse_net_explicit_voltage(n, net_voltages)
                if v is None:
                    continue
                if 0.0 < v <= _ESP32_ABS_MAX_GPIO_V and (_LV_SIDE_PIN_RE.search(p_name) or n.upper() in _PWR_3V3_NETS):
                    has_lv_rail = True
                if v > _ESP32_ABS_MAX_GPIO_V and _HV_SIDE_PIN_RE.search(p_name):
                    has_hv_rail = True
        if has_lv_rail and has_hv_rail:
            return True
    return False


def _solve_linear_system(a: list[list[float]], b: list[float]) -> list[float] | None:
    """Solve Ax = b via Gaussian elimination with partial pivoting (pure stdlib; returns None if singular)."""
    n = len(b)
    if n == 0:
        return []
    mat = [row[:] + [b[i]] for i, row in enumerate(a)]
    for col in range(n):
        pivot_row = max(range(col, n), key=lambda r: abs(mat[r][col]))
        if abs(mat[pivot_row][col]) < 1e-15:
            return None
        if pivot_row != col:
            mat[col], mat[pivot_row] = mat[pivot_row], mat[col]
        piv = mat[col][col]
        for r in range(col + 1, n):
            factor = mat[r][col] / piv
            if factor == 0.0:
                continue
            for c in range(col, n + 1):
                mat[r][c] -= factor * mat[col][c]
    x = [0.0] * n
    for r in range(n - 1, -1, -1):
        s = mat[r][n] - sum(mat[r][c] * x[c] for c in range(r + 1, n))
        x[r] = s / mat[r][r]
    if not all(math.isfinite(v) for v in x):
        return None
    return x


def _solve_connected_resistor_network_for_gpio(
    start_net: str,
    idx: dict[str, Any],
) -> dict[str, Any]:
    """Traverse ALL populated 2-pin resistors/jumpers reachable from `start_net` across intermediate non-rail nets
    and solve exact KCL nodal voltage V_gpio.

    - Merges 0-ohm / jumper edges into electrical supernodes so a 0-ohm jumper to a 5V branch is NEVER missed.
    - Deduplicates resistors by ref so repeated pin entries in netlists can NEVER double-count a pull-down!
    - Fails closed (`v_gpio_est=None`, `provably_safe=False`) if any reachable resistor has unknown value or matrix is singular.
    """
    net_voltages = idx["net_voltages"]
    resistor_edges: dict[str, list[tuple[str, str, float | None]]] = idx["resistor_edges"]
    ambiguous_by_net: dict[str, list[tuple[str, set[str]]]] = idx.get("ambiguous_resistors_by_net") or {}
    same_pin_conflicts: dict[str, list[tuple[str, str, set[str]]]] = idx.get("same_pin_conflicts_by_net") or {}

    # 1. BFS across non-rail nets; ALSO check same-pin cross-net conflicts on reached fixed-voltage rails
    #    (so e.g. R_RAIL.1 listed on BOTH 3V3 and 5V contaminates a GPIO pulled to 3V3 and fails closed!).
    visited_nets: set[str] = {start_net}
    queue: deque[str] = deque([start_net])
    seen_resistors: dict[str, tuple[str, str, float | None]] = {}
    ambiguous_resistor_refs: set[str] = set()
    reachable_high_v_rails: dict[str, float] = {}
    reachable_low_rails: dict[str, float] = {}
    inspected_amb_nets: set[str] = set()
    inspected_conflict_nets: set[str] = set()

    def _inspect_same_pin_conflicts(net_k: str) -> None:
        if net_k in inspected_conflict_nets:
            return
        inspected_conflict_nets.add(net_k)
        for cref, _cpin, cnets in same_pin_conflicts.get(net_k, ()):
            for other_n in sorted(cnets):
                if other_n == net_k:
                    continue
                ov = _parse_net_explicit_voltage(other_n, net_voltages)
                if ov is not None and ov > _ESP32_ABS_MAX_GPIO_V:
                    reachable_high_v_rails[other_n] = ov
                    ambiguous_resistor_refs.add(cref)
                elif ov is None and other_n not in visited_nets:
                    ambiguous_resistor_refs.add(cref)
                    visited_nets.add(other_n)
                    queue.append(other_n)

    def _inspect_ambiguous_resistors(start_k: str) -> None:
        """Iteratively inspect malformed/pinless/multi-net resistors EVEN ON fixed voltage rail boundaries
        so arbitrarily long voltage-net chains can NEVER trigger Python RecursionError."""
        amb_stack: list[str] = [start_k]
        while amb_stack:
            net_k = amb_stack.pop()
            if net_k in inspected_amb_nets:
                continue
            inspected_amb_nets.add(net_k)
            _inspect_same_pin_conflicts(net_k)
            net_k_is_fixed = _parse_net_explicit_voltage(net_k, net_voltages) is not None
            for amb_ref, amb_nets in ambiguous_by_net.get(net_k, ()):
                touches_high_or_nonrail = False
                for nxt in sorted(amb_nets):
                    if nxt == net_k:
                        continue
                    nxt_v = _parse_net_explicit_voltage(nxt, net_voltages)
                    if nxt_v is not None:
                        if nxt_v > _ESP32_ABS_MAX_GPIO_V:
                            reachable_high_v_rails[nxt] = nxt_v
                            touches_high_or_nonrail = True
                        else:
                            reachable_low_rails[nxt] = nxt_v
                        if nxt not in inspected_amb_nets:
                            amb_stack.append(nxt)
                    else:
                        touches_high_or_nonrail = True
                        if nxt not in visited_nets:
                            visited_nets.add(nxt)
                            queue.append(nxt)
                if not net_k_is_fixed or touches_high_or_nonrail:
                    ambiguous_resistor_refs.add(amb_ref)

    start_v = _parse_net_explicit_voltage(start_net, net_voltages)
    if start_v is not None:
        if start_v > _ESP32_ABS_MAX_GPIO_V:
            reachable_high_v_rails[start_net] = start_v
        else:
            reachable_low_rails[start_net] = start_v
        _inspect_same_pin_conflicts(start_net)
        _inspect_ambiguous_resistors(start_net)

    while queue:
        cur = queue.popleft()
        _inspect_same_pin_conflicts(cur)
        _inspect_ambiguous_resistors(cur)
        cur_v = _parse_net_explicit_voltage(cur, net_voltages)
        # Never walk past normal resistor edges through a fixed voltage rail boundary (same-pin & ambiguous checks ran above!)
        if cur != start_net and cur_v is not None:
            continue
        for res_ref, nxt, ohm in resistor_edges.get(cur, ()):
            if res_ref not in seen_resistors:
                seen_resistors[res_ref] = (cur, nxt, ohm)
            nxt_v = _parse_net_explicit_voltage(nxt, net_voltages)
            if nxt_v is not None:
                if nxt_v > _ESP32_ABS_MAX_GPIO_V:
                    reachable_high_v_rails[nxt] = nxt_v
                else:
                    reachable_low_rails[nxt] = nxt_v
                _inspect_same_pin_conflicts(nxt)
                _inspect_ambiguous_resistors(nxt)
            elif nxt not in visited_nets:
                visited_nets.add(nxt)
                queue.append(nxt)

    if not reachable_high_v_rails:
        return {
            "has_high_v_path": False,
            "direct_short_v": None,
            "v_gpio_est": None,
            "provably_safe": True,
            "involved_resistors": set(),
        }

    # Any ambiguous multi-net resistor connected to a >3.6V path prevents proving V_gpio <= 3.6V -> fail closed!
    if ambiguous_resistor_refs:
        return {
            "has_high_v_path": True,
            "direct_short_v": None,
            "v_gpio_est": None,
            "provably_safe": False,
            "involved_resistors": set(seen_resistors.keys()) | ambiguous_resistor_refs,
        }

    # 2. Union-Find to contract 0-ohm / jumper edges (ohm == 0.0) into electrical supernodes
    all_nodes: set[str] = set(visited_nets) | set(reachable_high_v_rails.keys()) | set(reachable_low_rails.keys())
    parent: dict[str, str] = {n: n for n in all_nodes}

    def _find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(x: str, y: str) -> None:
        rx, ry = _find(x), _find(y)
        if rx != ry:
            parent[ry] = rx

    has_unknown_resistor = False
    positive_edges: list[tuple[str, str, str, float]] = []
    for res_ref, (na, nb, ohm) in sorted(seen_resistors.items()):
        if ohm is None:
            has_unknown_resistor = True
            continue
        if ohm <= 1e-3:
            _union(na, nb)
        else:
            positive_edges.append((res_ref, na, nb, ohm))

    # Map every supernode to its fixed voltage(s), if any
    supernode_fixed_vs: dict[str, list[float]] = {}
    for n in all_nodes:
        v = _parse_net_explicit_voltage(n, net_voltages)
        if v is not None:
            supernode_fixed_vs.setdefault(_find(n), []).append(v)

    gpio_root = _find(start_net)
    involved_res = set(seen_resistors.keys())

    # If GPIO supernode is directly shorted to any > 3.6 V rail (directly or via 0-ohm jumper) -> immediate FAIL!
    gpio_fixed = supernode_fixed_vs.get(gpio_root) or []
    if any(v > _ESP32_ABS_MAX_GPIO_V for v in gpio_fixed):
        return {
            "has_high_v_path": True,
            "direct_short_v": max(gpio_fixed),
            "v_gpio_est": max(gpio_fixed),
            "provably_safe": False,
            "involved_resistors": involved_res,
        }

    # Fail closed if any reachable resistor has unknown value or conflicting rails shorted together
    if has_unknown_resistor or any(len(set(vs)) > 1 for vs in supernode_fixed_vs.values()):
        return {
            "has_high_v_path": True,
            "direct_short_v": None,
            "v_gpio_est": None,
            "provably_safe": False,
            "involved_resistors": involved_res,
        }

    # 3. Build KCL conductance matrix G * V = I over all unknown internal supernodes
    unknown_roots = sorted({_find(n) for n in all_nodes if _find(n) not in supernode_fixed_vs})
    if gpio_root not in unknown_roots or len(unknown_roots) > _MAX_NODAL_UNKNOWNS:
        return {
            "has_high_v_path": True,
            "direct_short_v": None,
            "v_gpio_est": None,
            "provably_safe": False,
            "involved_resistors": involved_res,
        }

    idx_map = {root: i for i, root in enumerate(unknown_roots)}
    dim = len(unknown_roots)
    g_mat = [[0.0] * dim for _ in range(dim)]
    rhs = [0.0] * dim

    for _res_ref, na, nb, ohm in positive_edges:
        ra, rb = _find(na), _find(nb)
        if ra == rb:
            continue
        cond = 1.0 / ohm
        va = supernode_fixed_vs[ra][0] if ra in supernode_fixed_vs else None
        vb = supernode_fixed_vs[rb][0] if rb in supernode_fixed_vs else None
        if va is None and vb is None:
            ia, ib = idx_map[ra], idx_map[rb]
            g_mat[ia][ia] += cond
            g_mat[ib][ib] += cond
            g_mat[ia][ib] -= cond
            g_mat[ib][ia] -= cond
        elif va is None and vb is not None:
            ia = idx_map[ra]
            g_mat[ia][ia] += cond
            rhs[ia] += cond * vb
        elif va is not None and vb is None:
            ib = idx_map[rb]
            g_mat[ib][ib] += cond
            rhs[ib] += cond * va

    sol = _solve_linear_system(g_mat, rhs)
    if sol is None:
        return {
            "has_high_v_path": True,
            "direct_short_v": None,
            "v_gpio_est": None,
            "provably_safe": False,
            "involved_resistors": involved_res,
        }

    v_gpio = sol[idx_map[gpio_root]]
    provably_safe = bool(reachable_low_rails and v_gpio <= _ESP32_ABS_MAX_GPIO_V)
    return {
        "has_high_v_path": True,
        "direct_short_v": None,
        "v_gpio_est": v_gpio,
        "provably_safe": provably_safe,
        "involved_resistors": involved_res,
    }


def evaluate_esp32_overvoltage_paths(
    *,
    netlist_obj: dict[str, Any] | None,
    is_classic_esp32: bool,
    netlist_idx: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Pre-check path-bound >3.6V classic ESP32 GPIO exposure BEFORE Zone A runs pull-up authorization.

    NEVER uses global `netlist["vcc_v"]`. Deduplicates pins/resistors and solves the COMPLETE connected
    resistor/jumper KCL network on each GPIO net before allowing a WARN downgrade.
    """
    out: dict[str, Any] = {
        "status": None,  # None | "FAIL" | "WARN"
        "has_overvoltage_fail": False,
        "cases": [],
        "fault_refs": set(),
        "fault_nets": set(),
        "warn_refs": set(),
        "warn_nets": set(),
        "netlist_idx": netlist_idx,
    }
    if not is_classic_esp32 or not isinstance(netlist_obj, dict):
        return out

    idx = netlist_idx if netlist_idx is not None else _build_netlist_index(netlist_obj)
    out["netlist_idx"] = idx
    esp_refs = _classic_esp32_refs(idx["comps_by_ref"], is_classic_esp32=is_classic_esp32)
    if not esp_refs:
        return out

    for mcu_ref in esp_refs:
        for pin_u, pin_nets in sorted(idx["comp_pin_nets"].get(mcu_ref, {}).items()):
            if pin_u in _POWER_PIN_NAMES:
                continue
            for net_key in sorted(pin_nets):
                net_eval = _solve_connected_resistor_network_for_gpio(net_key, idx)
                has_lv_shifter = _check_lv_side_level_shifter_on_net(net_key, idx)

                if not net_eval["has_high_v_path"]:
                    if has_lv_shifter:
                        out["cases"].append(
                            {
                                "status": "WARN",
                                "mcu_ref": mcu_ref,
                                "pin": pin_u,
                                "net": net_key,
                                "v_gpio_est": None,
                                "reason": f"{mcu_ref}.{pin_u}（網路 {net_key}）經由 LV 側電平轉換器與高壓側隔離，請確認實際供電與方向設定。",
                                "involved_refs": {mcu_ref},
                            }
                        )
                        out["warn_refs"].add(mcu_ref)
                        out["warn_nets"].add(net_key)
                    continue

                involved_refs = {mcu_ref} | set(net_eval["involved_resistors"])
                direct_short_v = net_eval["direct_short_v"]
                v_gpio_est = net_eval["v_gpio_est"]

                if direct_short_v is not None:
                    out["cases"].append(
                        {
                            "status": "FAIL",
                            "mcu_ref": mcu_ref,
                            "pin": pin_u,
                            "net": net_key,
                            "v_gpio_est": round(direct_short_v, 3),
                            "reason": (
                                f"{mcu_ref}.{pin_u} 直接（或經 0 Ω 跳線）連接至高於 3.6 V 的供電軌（{direct_short_v:g} V，網路 {net_key}），"
                                "超出經典 ESP32 絕對最大額定電壓 3.6 V（不耐 5 V）！"
                            ),
                            "involved_refs": involved_refs,
                        }
                    )
                    out["fault_refs"].update(involved_refs)
                    if net_key.upper() not in (_PWR_3V3_NETS | _GND_NETS):
                        out["fault_nets"].add(net_key)
                elif net_eval["provably_safe"] and v_gpio_est is not None:
                    out["cases"].append(
                        {
                            "status": "WARN",
                            "mcu_ref": mcu_ref,
                            "pin": pin_u,
                            "net": net_key,
                            "v_gpio_est": round(v_gpio_est, 3),
                            "reason": (
                                f"{mcu_ref}.{pin_u}（網路 {net_key}）接有高於 3.6 V 的電阻路徑，"
                                f"完整連通節點網路估算穩態電位約 {v_gpio_est:.2f} V（≤ 3.6 V），請實測分壓精度與負載效應。"
                            ),
                            "involved_refs": involved_refs,
                        }
                    )
                    out["warn_refs"].update(involved_refs)
                    out["warn_nets"].add(net_key)
                else:
                    est_txt = (
                        f"完整連通節點網路估算電位達 {v_gpio_est:.2f} V（> 3.6 V）"
                        if v_gpio_est is not None
                        else "存在未解析阻值或未隔離之 > 3.6 V 路徑"
                    )
                    res_names = "、".join(sorted(net_eval["involved_resistors"])) or net_key
                    out["cases"].append(
                        {
                            "status": "FAIL",
                            "mcu_ref": mcu_ref,
                            "pin": pin_u,
                            "net": net_key,
                            "v_gpio_est": round(v_gpio_est, 3) if v_gpio_est is not None else None,
                            "reason": (
                                f"{mcu_ref}.{pin_u}（網路 {net_key}）經已裝配元件 {res_names} 暴露於 > 3.6 V 電壓（{est_txt}），"
                                "超出經典 ESP32 3.6 V 絕對最大額定值！"
                            ),
                            "involved_refs": involved_refs,
                        }
                    )
                    out["fault_refs"].update(involved_refs)
                    if net_key.upper() not in (_PWR_3V3_NETS | _GND_NETS):
                        out["fault_nets"].add(net_key)

    if any(c["status"] == "FAIL" for c in out["cases"]):
        out["status"] = "FAIL"
        out["has_overvoltage_fail"] = True
    elif any(c["status"] == "WARN" for c in out["cases"]):
        out["status"] = "WARN"
    return out


def _eval_strapping_pins(
    *,
    code_info: dict[str, Any],
    netlist_obj: dict[str, Any] | None,
    idx: dict[str, Any],
    is_classic_esp32: bool,
) -> dict[str, Any] | None:
    """Rule 1: Classic ESP32 Strapping Pins (GPIO0, GPIO2, GPIO5, GPIO12, GPIO15)."""
    if not is_classic_esp32:
        return None

    fw_usages = [u for u in code_info.get("strapping_pin_usages", []) if u["gpio"] in ESP32_CLASSIC_STRAPPING_GPIOS]
    hard_fails: list[str] = []
    warns: list[str] = []
    fault_refs: set[str] = set()
    fault_nets: set[str] = set()
    warn_refs: set[str] = set()
    warn_nets: set[str] = set()

    if isinstance(netlist_obj, dict):
        esp_refs = _classic_esp32_refs(idx["comps_by_ref"], is_classic_esp32=is_classic_esp32)
        flash_v = netlist_obj.get("flash_voltage_v")
        efuse_3v3 = netlist_obj.get("efuse_vdd_sdio_3v3")

        for mcu_ref in esp_refs:
            for pin_u, pin_nets in sorted(idx["comp_pin_nets"].get(mcu_ref, {}).items()):
                m = _GPIO_PIN_RE.fullmatch(pin_u)
                if not m:
                    continue
                gpio_num = int(m.group(1))
                if gpio_num not in ESP32_CLASSIC_STRAPPING_GPIOS:
                    continue

                for net_key in sorted(pin_nets):
                    net_u = net_key.upper()
                    peers = idx["net_to_pins"].get(net_key, [])
                    direct_to_gnd = net_u in _GND_NETS
                    direct_to_3v3 = net_u in _PWR_3V3_NETS

                    # Populated momentary BOOT switch excludes non-direct-GND boot-net false positives ONLY (NEVER overrides direct GND short or unpopulated switch!)
                    has_populated_boot_switch = False
                    if gpio_num == 0 and not direct_to_gnd:
                        for pref, _ in peers:
                            if pref == mcu_ref:
                                continue
                            pcomp = idx["comps_by_ref"].get(pref, {})
                            if not _is_populated_comp(pcomp):
                                continue
                            pblob = f"{pref} {pcomp.get('part', '')} {pcomp.get('type', '')} {pcomp.get('note', '')}"
                            if _SWITCH_TOKEN_RE.search(pblob):
                                has_populated_boot_switch = True
                                break

                    pulled_to_gnd = direct_to_gnd
                    pulled_to_3v3 = direct_to_3v3
                    pull_res_refs: set[str] = set()
                    for pref, ppin in peers:
                        pcomp = idx["comps_by_ref"].get(pref)
                        if not pcomp or not _is_populated_comp(pcomp):
                            continue
                        ctype = str(pcomp.get("type", "")).lower()
                        if not (ctype == "resistor" or pref.startswith("R")):
                            continue
                        r_pins = idx["comp_pin_nets"].get(pref, {})
                        for rp, rns in r_pins.items():
                            if rp == ppin:
                                continue
                            for opp in rns:
                                opp_u = opp.upper()
                                if opp_u in _GND_NETS:
                                    pulled_to_gnd = True
                                    pull_res_refs.add(pref)
                                elif opp_u in _PWR_3V3_NETS:
                                    pulled_to_3v3 = True
                                    pull_res_refs.add(pref)

                    if gpio_num == 0 and (direct_to_gnd or (pulled_to_gnd and not has_populated_boot_switch)):
                        hard_fails.append(f"{mcu_ref}.GPIO0 在網路 {net_key} 被靜態硬拉低至 GND（無已裝配瞬動 BOOT 按鍵隔離），上電將鎖死下載模式")
                        fault_refs.update({mcu_ref} | pull_res_refs)
                        if net_u not in (_PWR_3V3_NETS | _GND_NETS):
                            fault_nets.add(net_key)
                    elif gpio_num == 12 and pulled_to_3v3:
                        if flash_v == 3.3 and efuse_3v3 is False:
                            hard_fails.append(
                                f"{mcu_ref}.GPIO12 在 3.3 V Flash 且 eFuse VDD_SDIO 未燒錄條件下被靜態拉高至 3V3（網路 {net_key}），將把 VDD_SDIO 切為 1.8 V 導致開機失敗"
                            )
                            fault_refs.update({mcu_ref} | pull_res_refs)
                            if net_u not in (_PWR_3V3_NETS | _GND_NETS):
                                fault_nets.add(net_key)
                        else:
                            warns.append(
                                f"{mcu_ref}.GPIO12（MTDI）於網路 {net_key} 偵測到上拉至 3V3；請核實模組 Flash 電壓（3.3 V vs 1.8 V）及是否已燒錄 VDD_SDIO eFuse"
                            )
                            warn_refs.update({mcu_ref} | pull_res_refs)
                            if net_u not in (_PWR_3V3_NETS | _GND_NETS):
                                warn_nets.add(net_key)
                    elif gpio_num in (2, 5, 15) and (pulled_to_gnd or pulled_to_3v3):
                        warns.append(
                            f"{mcu_ref}.GPIO{gpio_num} 為經典 ESP32 Strapping 腳位且接有靜態偏置（網路 {net_key}），請確認重設瞬間電平與開機模式相容"
                        )
                        warn_refs.update({mcu_ref} | pull_res_refs)
                        if net_u not in (_PWR_3V3_NETS | _GND_NETS):
                            warn_nets.add(net_key)

    if fw_usages and not hard_fails:
        pins_used = sorted({u["gpio"] for u in fw_usages})
        warns.append(
            f"韌體使用經典 ESP32 Strapping 腳位（{', '.join(f'GPIO{p}' for p in pins_used)}），"
            "上電／重設瞬間外部電平會影響開機模式與 Flash 電壓（VDD_SDIO eFuse），請確認外部上／下拉設計"
        )

    if not hard_fails and not warns:
        return None
    status = "FAIL" if hard_fails else "WARN"
    return {
        "status": status,
        "detail": "；".join(hard_fails + warns) + "。",
        "configured": ", ".join(f"GPIO{p}" for p in sorted({u["gpio"] for u in fw_usages})) or "Netlist Strapping Pin",
        "first_fw": fw_usages[0] if fw_usages else None,
        "fault_refs": fault_refs,
        "fault_nets": fault_nets,
        "warn_refs": warn_refs,
        "warn_nets": warn_nets,
    }


def _eval_adc2_wifi_conflict(
    *,
    code_info: dict[str, Any],
    is_classic_esp32: bool,
) -> dict[str, Any] | None:
    """Rule 2: Classic ESP32 ADC2 + Active Wi-Fi Conflict (function-scoped & Wi-Fi-stop aware temporal overlap)."""
    if not is_classic_esp32:
        return None
    wifi_starts = code_info.get("wifi_active_starts") or []
    wifi_stops = code_info.get("wifi_stops") or []
    adc2_reads = code_info.get("adc2_reads") or []
    if not wifi_starts or not adc2_reads:
        return None

    uncond_wifi = [w for w in wifi_starts if not w.get("conditional")]
    # Unconditional stops OR reachable non-dead `possible_stop` events (e.g. `maybeStop(pin)` or exhaustive `if/else`
    # where every arm stopped before a conditional restart) prevent falsely proving runtime overlap (`WARN`),
    # while statically dead stops (`if (false) WiFi.mode(WIFI_OFF)`, `if (false) doStop();`, uninvoked lambdas)
    # NEVER carry `possible_stop` and strictly retain `FAIL`!
    effective_stops = [s for s in wifi_stops if not s.get("conditional") or s.get("possible_stop")]
    uncond_adc2 = [a for a in adc2_reads if not a.get("conditional")]

    def _pos(ev: dict[str, Any]) -> tuple[int, int]:
        return (int(ev.get("line", 0)), int(ev.get("col", 0)))

    def _same_func(a: dict[str, Any], b: dict[str, Any]) -> bool:
        return (
            a.get("file") == b.get("file")
            and a.get("scope") == b.get("scope")
            and int(a.get("scope_id", 0)) == int(b.get("scope_id", 0))
            and int(a.get("scope_id", 0)) > 0
        )

    def _has_stop_between(w: dict[str, Any], a: dict[str, Any]) -> bool:
        return any(_same_func(s, w) and _pos(w) < _pos(s) < _pos(a) for s in effective_stops)

    def _setup_leaves_wifi_active() -> bool:
        setup_starts = [w for w in uncond_wifi if w["scope"] == "setup"]
        if not setup_starts:
            return False
        latest_start = max(setup_starts, key=_pos)
        return not any(_same_func(s, latest_start) and _pos(s) > _pos(latest_start) for s in effective_stops)

    proven_overlap = False
    # Case A: setup() unconditionally leaves Wi-Fi active, and loop() unconditionally reads ADC2 before any effective Wi-Fi radio stop
    if _setup_leaves_wifi_active():
        for a in uncond_adc2:
            if a["scope"] == "loop":
                stopped_before = any(_same_func(s, a) and _pos(s) < _pos(a) for s in effective_stops)
                if not stopped_before:
                    proven_overlap = True
                    break

    # Case B: Same exact function definition (by unique scope_id!) with unconditional Wi-Fi start before ADC2 read
    #         (no intervening effective radio stop), OR loop() wrap-around where loop() unconditionally reads ADC2
    #         and later starts Wi-Fi with NO effective radio stop after start or before read!
    if not proven_overlap:
        for w in uncond_wifi:
            if w["scope"] == "global":
                continue
            for a in uncond_adc2:
                if not _same_func(w, a):
                    continue
                if _pos(a) > _pos(w):
                    if not _has_stop_between(w, a):
                        proven_overlap = True
                        break
                elif w["scope"] == "loop" and _pos(a) < _pos(w):
                    stopped_after_start = any(_same_func(s, w) and _pos(s) > _pos(w) for s in effective_stops)
                    stopped_before_adc = any(_same_func(s, a) and _pos(s) < _pos(a) for s in effective_stops)
                    if not stopped_after_start and not stopped_before_adc:
                        proven_overlap = True
                        break
            if proven_overlap:
                break

    first_w = wifi_starts[0]
    first_a = adc2_reads[0]
    pin_txt = f"GPIO{first_a['gpio']}" if first_a.get("gpio") is not None else f"ADC2_CHANNEL_{first_a['channel']}"
    if proven_overlap:
        detail = (
            f"經典 ESP32 同時啟用 Wi-Fi（{first_w['token']} @ L{first_w['line']}）並於啟用後執行 ADC2 讀取"
            f"（{first_a['token']} → {pin_txt} @ L{first_a['line']}）；Wi-Fi 運作期間硬體佔用 ADC2，將導致讀取失敗，請改用 ADC1（GPIO32–39）。"
        )
        status = "FAIL"
    else:
        detail = (
            f"偵測到經典 ESP32 同時含 Wi-Fi 啟動（{first_w['token']} @ L{first_w['line']}）與 ADC2 讀取（{first_a['token']} → {pin_txt} @ L{first_a['line']}），"
            "但依靜態控制流（例如於 Wi-Fi 啟動前讀取、先停止 Wi-Fi 或位於不同函式／條件分支）未能證明兩者同時運作重疊；若於 Wi-Fi 運作時呼叫將失敗，建議改用 ADC1（GPIO32–39）。"
        )
        status = "WARN"

    return {
        "status": status,
        "detail": detail,
        "configured": f"{first_w['token']} + {first_a['token']} ({pin_txt})",
        "first_adc2": first_a,
    }


def _eval_uart_wiring_and_baud(
    *,
    code_info: dict[str, Any],
    netlist_obj: dict[str, Any] | None,
    idx: dict[str, Any],
) -> dict[str, Any] | None:
    """Rule 3: UART TX↔TX contention (FAIL only on >=2 DISTINCT components with push_pull + active_tx=True), RX↔RX/GND WARN, baud sanity."""
    uart_bauds = code_info.get("uart_bauds") or []
    fails: list[str] = []
    warns: list[str] = []
    fault_refs: set[str] = set()
    fault_nets: set[str] = set()
    warn_refs: set[str] = set()
    warn_nets: set[str] = set()
    has_uart_netlist = False

    # Firmware baud sanity (Serial.begin(0) is explicitly ALLOWED for ESP32 auto-baud!)
    for ub in uart_bauds:
        baud = ub["baud"]
        if baud < 0:
            fails.append(f"韌體 {ub['file']}:L{ub['line']} 設定負數 UART 鮑率（{ub['token']} = {baud}）")
        elif baud > _UART_MAX_REASONABLE_BAUD:
            warns.append(f"韌體 {ub['file']}:L{ub['line']} UART 鮑率過高（{baud} bps > 5 Mbps），請確認目標晶片與周邊支援度")

    # Netlist UART TX/RX/common-GND topology (type-safe & deduplicated per distinct component ref)
    if isinstance(netlist_obj, dict):
        comps_by_ref = idx["comps_by_ref"]
        uart_peer_refs: set[str] = set()

        for net_key, pins in sorted(idx["net_to_pins"].items()):
            tx_peers = [(ref_u, pin_u) for ref_u, pin_u in pins if pin_u in _UART_TX_PINS]
            rx_peers = [(ref_u, pin_u) for ref_u, pin_u in pins if pin_u in _UART_RX_PINS]
            if tx_peers or rx_peers:
                has_uart_netlist = True
                uart_peer_refs.update(ref_u for ref_u, _ in tx_peers + rx_peers)

            distinct_tx_refs = sorted({ref_u for ref_u, _ in tx_peers})
            if len(distinct_tx_refs) >= 2:
                # Require >= 2 DISTINCT components each explicitly declaring drive_mode=="push_pull" AND active_tx is True!
                confirmed_active_tx_refs: set[str] = set()
                for ref_u, pin_u in tx_peers:
                    comp = comps_by_ref.get(ref_u, {})
                    raw_pins_meta = comp.get("pins")
                    raw_pin_entry = raw_pins_meta.get(pin_u) if isinstance(raw_pins_meta, dict) else None
                    pin_meta = raw_pin_entry if isinstance(raw_pin_entry, dict) else {}
                    drive_mode = str(pin_meta.get("drive_mode") or comp.get("drive_mode") or "").strip().lower()
                    active_tx = pin_meta.get("active_tx") if "active_tx" in pin_meta else comp.get("active_tx")
                    if drive_mode == "push_pull" and active_tx is True:
                        confirmed_active_tx_refs.add(ref_u)
                if len(confirmed_active_tx_refs) >= 2:
                    fails.append(
                        f"UART 網路 {net_key} 連接兩個已確認同時主動推挽輸出的 TX 腳位（{' / '.join(sorted(confirmed_active_tx_refs))}），存在 TX↔TX 匯流排爭用衝突"
                    )
                    fault_refs.update(confirmed_active_tx_refs)
                    if net_key.upper() not in (_PWR_3V3_NETS | _GND_NETS):
                        fault_nets.add(net_key)
                else:
                    warns.append(
                        f"UART 網路 {net_key} 連接多個 TX 標記腳位（{' / '.join(distinct_tx_refs)}），但尚未確認兩端同時為主動推挽驅動（或可能為絲印交叉標記），請確認 TX↔RX 接法與驅動狀態"
                    )
                    warn_refs.update(distinct_tx_refs)
                    if net_key.upper() not in (_PWR_3V3_NETS | _GND_NETS):
                        warn_nets.add(net_key)

            distinct_rx_refs = sorted({ref_u for ref_u, _ in rx_peers})
            if len(distinct_rx_refs) >= 2:
                warns.append(
                    f"UART 網路 {net_key} 連接多個 RX 腳位（{' / '.join(distinct_rx_refs)}），若非被動監聽請確認是否誤將 TX/RX 接反"
                )
                warn_refs.update(distinct_rx_refs)
                if net_key.upper() not in (_PWR_3V3_NETS | _GND_NETS):
                    warn_nets.add(net_key)

        if len(uart_peer_refs) >= 2:
            with_gnd = [
                r for r in sorted(uart_peer_refs)
                if any(n.upper() in _GND_NETS for n in idx["comp_nets"].get(r, set()))
            ]
            without_gnd = [r for r in sorted(uart_peer_refs) if r not in with_gnd]
            if with_gnd and without_gnd:
                warns.append(
                    f"UART 通訊端點 {', '.join(without_gnd)} 未於網表中連至共同 GND（對端 {', '.join(with_gnd)} 有 GND），請確認是否共地或刻意採光耦隔離"
                )
                warn_refs.update(without_gnd)

    if not fails and not warns:
        if uart_bauds and not has_uart_netlist:
            b0 = uart_bauds[0]
            auto_note = "（0 bps 為 ESP32 自動鮑率偵測合法值）" if b0["baud"] == 0 else ""
            return {
                "status": "PENDING",
                "detail": f"已抽出韌體 UART 鮑率 {b0['baud']} bps{auto_note}，尚缺 UART TX/RX/GND 網表接線證據，維持 PENDING。",
                "configured": f"{b0['port']}={b0['baud']} bps",
                "first_uart": b0,
                "fault_refs": set(),
                "fault_nets": set(),
                "warn_refs": set(),
                "warn_nets": set(),
            }
        return None

    status = "FAIL" if fails else "WARN"
    return {
        "status": status,
        "detail": "；".join(fails + warns) + "。",
        "configured": f"{uart_bauds[0]['port']}={uart_bauds[0]['baud']} bps" if uart_bauds else "UART Netlist",
        "first_uart": uart_bauds[0] if uart_bauds else None,
        "fault_refs": fault_refs,
        "fault_nets": fault_nets,
        "warn_refs": warn_refs,
        "warn_nets": warn_nets,
    }


def append_ee_beginner_findings(
    *,
    ledger: EvidenceLedger,
    code_info: dict[str, Any],
    circuit_info: dict[str, Any],
    netlist_obj: dict[str, Any] | None,
    overvoltage_eval: dict[str, Any],
    is_classic_esp32: bool,
) -> dict[str, Any]:
    """Evaluate all 4 beginner EE rules onto the SAME shared EvidenceLedger & shared netlist index."""
    findings: list[DeterministicFinding] = []
    causal_chain: list[WhatIfCausalItem] = []
    actions: list[RecommendedAction] = []
    follow_ups: list[FollowUpQuestion] = []
    fault_refs: set[str] = set()
    fault_nets: set[str] = set()
    warn_refs: set[str] = set()
    warn_nets: set[str] = set()

    # Reuse the single normalized netlist index built during pre-solver over-voltage evaluation
    shared_idx = overvoltage_eval.get("netlist_idx")
    if shared_idx is None:
        shared_idx = _build_netlist_index(netlist_obj)

    # Rule 4: Classic ESP32 Path-Bound GPIO Over-Voltage (> 3.6 V)
    if overvoltage_eval.get("status") in ("FAIL", "WARN"):
        ov_status = overvoltage_eval["status"]
        cases = overvoltage_eval["cases"]
        fault_refs.update(overvoltage_eval["fault_refs"])
        fault_nets.update(overvoltage_eval["fault_nets"])
        warn_refs.update(overvoltage_eval["warn_refs"])
        warn_nets.update(overvoltage_eval["warn_nets"])
        ev_ov_cir = ledger.add(
            category="confirmed_fact",
            source_type="circuit",
            location=circuit_info.get("source_name") or "netlist.json",
            source_tier="project_source",
            summary="；".join(c["reason"] for c in cases[:3]),
        )
        ev_ov_ds = ledger.add(
            category="confirmed_fact",
            source_type="datasheet",
            location=OFFICIAL_CITATIONS_BY_DOC_ID["DS-ESP32-ABS-MAX"]["location"],
            source_tier="official_datasheet",
            summary="Espressif ESP32 Series Datasheet v5.3 §5.1 Table 5-1 (p.51) & §5.3 Table 5-3 (p.52)：電源域上限 3.6 V、GPIO 高電位輸入上限 VDD + 0.3 V（不耐 5 V），超壓可能永久損毀晶片。",
        )
        worst_case = next((c for c in cases if c["status"] == "FAIL"), cases[0])
        measured_txt = (
            f"{worst_case['v_gpio_est']:g} V ({worst_case['mcu_ref']}.{worst_case['pin']} @ {worst_case['net']})"
            if worst_case.get("v_gpio_est") is not None
            else f"> 3.6 V ({worst_case['mcu_ref']}.{worst_case['pin']} @ {worst_case['net']})"
        )
        findings.append(
            DeterministicFinding(
                rule="esp32_gpio_overvoltage_check",
                label="經典 ESP32 GPIO 路徑過壓保護檢查 (Abs Max ≤ 3.6 V)",
                status=ov_status,
                measured=measured_txt,
                limit="≤ 3.6 V (ESP32 絕對最大額定，不耐 5 V)",
                detail="；".join(c["reason"] for c in cases[:3]),
                evidence_ids=[ev_ov_cir, ev_ov_ds],
            )
        )
        if ov_status == "FAIL":
            causal_chain.append(
                WhatIfCausalItem(
                    cause=f"經典 ESP32 {worst_case['mcu_ref']}.{worst_case['pin']}（網路 {worst_case['net']}）暴露於 > 3.6 V 未隔離路徑",
                    effect="超過 ESP32 IO 保護二極體與 3.6 V 絕對最大額定電壓",
                    consequence="可能造成 GPIO 灌電流異常或永久燒毀 MCU",
                    severity="high",
                )
            )
            actions.append(
                RecommendedAction(
                    priority=1,
                    domain="hardware",
                    action=(
                        f"【安全停機】請立即斷電並斷開 {worst_case['mcu_ref']}.{worst_case['pin']}（網路 {worst_case['net']}）之 > 3.6 V 連接，"
                        "改經雙向電平轉換器（確認 ESP32 接 LV 側且無多餘 5 V 上拉）或驗證完整分壓網路 V_gpio ≤ 3.6 V 後才可重新上電"
                    ),
                    rationale="ESP32 GPIO 絕對最大額定電壓為 3.6 V（不耐 5 V）；隔離過壓路徑前禁止帶電量測或修改上拉電阻。",
                    evidence_ids=[ev_ov_cir, ev_ov_ds],
                    target_label="ESP32 GPIO 過壓保護",
                )
            )
            follow_ups.append(
                FollowUpQuestion(
                    id="q_esp32_overvoltage",
                    question=f"請立即確認 {worst_case['mcu_ref']}.{worst_case['pin']}（網路 {worst_case['net']}）是否已斷電並移除 > 3.6 V 直連／上拉路徑？",
                    why_needed="ESP32 腳位不耐 5 V，未隔離過壓路徑前必須封鎖硬體上拉變更並優先避免燒毀 MCU。",
                    suggested_options=[
                        "已斷電並將該上拉改接 3V3／加入電平轉換器（LV 側）",
                        "尚未斷開，需先排查實體 5 V 連接",
                    ],
                    target_layer=2,
                )
            )

    # Rule 1: Classic ESP32 Strapping Pins
    strap_res = _eval_strapping_pins(
        code_info=code_info,
        netlist_obj=netlist_obj,
        idx=shared_idx,
        is_classic_esp32=is_classic_esp32,
    )
    if strap_res is not None:
        fault_refs.update(strap_res["fault_refs"])
        fault_nets.update(strap_res["fault_nets"])
        warn_refs.update(strap_res["warn_refs"])
        warn_nets.update(strap_res["warn_nets"])
        fw0 = strap_res["first_fw"]
        ev_strap_src = ledger.add(
            category="confirmed_fact",
            source_type="code" if fw0 and strap_res["status"] == "WARN" and not strap_res["warn_refs"] else "circuit",
            location=(f"{fw0['file']}:L{fw0['line']}" if fw0 else (circuit_info.get("source_name") or "netlist.json")),
            source_tier="project_source",
            summary=strap_res["detail"],
            highlight_target=CodeLineHighlight(file=fw0["file"], line=fw0["line"]) if fw0 else None,
        )
        ev_strap_ds = ledger.add(
            category="confirmed_fact",
            source_type="datasheet",
            location=OFFICIAL_CITATIONS_BY_DOC_ID["DS-ESP32-STRAPPING"]["location"],
            source_tier="official_datasheet",
            summary="ESP32 Series Datasheet v5.3 §3 Table 3-1 (p.22)：經典 ESP32 Strapping 腳位為 GPIO0、GPIO2、GPIO5、GPIO12（MTDI）、GPIO15（MTDO），於重設鎖存開機模式與 Flash 電壓（受 VDD_SDIO eFuse 影響）。",
        )
        findings.append(
            DeterministicFinding(
                rule="esp32_strapping_pin_check",
                label="經典 ESP32 Strapping 開機腳位檢查 (GPIO0/2/5/12/15)",
                status=strap_res["status"],
                configured=strap_res["configured"],
                expected="重設瞬間不與正常 SPI Flash 開機電平衝突",
                detail=strap_res["detail"],
                evidence_ids=[ev_strap_src, ev_strap_ds],
            )
        )

    # Rule 2: Classic ESP32 ADC2 + Active Wi-Fi Conflict
    adc2_res = _eval_adc2_wifi_conflict(code_info=code_info, is_classic_esp32=is_classic_esp32)
    if adc2_res is not None:
        a0 = adc2_res["first_adc2"]
        ev_adc2_code = ledger.add(
            category="confirmed_fact",
            source_type="code",
            location=f"{a0['file']}:L{a0['line']}",
            source_tier="project_source",
            summary=adc2_res["detail"],
            highlight_target=CodeLineHighlight(file=a0["file"], line=a0["line"]),
        )
        ev_adc2_ds = ledger.add(
            category="confirmed_fact",
            source_type="datasheet",
            location=OFFICIAL_CITATIONS_BY_DOC_ID["DS-ESP32-ADC2-WIFI"]["location"],
            source_tier="official_datasheet",
            summary="Espressif ESP-IDF ESP32 ADC API Reference：Wi-Fi 驅動運作時佔用 ADC2，禁止於啟用 Wi-Fi 後同時使用 ADC2；請改接至 ADC1（GPIO32–39）。",
        )
        findings.append(
            DeterministicFinding(
                rule="esp32_adc2_wifi_conflict",
                label="經典 ESP32 ADC2 與 Wi-Fi 硬體資源衝突檢查",
                status=adc2_res["status"],
                configured=adc2_res["configured"],
                expected="Wi-Fi 啟用時改用 ADC1 (GPIO32–39)",
                detail=adc2_res["detail"],
                evidence_ids=[ev_adc2_code, ev_adc2_ds],
            )
        )

    # Rule 3: UART Wiring (TX↔TX / RX↔RX / Common GND) & Baud Sanity
    uart_res = _eval_uart_wiring_and_baud(code_info=code_info, netlist_obj=netlist_obj, idx=shared_idx)
    if uart_res is not None:
        fault_refs.update(uart_res["fault_refs"])
        fault_nets.update(uart_res["fault_nets"])
        warn_refs.update(uart_res["warn_refs"])
        warn_nets.update(uart_res["warn_nets"])
        u0 = uart_res["first_uart"]
        ev_uart_src = ledger.add(
            category="confirmed_fact",
            source_type="code" if (u0 and not uart_res["fault_refs"] and not uart_res["warn_refs"]) else "circuit",
            location=(f"{u0['file']}:L{u0['line']}" if u0 else (circuit_info.get("source_name") or "netlist.json")),
            source_tier="project_source",
            summary=uart_res["detail"],
            highlight_target=CodeLineHighlight(file=u0["file"], line=u0["line"]) if u0 else None,
        )
        ev_uart_ds = ledger.add(
            category="confirmed_fact",
            source_type="datasheet",
            location=OFFICIAL_CITATIONS_BY_DOC_ID["DS-UART-WIRING"]["location"],
            source_tier="official_datasheet",
            summary="Espressif ESP-IDF ESP32 UART API Reference：UART 雙向通訊須採用 TX↔RX 交叉連接、建立共同 GND 參考電位（除非明確隔離），並設定雙方一致的合法鮑率。",
        )
        findings.append(
            DeterministicFinding(
                rule="uart_wiring_and_baud_check",
                label="UART 接線（TX/RX／共地）與鮑率合理性檢查",
                status=uart_res["status"],
                configured=uart_res["configured"],
                expected="TX↔RX 交叉接線、共地 GND 與合法鮑率",
                detail=uart_res["detail"],
                evidence_ids=[ev_uart_src, ev_uart_ds],
            )
        )

    return {
        "findings": findings,
        "causal_chain": causal_chain,
        "actions": actions,
        "follow_ups": follow_ups,
        "fault_refs": fault_refs,
        "fault_nets": fault_nets,
        "warn_refs": warn_refs,
        "warn_nets": warn_nets,
    }
