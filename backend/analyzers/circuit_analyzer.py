"""[B10] Deterministic Hardware Netlist & EDA Topology Analyzer.

- ID: B10 | Job: Parse netlist.json (Zone A I2C pull-up/SDO/Cb, Zone B pinmap, Zone C CAN 120Ω, Zone D MOSFET)
- Depends on: B04 (schemas), B07 (units)
- Test: pytest tests/test_i2c_pipeline.py -v
"""

from __future__ import annotations

import json
import re
from typing import Any

from analyzers.units import parse_7bit_i2c_addr, parse_capacitance_farad, parse_resistance_ohm
from context.schemas import HardwareFilePayload
from engineering.physics import calc_i2c_sink_current_ma

_GPIO_RE = re.compile(r"GPIO(\d{1,2})\b", re.IGNORECASE)
_PWR_NETS = frozenset({"3V3", "VDD", "VCC", "VDDIO"})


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


def normalize_hardware_files(
    hardware_files: list[dict[str, Any] | HardwareFilePayload],
) -> list[HardwareFilePayload]:
    """Single-source-of-truth hardware_files normalization matching pipeline.py (preserves Pydantic defaults like kind='netlist')."""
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


def extract_parsed_netlist(
    hardware_files: list[HardwareFilePayload],
    netlist_json: dict[str, Any] | str | None,
) -> tuple[dict[str, Any] | None, str | None, list[str]]:
    """Single-source-of-truth netlist.json extraction shared by circuit_analyzer and circuit_graph."""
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

    for hf in hardware_files:
        if hf.parse_status in ("unsupported", "unparsed"):
            continue
        if hf.kind == "netlist" or hf.name.lower().endswith(".json"):
            if hf.content and hf.content.strip():
                try:
                    parsed = json.loads(hf.content.lstrip("\ufeff"))
                    if has_netlist_topology(parsed):
                        return parsed, hf.name, warnings
                    warnings.append(f"硬體檔 {hf.name} 未包含有效 components 或 nets 拓撲。")
                except json.JSONDecodeError:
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
    qa_blob = " ".join(str(v) for v in qa.values()).lower()

    result: dict[str, Any] = {
        "has_netlist": netlist is not None,
        "has_i2c_pullup_topology": False,
        "has_sda_pullup_net": False,
        "has_scl_pullup_net": False,
        "sda_pullup_complete": False,
        "scl_pullup_complete": False,
        "has_pin_net_conflict": False,
        "pin_net_conflicts": [],
        "has_can_topology": False,
        "source_name": source_name or "user_qa",
        "vcc_v": 3.3,
        "vcc_explicit": False,
        "sensor_expected_i2c_addr": None,
        "sdo_connection": None,
        "pullup_ohm": None,
        "pullup_populated": None,
        "pullup_ref": None,
        "pullup_sink_ma": None,
        "pullup_sink_ma_exact": None,
        "sda_pullup_ohms": [],
        "scl_pullup_ohms": [],
        "bus_cap_f": None,
        "can_terminations_ohm": [],
        "mosfet_part": None,
        "wired_output_gpios": [],
        "components_count": 0,
        "nets_count": 0,
        "warnings": warnings,
    }

    if netlist is not None:
        vcc = netlist.get("vcc_v")
        if isinstance(vcc, (int, float)) and not isinstance(vcc, bool) and 0 < vcc <= 48:
            result["vcc_v"] = float(vcc)
            result["vcc_explicit"] = True

        components = netlist.get("components") if isinstance(netlist.get("components"), list) else []
        nets = netlist.get("nets") if isinstance(netlist.get("nets"), dict) else {}
        result["components_count"] = len(components)
        result["nets_count"] = len(nets)

        # Build full physical pin -> net lookup & detect one-pin-on-multiple-nets contradictions
        comp_nets: dict[str, set[str]] = {}
        comp_pin_nets: dict[str, dict[str, set[str]]] = {}
        comp_has_pinless: set[str] = set()
        pin_to_nets: dict[str, set[str]] = {}
        upper_nets: set[str] = set()
        for net_name, pins in nets.items():
            if not isinstance(net_name, str) or not net_name.strip() or not isinstance(pins, list):
                continue
            net_upper = net_name.strip().upper()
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
                if pin_u:
                    full_pin_key = f"{ref_u}.{pin_u}"
                    pin_to_nets.setdefault(full_pin_key, set()).add(net_upper)
                    comp_pin_nets.setdefault(ref_u, {}).setdefault(pin_u, set()).add(net_upper)
                else:
                    comp_has_pinless.add(ref_u)
                    pin_to_nets.setdefault(ref_u, set()).add(net_upper)
                # Detect SDO tied to GND or 3V3/VDD
                if pin_u == "SDO":
                    if net_upper in ("GND", "VSS"):
                        result["sdo_connection"] = "GND"
                        result["sensor_expected_i2c_addr"] = "0x76"
                    elif net_upper in _PWR_NETS:
                        result["sdo_connection"] = "VDD"
                        result["sensor_expected_i2c_addr"] = "0x77"
                # Detect Zone B GPIO wiring on output / LED / load nets
                if net_upper in ("PIN_SIG", "LED", "LED_OUT", "LOAD", "PWM_OUT", "MOS_G"):
                    gm = _GPIO_RE.search(pin_str)
                    if gm:
                        result["wired_output_gpios"].append({"net": net_name, "gpio": int(gm.group(1)), "pin": pin_str})

        pin_net_conflicts = [
            {"pin": pkey, "nets": sorted(p_nets)}
            for pkey, p_nets in sorted(pin_to_nets.items())
            if len(p_nets) > 1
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
            populated_known = isinstance(raw_populated, bool)
            populated = raw_populated if populated_known else True
            attached_nets = comp_nets.get(ref_u, set())

            if ctype == "sensor" or "bme280" in part.lower() or "bmp280" in part.lower():
                if comp.get("default_i2c_addr") and result["sensor_expected_i2c_addr"] is None:
                    strict_addr = parse_7bit_i2c_addr(comp.get("default_i2c_addr"))
                    if strict_addr:
                        result["sensor_expected_i2c_addr"] = strict_addr
                if comp.get("sdo_pin"):
                    sdo_val = str(comp["sdo_pin"]).upper()
                    if sdo_val in ("GND", "VSS"):
                        result["sdo_connection"] = "GND"
                        result["sensor_expected_i2c_addr"] = "0x76"
                    elif sdo_val in _PWR_NETS:
                        result["sdo_connection"] = "VDD"
                        result["sensor_expected_i2c_addr"] = "0x77"

            if ctype == "resistor" or ref_u.startswith("R"):
                ohm = parse_resistance_ohm(part)
                pin_map = comp_pin_nets.get(ref_u, {})
                pwr_pins = {p for p, ns in pin_map.items() if ns & _PWR_NETS}
                sda_pins = {p for p, ns in pin_map.items() if "SDA" in ns}
                scl_pins = {p for p, ns in pin_map.items() if "SCL" in ns}
                res_has_pin_conflict = any(len(ns) > 1 for ns in pin_map.values()) or (ref_u in comp_has_pinless)
                # A single discrete 2-terminal resistor can NEVER serve as two independent SDA & SCL pull-up branches
                shared_single_resistor_i2c = bool(sda_pins) and bool(scl_pins)
                has_pwr = any(pwr in attached_nets for pwr in _PWR_NETS)
                wired_sda = "SDA" in attached_nets and has_pwr
                wired_scl = "SCL" in attached_nets and has_pwr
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
                    result["pullup_ref"] = ref
                    result["pullup_populated"] = bool(populated)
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
                        else:
                            sda_has_explicit_unpop = True
                            sda_pullup_refs.add(ref_u)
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
                        else:
                            scl_has_explicit_unpop = True
                            scl_pullup_refs.add(ref_u)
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

            if ctype in ("mosfet", "nmos", "transistor") or any(k in part.lower() for k in ("irf540", "ao3400", "irlz")):
                result["mosfet_part"] = part

        # Store exact SDA/SCL pull-up lists and unrounded worst-case sink current for safety-gate math
        result["sda_pullup_ohms"] = list(sda_pullup_ohms)
        result["scl_pullup_ohms"] = list(scl_pullup_ohms)
        eq_candidates: list[float] = []
        for group in (sda_pullup_ohms, scl_pullup_ohms):
            if group:
                inv = sum(1.0 / r for r in group if r > 0)
                if inv > 0:
                    eq_candidates.append(1.0 / inv)
        if eq_candidates:
            worst_eq_ohm = min(eq_candidates)
            exact_ma = calc_i2c_sink_current_ma(result["vcc_v"], worst_eq_ohm)
            result["pullup_ohm"] = round(worst_eq_ohm, 2)
            result["pullup_sink_ma_exact"] = exact_ma
            result["pullup_sink_ma"] = round(exact_ma, 2)
        elif result["pullup_ohm"] is not None:
            exact_ma = calc_i2c_sink_current_ma(result["vcc_v"], result["pullup_ohm"])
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

    # Supplement missing fields from explicit user QA answers (Layer 2 progressive intake)
    if result["sensor_expected_i2c_addr"] is None and qa_blob:
        if "sdo=gnd" in qa_blob or "0x76" in qa_blob:
            result["sdo_connection"] = "GND"
            result["sensor_expected_i2c_addr"] = "0x76"
        elif "sdo=vdd" in qa_blob or "sdo=3v3" in qa_blob:
            result["sdo_connection"] = "VDD"
            result["sensor_expected_i2c_addr"] = "0x77"

    if result["pullup_ohm"] is None and qa_blob:
        if "open" in qa_blob or "未接外部上拉" in qa_blob or "無上拉" in qa_blob:
            result["pullup_populated"] = False
        elif "47k" in qa_blob:
            result["pullup_populated"] = True
            result["pullup_ohm"] = 47_000.0
        elif "4.7k" in qa_blob or "4k7" in qa_blob:
            result["pullup_populated"] = True
            result["pullup_ohm"] = 4_700.0
        elif "10k" in qa_blob:
            result["pullup_populated"] = True
            result["pullup_ohm"] = 10_000.0

    if result["bus_cap_f"] is None and qa_blob:
        if "470pf" in qa_blob:
            result["bus_cap_f"] = 470e-12
        elif "220pf" in qa_blob:
            result["bus_cap_f"] = 220e-12

    return result
