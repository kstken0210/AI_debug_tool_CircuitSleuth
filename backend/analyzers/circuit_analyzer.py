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


def _has_topology(obj: Any) -> bool:
    """Require actual non-empty components or nets before marking a netlist as parsed topology."""
    if not isinstance(obj, dict):
        return False
    comps = obj.get("components")
    nets = obj.get("nets")
    return (isinstance(comps, list) and len(comps) > 0) or (isinstance(nets, dict) and len(nets) > 0)


def _extract_netlist_objects(
    hardware_files: list[HardwareFilePayload],
    netlist_json: dict[str, Any] | str | None,
) -> tuple[dict[str, Any] | None, str | None, list[str]]:
    warnings: list[str] = []
    if isinstance(netlist_json, dict) and netlist_json:
        if _has_topology(netlist_json):
            return netlist_json, "netlist.json", warnings
        warnings.append("提供的 netlist_json 未包含有效 components 或 nets 拓撲，已忽略不完整網表。")
    if isinstance(netlist_json, str) and netlist_json.strip():
        try:
            parsed = json.loads(netlist_json)
            if _has_topology(parsed):
                return parsed, "netlist.json", warnings
            warnings.append("提供的 netlist_json 未包含有效 components 或 nets 拓撲。")
        except json.JSONDecodeError:
            warnings.append("提供的 netlist_json 格式無法解析為 JSON 物件。")

    for hf in hardware_files:
        if hf.kind == "netlist" or hf.name.lower().endswith(".json"):
            if hf.content and hf.content.strip():
                try:
                    parsed = json.loads(hf.content)
                    if _has_topology(parsed):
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
) -> dict[str, Any]:
    """Extract deterministic electrical topology from netlist.json and user QA answers."""
    netlist, source_name, warnings = _extract_netlist_objects(hardware_files, netlist_json)
    qa = qa_answers or {}
    qa_blob = " ".join(str(v) for v in qa.values()).lower()

    result: dict[str, Any] = {
        "has_netlist": netlist is not None,
        "has_i2c_pullup_topology": False,
        "has_sda_pullup_net": False,
        "has_scl_pullup_net": False,
        "has_can_topology": False,
        "source_name": source_name or "user_qa",
        "vcc_v": 3.3,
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

        components = netlist.get("components") if isinstance(netlist.get("components"), list) else []
        nets = netlist.get("nets") if isinstance(netlist.get("nets"), dict) else {}
        result["components_count"] = len(components)
        result["nets_count"] = len(nets)

        # Build pin -> net lookup
        comp_nets: dict[str, set[str]] = {}
        upper_nets: set[str] = set()
        for net_name, pins in nets.items():
            if not isinstance(pins, list):
                continue
            net_upper = str(net_name).upper()
            upper_nets.add(net_upper)
            for pin in pins:
                pin_str = str(pin)
                ref = pin_str.split(".", 1)[0]
                comp_nets.setdefault(ref, set()).add(net_upper)
                # Detect SDO tied to GND or 3V3/VDD
                if ".SDO" in pin_str.upper():
                    if net_upper in ("GND", "VSS"):
                        result["sdo_connection"] = "GND"
                        result["sensor_expected_i2c_addr"] = "0x76"
                    elif net_upper in ("3V3", "VDD", "VDDIO", "VCC"):
                        result["sdo_connection"] = "VDD"
                        result["sensor_expected_i2c_addr"] = "0x77"
                # Detect Zone B GPIO wiring on output / LED / load nets
                if net_upper in ("PIN_SIG", "LED", "LED_OUT", "LOAD", "PWM_OUT", "MOS_G"):
                    gm = _GPIO_RE.search(pin_str)
                    if gm:
                        result["wired_output_gpios"].append({"net": net_name, "gpio": int(gm.group(1)), "pin": pin_str})

        if "CANH" in upper_nets or "CANL" in upper_nets:
            result["has_can_topology"] = True

        sda_pullup_ohms: list[float] = []
        scl_pullup_ohms: list[float] = []
        for comp in components:
            if not isinstance(comp, dict):
                continue
            ref = str(comp.get("ref", ""))
            part = str(comp.get("part", ""))
            ctype = str(comp.get("type", "")).lower()
            note = str(comp.get("note", "")).lower()
            populated = comp.get("populated", True)
            attached_nets = comp_nets.get(ref, set())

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
                    elif sdo_val in ("VDD", "VDDIO", "3V3", "VCC"):
                        result["sdo_connection"] = "VDD"
                        result["sensor_expected_i2c_addr"] = "0x77"

            if ctype == "resistor" or ref.upper().startswith("R"):
                ohm = parse_resistance_ohm(part)
                has_pwr = any(pwr in attached_nets for pwr in ("3V3", "VDD", "VCC", "VDDIO"))
                wired_sda = "SDA" in attached_nets and has_pwr
                wired_scl = "SCL" in attached_nets and has_pwr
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
                        if populated and ohm is not None:
                            sda_pullup_ohms.append(ohm)
                    if wired_scl:
                        result["has_scl_pullup_net"] = True
                        if populated and ohm is not None:
                            scl_pullup_ohms.append(ohm)
                    if populated and ohm is not None:
                        result["pullup_ohm"] = ohm
                if is_can_term:
                    result["has_can_topology"] = True
                    if populated and ohm is not None:
                        result["can_terminations_ohm"].append(ohm)

            if ctype == "capacitor" or ref.upper().startswith("C"):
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

        # Require BOTH SDA and SCL pull-up nets verified in schematic before allowing hardware jumper/resistor advice
        result["has_i2c_pullup_topology"] = bool(result["has_sda_pullup_net"] and result["has_scl_pullup_net"])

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
