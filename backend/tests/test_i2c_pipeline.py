"""Deterministic Analyzer, Physics Solver, Datasheet RAG, and Layer 1->2->3 Pipeline Tests."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from analyzers.code_analyzer import analyze_firmware
from analyzers.measurement_analyzer import analyze_waveform_metrics, parse_waveform_csv
from context.schemas import DynamicMetric, FirmwareFileInput, UniversalWaveform
from engineering.physics import (
    calc_can_parallel_termination_ohm,
    calc_i2c_rise_time_ns,
    calc_i2c_sink_current_ma,
    calc_mosfet_conduction_loss_w,
)
from knowledge import retriever
from orchestrator.pipeline import run_project_analysis


def make_i2c_csv(addr_7bit: int, ack: bool, tau_us: float, vdd: float = 3.3) -> str:
    """Generate a realistic 3-column (time_s,sda_v,scl_v) I2C frame with RC rise edges."""
    bits = [(addr_7bit >> shift) & 1 for shift in range(6, -1, -1)] + [0, 0 if ack else 1]
    rows = ["time_s,sda_v,scl_v"]
    dt_us = 0.05  # 20 MS/s sampling -> accurate rise-time resolution

    def append_segment(start_us: float, dur_us: float, sda_target: float, scl_target: float, sda_cur: float) -> tuple[float, float]:
        steps = max(1, int(round(dur_us / dt_us)))
        t = start_us
        v_sda = sda_cur
        for _ in range(steps):
            if sda_target > v_sda:
                v_sda = sda_target - (sda_target - v_sda) * math.exp(-dt_us / max(tau_us, 1e-4))
            else:
                v_sda = sda_target
            rows.append(f"{t * 1e-6:.9f},{v_sda:.4f},{scl_target:.4f}")
            t += dt_us
        return t, v_sda

    t_us = 0.0
    v_sda = vdd
    t_us, v_sda = append_segment(t_us, 5.0, vdd, vdd, v_sda)
    t_us, v_sda = append_segment(t_us, 3.0, 0.0, vdd, v_sda)
    for bit in bits:
        target = vdd if bit == 1 else 0.0
        t_us, v_sda = append_segment(t_us, 10.0, target, 0.0, v_sda)
        t_us, v_sda = append_segment(t_us, 4.0, target, vdd, v_sda)
    t_us, v_sda = append_segment(t_us, 4.0, 0.0, 0.0, v_sda)
    append_segment(t_us, 12.0, vdd, vdd, v_sda)
    return "\n".join(rows) + "\n"


def _base_i2c_project(code_content: str, **overrides: object) -> dict:
    proj = {
        "project_id": "proj_test0001",
        "title": "I2C Fault Demo",
        "board_type": "CircuitSleuth Fault Board v1.0",
        "symptom": "ESP32 燒錄正常，但串口一直報 BME280 not detected，無回應。",
        "firmware_files": [{"path": "src/main.cpp", "content": code_content, "language": "cpp"}],
        "hardware_files": [],
        "netlist_json": None,
        "manual_measurements": [],
        "qa_answers": {},
        "waveform": None,
        "onboard_pullup_confirmed": "unknown",
        "redaction_warnings": [],
        "waveform_warnings": [],
    }
    proj.update(overrides)
    return proj


I2C_FAULT_CODE = """#include <Arduino.h>
#include <Wire.h>
#define I2C_SDA_PIN 21
#define I2C_SCL_PIN 22
#define I2C_CLOCK_HZ 100000
#define BME280_ADDR 0x77
void setup() {
  Wire.begin(I2C_SDA_PIN, I2C_SCL_PIN);
  Wire.setClock(I2C_CLOCK_HZ);
  Wire.beginTransmission(BME280_ADDR);
}
"""

I2C_FIXED_CODE = I2C_FAULT_CODE.replace("0x77", "0x76")

I2C_FAULT_NETLIST = {
    "board": "CircuitSleuth Fault Board v1.0",
    "zone": "Zone A - I2C",
    "vcc_v": 3.3,
    "components": [
        {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
        {"ref": "U2", "part": "BME280", "type": "sensor", "default_i2c_addr": "0x76", "sdo_pin": "GND"},
        {"ref": "R_PU_SDA", "part": "47k", "type": "resistor", "populated": True, "note": "Fault pull-up SDA"},
        {"ref": "R_PU_SCL", "part": "47k", "type": "resistor", "populated": True, "note": "Fault pull-up SCL"},
        {"ref": "C_BUS", "part": "470pF", "type": "capacitor", "populated": True},
    ],
    "nets": {
        "SDA": ["U1.GPIO21", "U2.SDA", "R_PU_SDA.2", "C_BUS.1", "TP1"],
        "SCL": ["U1.GPIO22", "U2.SCL", "R_PU_SCL.2", "TP2"],
        "3V3": ["U1.3V3", "U2.VDD", "R_PU_SDA.1", "R_PU_SCL.1"],
        "GND": ["U1.GND", "U2.GND", "U2.SDO", "C_BUS.2"],
    },
}

I2C_OK_NETLIST = {
    **I2C_FAULT_NETLIST,
    "components": [
        {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
        {"ref": "U2", "part": "BME280", "type": "sensor", "default_i2c_addr": "0x76", "sdo_pin": "GND"},
        {"ref": "R_PU_SDA", "part": "4.7k", "type": "resistor", "populated": True, "note": "Normal pull-up SDA"},
        {"ref": "R_PU_SCL", "part": "4.7k", "type": "resistor", "populated": True, "note": "Normal pull-up SCL"},
        {"ref": "C_BUS", "part": "100pF", "type": "capacitor", "populated": True},
    ],
    "nets": {
        "SDA": ["U1.GPIO21", "U2.SDA", "R_PU_SDA.2", "C_BUS.1", "TP1"],
        "SCL": ["U1.GPIO22", "U2.SCL", "R_PU_SCL.2", "TP2"],
        "3V3": ["U1.3V3", "U2.VDD", "R_PU_SDA.1", "R_PU_SCL.1"],
        "GND": ["U1.GND", "U2.GND", "U2.SDO", "C_BUS.2"],
    },
}


def test_physics_um10204_can_mosfet_and_sink_current_formulas() -> None:
    tr_fault = calc_i2c_rise_time_ns(47_000.0, 470e-12)
    assert 18_500.0 < tr_fault < 19_000.0
    tr_ok = calc_i2c_rise_time_ns(4_700.0, 100e-12)
    assert 390.0 < tr_ok < 410.0
    assert 0.6 < calc_i2c_sink_current_ma(3.3, 4_700.0) < 0.65
    assert calc_can_parallel_termination_ohm([120.0, 120.0]) == 60.0
    assert calc_can_parallel_termination_ohm([]) is None
    assert abs(calc_mosfet_conduction_loss_w(1.5, 1.43) - 3.2175) < 1e-4


def test_parse_waveform_csv_um10204_threshold_bom_and_explicit_time_s() -> None:
    # Genuine UM10204 fault: tau=2.5 us -> 0.3-0.7 VDD ~ 2118 ns (> 1000 ns)
    fault_csv = "\ufeff" + make_i2c_csv(0x77, ack=False, tau_us=2.5)
    wf_fault, warns = parse_waveform_csv(fault_csv, filename="waveform_fault.csv")
    assert wf_fault is not None and not warns
    assert wf_fault.domain == "i2c" and wf_fault.is_fault is True
    m_fault = analyze_waveform_metrics(wf_fault)
    assert m_fault["rise_time_um10204_ns"] is not None and m_fault["rise_time_um10204_ns"] > 1500.0
    assert m_fault["decoded_addr"] == "0x77" and m_fault["decoded_ack"] == "NACK"

    # Regression (Major 2a): tau=0.7 us -> 10-90% ~1538 ns (>1000), BUT UM10204 0.3-0.7 VDD ~593 ns (<=1000 => PASS!)
    border_csv = make_i2c_csv(0x76, ack=True, tau_us=0.7)
    wf_border, _ = parse_waveform_csv(border_csv, filename="waveform_border.csv")
    assert wf_border is not None and wf_border.is_fault is False
    m_border = analyze_waveform_metrics(wf_border)
    assert m_border["rise_time_10_90_ns"] > 1000.0
    assert m_border["rise_time_30_70_ns"] < 1000.0
    rep_border, _ = run_project_analysis(
        _base_i2c_project(I2C_FIXED_CODE, netlist_json=I2C_OK_NETLIST, waveform=wf_border.model_dump())
    )
    assert next(f for f in rep_border.deterministic_findings if f.rule == "i2c_rise_time_check").status == "PASS"

    # Regression (Major 2b): explicit time_s header spanning 4 seconds MUST convert to 4,000,000 us (not 4 us!)
    long_sec_csv = "time_s,ch1_v\n0.0,0.0\n1.0,1.0\n2.0,2.0\n3.0,3.0\n4.0,3.3\n"
    wf_long, warns_long = parse_waveform_csv(long_sec_csv, filename="long_4s.csv")
    assert wf_long is not None and not warns_long
    assert wf_long.time_us[-1] == 4_000_000.0


def test_progressive_layer1_layer2_layer3_i2c_pipeline() -> None:
    r1, dbg1 = run_project_analysis(_base_i2c_project(I2C_FAULT_CODE))
    assert r1.domain == "i2c" and r1.current_layer == 1 and r1.evidence_strength == "Low"
    assert len(r1.follow_up_questions) >= 1 and len(r1.missing_information) >= 1
    assert next(f for f in r1.deterministic_findings if f.rule == "i2c_address_check").status == "PENDING"
    assert dbg1["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK" and len(dbg1["rag_hits"]) >= 2

    r2, _ = run_project_analysis(_base_i2c_project(I2C_FAULT_CODE, netlist_json=I2C_FAULT_NETLIST))
    assert r2.current_layer == 2 and r2.evidence_strength == "Medium"
    assert next(f for f in r2.deterministic_findings if f.rule == "i2c_address_check").status == "MISMATCH"
    assert next(f for f in r2.deterministic_findings if f.rule == "i2c_rc_estimate").status == "WARN"

    wf_fault, _ = parse_waveform_csv(make_i2c_csv(0x77, ack=False, tau_us=2.5), "waveform_fault.csv")
    assert wf_fault is not None
    r3_fault, _ = run_project_analysis(
        _base_i2c_project(I2C_FAULT_CODE, netlist_json=I2C_FAULT_NETLIST, waveform=wf_fault.model_dump())
    )
    assert r3_fault.current_layer == 3 and r3_fault.evidence_strength == "High"
    assert next(f for f in r3_fault.deterministic_findings if f.rule == "i2c_address_check").status == "MISMATCH"
    assert next(f for f in r3_fault.deterministic_findings if f.rule == "i2c_rise_time_check").status == "FAIL"

    wf_ok, _ = parse_waveform_csv(make_i2c_csv(0x76, ack=True, tau_us=0.08), "waveform_ok.csv")
    assert wf_ok is not None
    r3_ok, _ = run_project_analysis(
        _base_i2c_project(I2C_FIXED_CODE, netlist_json=I2C_OK_NETLIST, waveform=wf_ok.model_dump())
    )
    assert r3_ok.current_layer == 3 and r3_ok.evidence_strength == "High"
    assert next(f for f in r3_ok.deterministic_findings if f.rule == "i2c_address_check").status == "PASS"
    assert next(f for f in r3_ok.deterministic_findings if f.rule == "i2c_rise_time_check").status == "PASS"


def test_missing_code_empty_waveform_and_decoded_addr_mismatch_never_fabricate() -> None:
    # Regression (Major 1a): empty firmware -> unknown category & PENDING (never fabricates 0x77 / 100kHz)
    rep_empty_code, _ = run_project_analysis(_base_i2c_project("", symptom="I2C BME280 沒反應"))
    assert rep_empty_code.evidence_items[0].category == "unknown"
    assert next(f for f in rep_empty_code.deterministic_findings if f.rule == "code_unit_check").status == "PENDING"
    assert "0x77" not in rep_empty_code.diagnosis_summary

    # Regression (Major 1b): empty UniversalWaveform MUST NOT elevate to Layer 3 / High or fabricate 180 ns / ACK
    empty_wf = UniversalWaveform(filename="empty.csv", domain="i2c").model_dump()
    rep_empty_wf, _ = run_project_analysis(_base_i2c_project(I2C_FAULT_CODE, waveform=empty_wf))
    assert rep_empty_wf.current_layer == 1
    assert rep_empty_wf.evidence_strength == "Low"
    assert "180 ns" not in rep_empty_wf.diagnosis_summary
    assert any("未包含有效取樣點" in w for w in rep_empty_wf.warnings)

    # Regression (Major 1c): Code=0x76, HW=0x76, but waveform decoded 0x77 -> MISMATCH
    wf_wrong_addr, _ = parse_waveform_csv(make_i2c_csv(0x77, ack=True, tau_us=0.08), "wrong_addr.csv")
    assert wf_wrong_addr is not None
    rep_mismatch, _ = run_project_analysis(
        _base_i2c_project(I2C_FIXED_CODE, netlist_json=I2C_OK_NETLIST, waveform=wf_wrong_addr.model_dump())
    )
    assert next(f for f in rep_mismatch.deterministic_findings if f.rule == "i2c_address_check").status == "MISMATCH"

    # Regression (Round 2 & 3 M1): ACK-only summary (even WITH passing rise time) stays PENDING & never says 驗證通過 / None!
    ack_plus_rise_wf = UniversalWaveform(
        filename="ack_rise.csv",
        domain="i2c",
        metrics=[
            DynamicMetric(label="SDA 上升時間", value="180 ns", status="pass"),
            DynamicMetric(label="第 9 位應答", value="ACK", status="pass"),
        ],
    ).model_dump()
    rep_ack_only, _ = run_project_analysis(_base_i2c_project("", symptom="I2C test", waveform=ack_plus_rise_wf))
    assert next(f for f in rep_ack_only.deterministic_findings if f.rule == "i2c_address_check").status == "PENDING"
    assert "驗證通過" not in rep_ack_only.diagnosis_summary
    assert "None" not in rep_ack_only.diagnosis_summary

    # Regression (Round 3 M2): missing 0.3 VDD crossing (1.5V..3.3V) must NOT produce pass badge from 10-90%!
    no_03_csv = "time_s,sda_v,scl_v\n0.000000,1.5,3.3\n0.000001,2.0,3.3\n0.000002,2.8,3.3\n0.000003,3.3,3.3\n0.000004,3.3,3.3\n"
    wf_no03, _ = parse_waveform_csv(no_03_csv, "no_03.csv", vdd_v=3.3)
    assert wf_no03 is not None
    assert all(m.status != "pass" for m in wf_no03.metrics)

    # Regression (Round 2 M2): low-peak waveform (< 0.7*3.3V = 2.31V) MUST FAIL; 10-90% badge stays PENDING
    low_peak_csv = make_i2c_csv(0x76, ack=True, tau_us=0.08, vdd=1.8)
    wf_low_peak, _ = parse_waveform_csv(low_peak_csv, "low_peak.csv", vdd_v=3.3)
    assert wf_low_peak is not None and wf_low_peak.is_fault is True
    rep_low_peak, _ = run_project_analysis(
        _base_i2c_project(I2C_FIXED_CODE, netlist_json=I2C_OK_NETLIST, waveform=wf_low_peak.model_dump())
    )
    assert next(f for f in rep_low_peak.deterministic_findings if f.rule == "i2c_rise_time_check").status == "FAIL"

    summary_10_90 = UniversalWaveform(
        filename="summary_10_90.csv",
        domain="i2c",
        metrics=[DynamicMetric(label="SDA 上升時間 (10%–90%)", value="1500 ns", status="warn")],
    ).model_dump()
    rep_10_90, _ = run_project_analysis(_base_i2c_project(I2C_FIXED_CODE, netlist_json=I2C_OK_NETLIST, waveform=summary_10_90))
    assert next(f for f in rep_10_90.deterministic_findings if f.rule == "i2c_rise_time_check").status == "PENDING"


def test_pullup_safety_gate_blocks_board_only_qa_only_high_sink_and_onboard_yes() -> None:
    wf_fault, _ = parse_waveform_csv(make_i2c_csv(0x77, ack=False, tau_us=2.5), "waveform_fault.csv")
    assert wf_fault is not None

    # Arbitrary {"board": "demo"} + onboard_pullup_confirmed="yes" -> blocked
    rep_board_only, dbg_board_only = run_project_analysis(
        _base_i2c_project(I2C_FAULT_CODE, netlist_json={"board": "demo"}, onboard_pullup_confirmed="yes", waveform=wf_fault.model_dump())
    )
    assert dbg_board_only["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all("跳帽" not in a.action and "4.7 kΩ" not in a.action for a in rep_board_only.recommended_actions)

    # Round 2 C2: QA-only (no netlist, even with onboard_pullup_confirmed="no") -> MUST stay blocked!
    rep_qa_only, dbg_qa_only = run_project_analysis(
        _base_i2c_project(
            I2C_FAULT_CODE,
            qa_answers={"q_sdo_pullup": "SDO=GND, 47k pull-up"},
            onboard_pullup_confirmed="no",
            waveform=wf_fault.model_dump(),
        )
    )
    assert dbg_qa_only["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all("跳帽" not in a.action for a in rep_qa_only.recommended_actions)

    # Round 2 C2: Existing pull-up sink current > 3.0 mA (630 Ohm -> 4.6 mA) -> MUST stay blocked!
    high_sink_netlist = {
        **I2C_FAULT_NETLIST,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "sdo_pin": "GND"},
            {"ref": "R_PU_SDA", "part": "630", "type": "resistor", "populated": True},
            {"ref": "R_PU_SCL", "part": "630", "type": "resistor", "populated": True},
        ],
    }
    rep_high_sink, dbg_high_sink = run_project_analysis(
        _base_i2c_project(I2C_FAULT_CODE, netlist_json=high_sink_netlist, waveform=wf_fault.model_dump())
    )
    assert dbg_high_sink["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all("跳帽" not in a.action for a in rep_high_sink.recommended_actions)

    # Round 3 C2: 10k || 1.1k (~2.93 mA existing, but switching 10k->4.7k yields ~3.25 mA > 3 mA) -> MUST block!
    parallel_over_netlist = {
        "board": "CircuitSleuth Fault Board v1.0",
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "sdo_pin": "GND"},
            {"ref": "R_PU_SDA1", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_PU_SDA2", "part": "1.1k", "type": "resistor", "populated": True},
            {"ref": "R_PU_SCL", "part": "47k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "SDA": ["U1.GPIO21", "U2.SDA", "R_PU_SDA1.2", "R_PU_SDA2.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R_PU_SCL.2"],
            "3V3": ["U1.3V3", "U2.VDD", "R_PU_SDA1.1", "R_PU_SDA2.1", "R_PU_SCL.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
        },
    }
    rep_par_over, dbg_par_over = run_project_analysis(
        _base_i2c_project(I2C_FAULT_CODE, netlist_json=parallel_over_netlist, waveform=wf_fault.model_dump())
    )
    assert dbg_par_over["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all("跳帽" not in a.action for a in rep_par_over.recommended_actions)

    # Round 3 C2: unrounded 3.002 mA (966 Ohm @ 3.3V) MUST block (never round down to 3.00 mA!)
    edge_3002_netlist = {
        **I2C_FAULT_NETLIST,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "sdo_pin": "GND"},
            {"ref": "R_PU_SDA", "part": "966", "type": "resistor", "populated": True},
            {"ref": "R_PU_SCL", "part": "966", "type": "resistor", "populated": True},
        ],
    }
    _, dbg_3002 = run_project_analysis(
        _base_i2c_project(I2C_FAULT_CODE, netlist_json=edge_3002_netlist, waveform=wf_fault.model_dump())
    )
    assert dbg_3002["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 4 C2: SDA has 1.1 kOhm populated + second branch unpopulated -> enabling 4.7 kOhm in parallel gives 3.253 mA > 3 mA => MUST block!
    partial_unpop_netlist = {
        "board": "CircuitSleuth Fault Board v1.0",
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "sdo_pin": "GND"},
            {"ref": "R_PU_SDA1", "part": "1.1k", "type": "resistor", "populated": True},
            {"ref": "R_PU_SDA2", "part": "47k", "type": "resistor", "populated": False},
            {"ref": "R_PU_SCL", "part": "47k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "SDA": ["U1.GPIO21", "U2.SDA", "R_PU_SDA1.2", "R_PU_SDA2.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R_PU_SCL.2"],
            "3V3": ["U1.3V3", "U2.VDD", "R_PU_SDA1.1", "R_PU_SDA2.1", "R_PU_SCL.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
        },
    }
    rep_part_unpop, dbg_part_unpop = run_project_analysis(
        _base_i2c_project(I2C_FAULT_CODE, netlist_json=partial_unpop_netlist, waveform=wf_fault.model_dump())
    )
    assert dbg_part_unpop["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all("跳帽" not in a.action for a in rep_part_unpop.recommended_actions)

    # Full netlist + onboard_pullup_confirmed="yes" -> MUST stay blocked!
    rep_yes, dbg_yes = run_project_analysis(
        _base_i2c_project(I2C_FAULT_CODE, netlist_json=I2C_FAULT_NETLIST, onboard_pullup_confirmed="yes", waveform=wf_fault.model_dump())
    )
    assert dbg_yes["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all("跳帽" not in a.action for a in rep_yes.recommended_actions)


def test_unit_sanity_1000mhz_zero_hz_and_comment_ignoring() -> None:
    bad_mhz = I2C_FAULT_CODE.replace("100000", "1000000000")
    r_mhz, _ = run_project_analysis(_base_i2c_project(bad_mhz))
    assert next(f for f in r_mhz.deterministic_findings if f.rule == "code_unit_check").status == "FAIL"
    assert any("Unit Validation Warning" in w for w in r_mhz.warnings)
    assert any("100000" in a.action for a in r_mhz.recommended_actions)

    zero_hz = I2C_FAULT_CODE.replace("100000", "0")
    r_zero, _ = run_project_analysis(_base_i2c_project(zero_hz))
    assert next(f for f in r_zero.deterministic_findings if f.rule == "code_unit_check").status == "FAIL"

    commented_gpio34 = "#include <Arduino.h>\n// pinMode(34, OUTPUT);\n/* digitalWrite(35, HIGH); */\n#define LED_PIN 18\nvoid setup() { pinMode(LED_PIN, OUTPUT); }\n"
    parsed = analyze_firmware([FirmwareFileInput(path="src/ok.cpp", content=commented_gpio34)])
    assert parsed["input_only_violations"] == []


def test_zone_b_pinmap_layer1_low_and_zone_c_d_evidence_discipline() -> None:
    # Regression (Major 5): PinMap Layer 1 code-only MUST return evidence_strength == "Low"
    pinmap_proj = _base_i2c_project(
        "#define LED_PIN 34\nvoid setup() { pinMode(LED_PIN, OUTPUT); digitalWrite(LED_PIN, HIGH); }\n",
        symptom="LED 永遠不亮，TP3 無電平變化。",
    )
    rep_b, _ = run_project_analysis(pinmap_proj)
    assert rep_b.current_layer == 1 and rep_b.evidence_strength == "Low"
    assert any(f.rule == "esp32_input_only_gpio_check" and f.status == "FAIL" for f in rep_b.deterministic_findings)
    assert len(rep_b.follow_up_questions) >= 1

    # CAN Layer 1 (no netlist, no waveform) -> PENDING + Low (never assumes termination missing)
    can_l1 = _base_i2c_project(
        'twai_timing_config_t t = TWAI_TIMING_CONFIG_500KBITS();\ntwai_general_config_t g = TWAI_GENERAL_CONFIG_DEFAULT(5, 4, TWAI_MODE_NORMAL);\n',
        symptom="CAN Bus 出現大量 CRC Error 與 Bus-Off。",
    )
    r_can1, _ = run_project_analysis(can_l1)
    assert r_can1.domain == "can" and r_can1.current_layer == 1 and r_can1.evidence_strength == "Low"
    assert next(f for f in r_can1.deterministic_findings if f.rule == "can_termination_topology").status == "PENDING"

    # CAN Layer 3 with missing 120 Ohm netlist AND is_fault=False waveform -> STILL FAIL (never overridden!)
    can_wf_ok = UniversalWaveform(
        filename="can.csv",
        domain="can",
        time_us=[0.0, 1.0, 2.0, 3.0, 4.0],
        channels=[{"id": "ch1", "name": "CANH", "values": [2.5, 3.5, 3.5, 2.5, 2.5]}],  # type: ignore[list-item]
        is_fault=False,
    ).model_dump()
    r_can_bad, _ = run_project_analysis(
        {
            **can_l1,
            "netlist_json": {
                "zone": "Zone C - CAN",
                "components": [{"ref": "R_TERM", "part": "120", "type": "resistor", "populated": False}],
                "nets": {"CANH": ["U3.CANH", "R_TERM.1"], "CANL": ["U3.CANL", "R_TERM.2"]},
            },
            "waveform": can_wf_ok,
        }
    )
    assert next(f for f in r_can_bad.deterministic_findings if f.rule == "can_termination_topology").status == "FAIL"

    # Round 3 & 4 M5: unrelated audio netlist (even with zone="Audio Noise Cancellation" containing substring "can"!) MUST stay PENDING!
    audio_rterm_netlist = {
        "zone": "Audio Noise Cancellation",
        "components": [{"ref": "R_TERM", "part": "600", "type": "resistor", "populated": True}],
        "nets": {"AUDIO_L": ["AMP.OUT", "R_TERM.1"], "GND": ["R_TERM.2"]},
    }
    r_can_audio, _ = run_project_analysis({**can_l1, "netlist_json": audio_rterm_netlist})
    assert next(f for f in r_can_audio.deterministic_findings if f.rule == "can_termination_topology").status == "PENDING"
    assert r_can_audio.recommended_actions[0].domain == "measurement"

    # Round 2 M5: CAN with unrelated I2C netlist stays PENDING (no hardware mod); waveform fault alone -> WARN + measurement
    r_can_unrelated, _ = run_project_analysis({**can_l1, "netlist_json": I2C_FAULT_NETLIST})
    assert next(f for f in r_can_unrelated.deterministic_findings if f.rule == "can_termination_topology").status == "PENDING"
    assert r_can_unrelated.recommended_actions[0].domain == "measurement"

    can_wf_fault = UniversalWaveform(
        filename="can_ring.csv",
        domain="can",
        time_us=[0.0, 1.0, 2.0, 3.0, 4.0],
        channels=[{"id": "ch1", "name": "CANH", "values": [2.5, 4.0, 1.8, 3.8, 2.5]}],  # type: ignore[list-item]
        is_fault=True,
    ).model_dump()
    r_can_wf_only, _ = run_project_analysis({**can_l1, "waveform": can_wf_fault})
    assert next(f for f in r_can_wf_only.deterministic_findings if f.rule == "can_termination_topology").status == "WARN"
    assert r_can_wf_only.recommended_actions[0].domain == "measurement"

    # MOSFET Layer 1 -> Low strength, no fabricated "實測導通損耗", unrecognized MOSFET stays PENDING (never PASS!)
    mosfet_proj = _base_i2c_project(
        "#define MOS_PIN 25\n// IRF540N driven from 3.3V\nvoid setup() { pinMode(MOS_PIN, OUTPUT); }\n",
        symptom="MOSFET IRF540N 非常燙手，負載偏暗。",
    )
    r_mos, _ = run_project_analysis(mosfet_proj)
    assert r_mos.domain == "mosfet" and r_mos.current_layer == 1 and r_mos.evidence_strength == "Low"
    assert "實測導通損耗" not in r_mos.diagnosis_summary
    assert any(f.rule == "mosfet_vgs_condition" and f.status == "FAIL" for f in r_mos.deterministic_findings)

    r_mos_unk, _ = run_project_analysis(
        _base_i2c_project(
            "void setup() { pinMode(25, OUTPUT); }\n",
            symptom="MOSFET 發燙",
            netlist_json={"components": [{"ref": "Q1", "part": "XYZ999_UNKNOWN", "type": "mosfet"}], "nets": {}},
        )
    )
    assert next(f for f in r_mos_unk.deterministic_findings if f.rule == "mosfet_vgs_condition").status == "PENDING"

    # Generic fallback
    r_gen, _ = run_project_analysis(_base_i2c_project("void setup() {}\nvoid loop() {}\n", symptom="板子沒反應。"))
    assert r_gen.domain == "generic" and r_gen.evidence_strength == "Low" and len(r_gen.follow_up_questions) >= 1


def test_malformed_csv_netlist_and_optional_rag_index_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    wf_empty, w1 = parse_waveform_csv("", "empty.csv")
    assert wf_empty is None and w1
    wf_bad, w2 = parse_waveform_csv("a,b,c\nfoo,bar,baz\n1,2,x\n", "corrupt.csv")
    assert wf_bad is None and w2

    wf_summary = UniversalWaveform(
        filename="summary.csv",
        domain="i2c",
        metrics=[
            DynamicMetric(label="SDA 上升時間", value="4.7 us", status="fail"),
            DynamicMetric(label="解碼 I2C 地址", value="0x77", status="fail"),
            DynamicMetric(label="第 9 位應答", value="NACK", status="fail"),
        ],
    )
    info = analyze_waveform_metrics(wf_summary)
    # Unit conversion ('4.7 us' -> 4700.0 ns) preserved in summary metric, while sample-less I2C UM10204 stays None (PENDING)
    assert info["rise_time_10_90_ns"] == 4700.0
    assert info["rise_time_um10204_ns"] is None
    assert info["decoded_addr"] == "0x77" and info["decoded_ack"] == "NACK"

    rep_bad_nl, _ = run_project_analysis(_base_i2c_project(I2C_FAULT_CODE, netlist_json="{not valid json"))
    assert any("JSON" in w for w in rep_bad_nl.warnings)

    # Regression (Round 2 M6): bad row (page or keywords type error) MUST NOT discard other valid rows!
    fake_index = json.dumps(
        [
            {"doc_name": "bad_page.pdf", "page": "not-an-int", "excerpt": "should skip safely", "domain": "i2c"},
            {"doc_name": "bad_kw.pdf", "page": 2, "excerpt": "bad kw type", "domain": "i2c", "keywords": 12345},
            {"doc_name": "custom_note.pdf", "page": 3, "excerpt": "custom i2c note", "domain": "i2c", "keywords": ["custom_note_kw"]},
        ]
    )
    monkeypatch.setattr(retriever.INDEX_FILE.__class__, "is_file", lambda self: self == retriever.INDEX_FILE)
    monkeypatch.setattr(retriever.INDEX_FILE.__class__, "read_text", lambda self, encoding="utf-8": fake_index)
    hits = retriever.retrieve_datasheet_chunks(domain="i2c", query_text="i2c custom_note_kw bme280", top_k=6)
    custom = [h for h in hits if h["doc_name"] == "custom_note.pdf"]
    assert len(custom) == 1
    assert custom[0]["source_tier"] == "project_source"
    assert all(h["doc_name"] != "bad_page.pdf" for h in hits)
