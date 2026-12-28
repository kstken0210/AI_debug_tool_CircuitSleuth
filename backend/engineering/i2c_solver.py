"""[B13] P0 Zone A I2C Deterministic Solver (UM10204 0.3-0.7 VDD Rise Time + 3-Way Address Cross-Check).

- ID: B13 | Job: Single-source-of-truth pull-up safety gate + deterministic I2C findings + Layer 1->2->3 narrative builder
- Depends on: B04 (schemas), B12 (physics), B12b (ledger)
- Test: pytest tests/test_i2c_pipeline.py -v
"""

from __future__ import annotations

from typing import Any

from context.schemas import (
    CodeLineHighlight,
    DeterministicFinding,
    FollowUpQuestion,
    RecommendedAction,
    WaveformWindowHighlight,
    WhatIfCausalItem,
)
from engineering.ledger import EvidenceLedger
from engineering.physics import (
    I2C_FAST_MAX_TR_NS,
    I2C_MAX_SINK_MA,
    I2C_STANDARD_MAX_TR_NS,
    calc_i2c_rise_time_ns,
    calc_i2c_sink_current_ma,
)


def _parallel_ohm(ohms: list[float]) -> float | None:
    valid = [r for r in ohms if isinstance(r, (int, float)) and r > 0]
    if not valid:
        return None
    inv = sum(1.0 / r for r in valid)
    return (1.0 / inv) if inv > 0 else None


def can_authorize_pullup_modification(
    *,
    domain: str,
    current_layer: int,
    circuit_info: dict[str, Any],
    onboard_pullup_confirmed: str,
) -> bool:
    """Single source of truth shared by BOTH deterministic solver and LLM output validator.

    Requires verified netlist topology for BOTH SDA and SCL pull-ups, explicit absence of conflicting
    onboard pull-ups, and BOTH unrounded existing AND post-switch (4.7 kOhm) per-line sink currents <= 3.0 mA.
    """
    if domain != "i2c":
        return True
    if current_layer < 2:
        return False
    # Require explicit confirmation that no conflicting onboard pull-ups exist before authorizing hardware changes
    if onboard_pullup_confirmed != "no":
        return False

    # Require explicit VDD, zero pin-net conflicts, complete SDA+SCL pull-up topology, and confirmed populated+ohm state on BOTH lines
    has_verified_topology = bool(
        circuit_info.get("has_netlist")
        and circuit_info.get("vcc_explicit") is True
        and not circuit_info.get("has_pin_net_conflict", False)
        and circuit_info.get("has_i2c_pullup_topology")
        and circuit_info.get("sda_pullup_complete") is True
        and circuit_info.get("scl_pullup_complete") is True
        and (circuit_info.get("pullup_ohm") is not None or circuit_info.get("pullup_populated") is False)
    )
    if not has_verified_topology:
        return False

    vcc_v = float(circuit_info.get("vcc_v") or 3.3)

    # Check unrounded existing sink current strictly (never allow 3.002 mA rounded to 3.00 mA!)
    existing_exact = circuit_info.get("pullup_sink_ma_exact")
    if existing_exact is None and isinstance(circuit_info.get("pullup_ohm"), (int, float)):
        existing_exact = calc_i2c_sink_current_ma(vcc_v, float(circuit_info["pullup_ohm"]))
    if isinstance(existing_exact, (int, float)) and existing_exact > I2C_MAX_SINK_MA:
        return False

    # Check conservative post-modification sink current on BOTH SDA and SCL lines:
    # must remain <= 3.0 mA BOTH when replacing a resistor AND when enabling/paralleling a 4.7 kOhm branch
    # alongside any already-populated pull-up (handles partially-populated jumper/onboard topologies safely).
    if calc_i2c_sink_current_ma(vcc_v, 4700.0) > I2C_MAX_SINK_MA:
        return False
    for line_ohms in (circuit_info.get("sda_pullup_ohms") or [], circuit_info.get("scl_pullup_ohms") or []):
        valid = sorted(float(r) for r in line_ohms if isinstance(r, (int, float)) and r > 0)
        if not valid:
            continue
        for candidate_group in (valid[:-1] + [4700.0], valid + [4700.0]):
            post_eq = _parallel_ohm(candidate_group)
            if post_eq is None or calc_i2c_sink_current_ma(vcc_v, post_eq) > I2C_MAX_SINK_MA:
                return False

    return True


def _evaluate_i2c_state(
    *,
    code_info: dict[str, Any],
    circuit_info: dict[str, Any],
    waveform_info: dict[str, Any],
    manual_measurements: list[dict[str, Any]],
    qa_answers: dict[str, str],
    onboard_pullup_confirmed: str,
) -> dict[str, Any]:
    """Step 1: Pure deterministic evidence collection and rule judgment (no narrative assembly)."""
    ledger = EvidenceLedger()
    findings: list[DeterministicFinding] = []

    has_code = bool(code_info.get("has_source_code"))
    code_file = code_info["i2c_addr_file"]
    addr_line = code_info["i2c_addr_line"]
    cfg_addr: str | None = code_info.get("i2c_addr")
    clock_hz: int | None = code_info.get("i2c_clock_hz")
    clock_invalid = bool(code_info.get("clock_unit_invalid"))
    sda_pin = code_info.get("sda_gpio")
    scl_pin = code_info.get("scl_gpio")

    is_fast_mode = bool(clock_hz is not None and clock_hz > 100_000 and not clock_invalid)
    spec_limit_ns = I2C_FAST_MAX_TR_NS if is_fast_mode else I2C_STANDARD_MAX_TR_NS
    mode_label = "400 kHz Fast Mode" if is_fast_mode else "100 kHz Standard Mode"

    # Code evidence: never fabricate 0x77 / 100 kHz when source code is missing
    if has_code and (cfg_addr is not None or clock_hz is not None or sda_pin is not None):
        code_parts: list[str] = []
        code_parts.append(f"I2C 目標地址 {cfg_addr}" if cfg_addr else "未偵測到顯式 I2C 地址常數")
        if clock_hz is not None:
            freq_txt = f"{clock_hz / 1_000_000:.2f} MHz" if clock_hz >= 1_000_000 else f"{clock_hz / 1000:g} kHz"
            code_parts.append(f"時鐘 {freq_txt}")
        else:
            code_parts.append("未偵測到顯式時鐘設定（預設依 100 kHz 評估）")
        if sda_pin is not None or scl_pin is not None:
            code_parts.append(f"SDA=GPIO{sda_pin if sda_pin is not None else '?'}, SCL=GPIO{scl_pin if scl_pin is not None else '?'}")
        ev_code = ledger.add(
            category="confirmed_fact",
            source_type="code",
            location=f"{code_file}:L{addr_line}",
            source_tier="project_source",
            summary="程式碼抽出：" + "、".join(code_parts) + "。",
            highlight_target=CodeLineHighlight(file=code_file, line=addr_line),
        )
    else:
        ev_code = ledger.add(
            category="unknown",
            source_type="code",
            location=code_file,
            source_tier="project_source",
            summary="未提供完整韌體程式碼或未抽出 I2C 地址／時鐘設定。",
        )

    # Layer 2 evidence (netlist / QA / manual measurements)
    has_layer2 = bool(
        circuit_info["has_netlist"]
        or circuit_info["sensor_expected_i2c_addr"]
        or circuit_info["pullup_ohm"] is not None
        or circuit_info["pullup_populated"] is False
        or qa_answers
        or manual_measurements
    )
    ev_circuit: str | None = None
    if has_layer2:
        parts: list[str] = []
        if circuit_info["sensor_expected_i2c_addr"]:
            parts.append(f"U2.SDO={circuit_info.get('sdo_connection') or 'GND'} (預期地址 {circuit_info['sensor_expected_i2c_addr']})")
        if circuit_info["pullup_populated"] is False:
            parts.append("外部上拉電阻未安裝 (OPEN)")
        elif circuit_info["pullup_ohm"] is not None:
            sink_note = f"，I_OL≈{circuit_info['pullup_sink_ma']} mA" if circuit_info.get("pullup_sink_ma") is not None else ""
            parts.append(f"上拉電阻 {circuit_info['pullup_ohm'] / 1000:g} kΩ{sink_note}")
        if circuit_info["bus_cap_f"] is not None:
            parts.append(f"匯流排電容 {circuit_info['bus_cap_f'] * 1e12:g} pF")
        if manual_measurements:
            mm_txt = "；".join(f"{m.get('node')} {m.get('metric')}={m.get('value')}{m.get('unit')}" for m in manual_measurements[:2])
            parts.append(f"手動量測：{mm_txt}")
        ev_circuit = ledger.add(
            category="confirmed_fact",
            source_type="circuit" if circuit_info["has_netlist"] else "user_qa",
            location=circuit_info["source_name"],
            source_tier="project_source" if circuit_info["has_netlist"] else "user_report",
            summary="；".join(parts) if parts else "使用者已回覆 Layer 2 硬體接線資訊。",
        )

    # Layer 3 evidence (only when waveform contains substantive samples or parsed physical metrics)
    has_layer3 = bool(waveform_info.get("has_waveform"))
    ev_wf: str | None = None
    wf_rise_um_ns = waveform_info.get("rise_time_um10204_ns")
    wf_rise_10_90 = waveform_info.get("rise_time_10_90_ns")
    wf_addr: str | None = waveform_info.get("decoded_addr")
    wf_ack: str | None = waveform_info.get("decoded_ack")

    if has_layer3:
        wf_bits: list[str] = []
        if wf_rise_um_ns is not None:
            wf_bits.append(f"UM10204 (0.3–0.7 VDD) 實測上升時間 {wf_rise_um_ns:g} ns（{mode_label} 上限 ≤ {spec_limit_ns:g} ns）")
        if wf_rise_10_90 is not None and wf_rise_10_90 != wf_rise_um_ns:
            wf_bits.append(f"參考 10%–90% = {wf_rise_10_90:g} ns")
        if wf_addr or wf_ack:
            wf_bits.append(f"解碼幀地址 {wf_addr or '未解出'}、第 9 位 {wf_ack or '未解出'}")
        win = waveform_info.get("rise_window")
        hl = WaveformWindowHighlight(start_us=float(win[0]), end_us=float(win[1])) if win else None
        ev_wf = ledger.add(
            category="derived_result",
            source_type="waveform",
            location=waveform_info["filename"],
            source_tier="lab_measurement",
            summary="；".join(wf_bits) if wf_bits else f"已匯入實測波形 {waveform_info['filename']}（尚未抽出具體上升沿或 I2C 幀）。",
            highlight_target=hl,
        )

    ev_ds = ledger.add(
        category="confirmed_fact",
        source_type="datasheet",
        location="BME280_datasheet.pdf p.32 & UM10204_I2C_spec.pdf p.48",
        source_tier="official_datasheet",
        summary=f"官方規格：BME280 於 SDO=GND 時地址為 0x76（SDO=VDDIO 為 0x77）；NXP UM10204 {mode_label} 0.3–0.7 VDD 上升時間上限 ≤ {spec_limit_ns:g} ns。",
    )

    if has_layer3:
        current_layer, strength = 3, "High"
    elif has_layer2:
        current_layer, strength = 2, "Medium"
    else:
        current_layer, strength = 1, "Low"

    # Rule 1: Code clock unit check
    if clock_invalid:
        clk_disp = f"{clock_hz / 1_000_000:.2f} MHz" if (clock_hz is not None and clock_hz >= 1_000_000) else f"{clock_hz} Hz"
        findings.append(
            DeterministicFinding(
                rule="code_unit_check",
                label="I2C 時鐘頻率單位防呆檢查",
                status="FAIL",
                configured=clk_disp,
                limit="> 0 Hz 且 ≤ 400 kHz (Fast) / ≤ 3.4 MHz (HS)",
                detail=code_info["warnings"][0] if code_info["warnings"] else "I2C 時鐘設定超出合法頻率範圍。",
                evidence_ids=[ev_code],
            )
        )
    elif clock_hz is None:
        findings.append(
            DeterministicFinding(
                rule="code_unit_check",
                label="I2C 時鐘頻率單位防呆檢查",
                status="PENDING",
                configured="未偵測",
                limit="100 kHz (Standard) / 400 kHz (Fast)",
                detail="程式碼中未抽出顯式 Wire.setClock / I2C_CLOCK_HZ，暫以 Standard Mode 100 kHz 作為時序參考。",
                evidence_ids=[ev_code],
            )
        )
    else:
        findings.append(
            DeterministicFinding(
                rule="code_unit_check",
                label="I2C 時鐘頻率單位防呆檢查",
                status="PASS",
                configured=f"{clock_hz / 1_000_000:.2f} MHz" if clock_hz >= 1_000_000 else f"{clock_hz / 1000:g} kHz",
                limit="≤ 400 kHz (Fast) / ≤ 3.4 MHz (HS)",
                detail=f"時鐘頻率設定處於 {mode_label} 合法範圍。",
                evidence_ids=[ev_code],
            )
        )

    # Rule 2: Separate 3-way address check (configured vs expected hardware vs decoded waveform addr) + ACK
    expected_addr: str | None = circuit_info["sensor_expected_i2c_addr"]
    code_vs_hw_mismatch = bool(cfg_addr and expected_addr and cfg_addr != expected_addr)
    wf_vs_hw_mismatch = bool(wf_addr and expected_addr and wf_addr != expected_addr)
    wf_vs_code_mismatch = bool(wf_addr and cfg_addr and wf_addr != cfg_addr)
    wf_nack = wf_ack == "NACK"
    addr_mismatch = code_vs_hw_mismatch or wf_vs_hw_mismatch or wf_vs_code_mismatch or wf_nack

    addr_ev_ids = [eid for eid in (ev_code, ev_circuit, ev_wf, ev_ds) if eid]
    has_comparable_pair = bool(
        (cfg_addr and expected_addr) or (wf_addr and expected_addr) or (wf_addr and cfg_addr)
    )
    addr_status = "PENDING"
    if current_layer == 1 or (not has_comparable_pair and not wf_nack):
        findings.append(
            DeterministicFinding(
                rule="i2c_address_check",
                label="I2C 地址軟硬體比對",
                status="PENDING",
                configured=f"Code={cfg_addr or '未抽出'}" + (f", WF={wf_addr or '未解出'}({wf_ack or '?'})" if has_layer3 else ""),
                expected=expected_addr or "待確認 SDO 硬體接線",
                detail=(
                    "已收到 ACK 摘要，但缺少可互比的程式碼／硬體／解碼地址，維持 PENDING 等待補齊。"
                    if wf_ack == "ACK"
                    else "尚缺完整程式碼地址、SDO 硬體接線或波形解碼幀，無法完成跨層地址比對。"
                ),
                evidence_ids=addr_ev_ids,
            )
        )
    else:
        cfg_desc = f"Code={cfg_addr or '?'}" + (f", WF={wf_addr or '?'}({wf_ack or '?'})" if has_layer3 else "")
        exp_desc = f"HW={expected_addr or '未提供'}" + (" → ACK" if has_layer3 else "")
        if addr_mismatch:
            reasons: list[str] = []
            if code_vs_hw_mismatch:
                reasons.append(f"程式碼地址 {cfg_addr} 與硬體預期 {expected_addr} 不符")
            if wf_vs_hw_mismatch:
                reasons.append(f"波形解碼地址 {wf_addr} 與硬體預期 {expected_addr} 不符")
            if wf_vs_code_mismatch:
                reasons.append(f"波形解碼地址 {wf_addr} 與程式碼設定 {cfg_addr} 不符")
            if wf_nack:
                reasons.append("波形第 9 位實測為 NACK")
            addr_status = "MISMATCH"
            addr_detail = "；".join(reasons) + "。"
        elif has_layer3 and wf_ack != "ACK":
            addr_status = "PENDING"
            addr_detail = "已比對地址，但波形尚未解出明確第 9 位 ACK 應答。"
        else:
            addr_status = "PASS"
            addr_detail = "軟硬體與解碼地址一致" + ("，且第 9 位實測收到正常 ACK。" if wf_ack == "ACK" else "。")

        findings.append(
            DeterministicFinding(
                rule="i2c_address_check",
                label="Code vs Netlist vs 波形地址比對",
                status=addr_status,
                configured=cfg_desc,
                expected=exp_desc,
                detail=addr_detail,
                evidence_ids=addr_ev_ids,
            )
        )

    # Rule 3: UM10204 0.3-0.7 VDD Rise Time (fixed VDD reference; never confuse 10-90% summary or pass low-peak V_IH failure)
    theo_tr_ns: float | None = None
    if circuit_info["pullup_ohm"] is not None:
        cb = circuit_info["bus_cap_f"] or 100e-12
        theo_tr_ns = round(calc_i2c_rise_time_ns(circuit_info["pullup_ohm"], cb), 1)
    elif circuit_info["pullup_populated"] is False:
        cb = circuit_info["bus_cap_f"] or 100e-12
        theo_tr_ns = round(calc_i2c_rise_time_ns(45_000.0, cb), 1)

    rise_failed = False
    failed_vih = bool(waveform_info.get("failed_to_reach_vih"))
    if has_layer3 and failed_vih:
        rise_failed = True
        v_peak = waveform_info.get("v_peak_v")
        vdd_ref = waveform_info.get("vdd_ref_v") or circuit_info.get("vcc_v") or 3.3
        findings.append(
            DeterministicFinding(
                rule="i2c_rise_time_check",
                label="I2C SDA 實測上升時間驗證 (UM10204 0.3–0.7 VDD)",
                status="FAIL",
                measured=f"峰值 {v_peak:.2f} V (< 0.7 VDD)" if isinstance(v_peak, (int, float)) else "未達 0.7 VDD",
                limit=f"≥ {0.7 * vdd_ref:.2f} V 且 t_r ≤ {spec_limit_ns:g} ns",
                detail=f"SDA 高電平峰值未達 UM10204 規定的 0.7 VDD（{0.7 * vdd_ref:.2f} V），無法形成有效邏輯高電平。",
                evidence_ids=[eid for eid in (ev_wf, ev_ds) if eid],
            )
        )
    elif has_layer3 and wf_rise_um_ns is not None:
        rise_failed = wf_rise_um_ns > spec_limit_ns
        findings.append(
            DeterministicFinding(
                rule="i2c_rise_time_check",
                label="I2C SDA 實測上升時間驗證 (UM10204 0.3–0.7 VDD)",
                status="FAIL" if rise_failed else "PASS",
                measured=f"{wf_rise_um_ns:g} ns",
                limit=f"≤ {spec_limit_ns:g} ns",
                detail=(
                    f"UM10204 (0.3–0.7 VDD) 實測上升時間 {wf_rise_um_ns:g} ns 超出 {mode_label} 上限 {spec_limit_ns:g} ns。"
                    if rise_failed
                    else f"UM10204 (0.3–0.7 VDD) 實測上升時間 {wf_rise_um_ns:g} ns 符合 {mode_label} 時序規範。"
                ),
                evidence_ids=[eid for eid in (ev_wf, ev_ds) if eid],
            )
        )
    elif has_layer3:
        only_10_90 = wf_rise_10_90 is not None
        findings.append(
            DeterministicFinding(
                rule="i2c_rise_time_check",
                label="I2C SDA 實測上升時間驗證 (UM10204 0.3–0.7 VDD)",
                status="PENDING",
                measured=f"僅有 10%–90% 摘要 {wf_rise_10_90:g} ns" if only_10_90 else "未測得有效上升沿",
                limit=f"≤ {spec_limit_ns:g} ns (0.3–0.7 VDD)",
                detail=(
                    "僅收到 10%–90% 摘要數值，無法直接替代 UM10204 0.3–0.7 VDD 門檻判定，請上傳原始示波器 CSV。"
                    if only_10_90
                    else "波形中未抽出有效 0.3–0.7 VDD 上升沿數值，請確認探棒觸發點與取樣率。"
                ),
                evidence_ids=[eid for eid in (ev_wf, ev_ds) if eid],
            )
        )
    elif has_layer2 and theo_tr_ns is not None and ev_circuit:
        rise_failed = theo_tr_ns > spec_limit_ns
        findings.append(
            DeterministicFinding(
                rule="i2c_rc_estimate",
                label="UM10204 理論 RC 上升沿估算 (t_r = 0.8473·R_p·C_b)",
                status="WARN" if rise_failed else "PASS",
                measured=f"理論 {theo_tr_ns:g} ns",
                limit=f"≤ {spec_limit_ns:g} ns",
                detail=(
                    "上拉阻值或匯流排電容偏大導致理論上升沿超標，建議上傳示波器 CSV 完成實測鐵證。"
                    if rise_failed
                    else "理論 RC 時間常數處於合理區間，仍建議上傳波形確認實測值。"
                ),
                evidence_ids=[ev_circuit, ev_ds],
            )
        )

    allow_pullup_mod = can_authorize_pullup_modification(
        domain="i2c",
        current_layer=current_layer,
        circuit_info=circuit_info,
        onboard_pullup_confirmed=onboard_pullup_confirmed,
    )

    return {
        "ledger": ledger,
        "findings": findings,
        "current_layer": current_layer,
        "strength": strength,
        "code_file": code_file,
        "addr_line": addr_line,
        "cfg_addr": cfg_addr,
        "expected_addr": expected_addr,
        "clock_hz": clock_hz,
        "clock_invalid": clock_invalid,
        "mode_label": mode_label,
        "spec_limit_ns": spec_limit_ns,
        "ev_code": ev_code,
        "ev_circuit": ev_circuit,
        "ev_wf": ev_wf,
        "ev_ds": ev_ds,
        "addr_mismatch": addr_mismatch,
        "addr_status": addr_status,
        "rise_failed": rise_failed,
        "failed_vih": failed_vih,
        "wf_rise_um_ns": wf_rise_um_ns,
        "theo_tr_ns": theo_tr_ns,
        "wf_addr": wf_addr,
        "wf_ack": wf_ack,
        "allow_pullup_mod": allow_pullup_mod,
        "onboard_pullup_confirmed": onboard_pullup_confirmed,
        "has_layer3": has_layer3,
    }


def _build_i2c_narrative(state: dict[str, Any], code_info: dict[str, Any], circuit_info: dict[str, Any]) -> dict[str, Any]:
    """Step 2: Assemble deterministic causal chain, safe actions, follow-up questions, and summary."""
    causal_chain: list[WhatIfCausalItem] = []
    actions: list[RecommendedAction] = []
    missing: list[str] = []
    questions: list[FollowUpQuestion] = []

    current_layer: int = state["current_layer"]
    code_file: str = state["code_file"]
    addr_line: int = state["addr_line"]
    cfg_addr: str | None = state["cfg_addr"]
    expected_addr: str | None = state["expected_addr"]
    clock_hz: int | None = state["clock_hz"]
    ev_code: str = state["ev_code"]
    ev_circuit: str | None = state["ev_circuit"]
    ev_wf: str | None = state["ev_wf"]
    ev_ds: str = state["ev_ds"]
    spec_limit_ns: float = state["spec_limit_ns"]
    mode_label: str = state["mode_label"]
    wf_rise_um_ns: float | None = state["wf_rise_um_ns"]
    theo_tr_ns: float | None = state["theo_tr_ns"]

    if state["clock_invalid"]:
        causal_chain.append(
            WhatIfCausalItem(
                cause=f"程式碼將 I2C 時鐘設為不合法數值（{clock_hz} Hz）",
                effect="超出 ESP32 與 I2C 匯流排規範上限（Standard 100 kHz / Fast 400 kHz）",
                consequence="匯流排初始化失敗或無法正確產生 SCL 時脈",
                severity="high",
            )
        )
        actions.append(
            RecommendedAction(
                priority=1,
                domain="software",
                action=f"將 {code_info['i2c_clock_file']} 第 {code_info['i2c_clock_line']} 行的 I2C 時鐘修正為 100000 (100 kHz) 或 400000 (400 kHz)",
                rationale="消除不合法的時脈頻率單位錯誤（例如誤將 kHz 寫成 MHz）。",
                evidence_ids=[ev_code, ev_ds],
                target_label=f"{code_info['i2c_clock_file']}:L{code_info['i2c_clock_line']}",
                highlight_target=CodeLineHighlight(file=code_info["i2c_clock_file"], line=code_info["i2c_clock_line"]),
            )
        )

    if current_layer == 1:
        missing.extend(["硬體 SDO 腳位與 SDA/SCL 上拉電阻狀態（netlist.json 或人工確認）", "TP1 (SDA) / TP2 (SCL) 實測示波器波形 CSV"])
        questions.append(
            FollowUpQuestion(
                id="q_sdo_pullup",
                question="BME280 的 SDO 腳位接去哪裡，且 SDA / SCL 是否有外接上拉電阻（阻值多少）？",
                why_needed="確認實體 I2C 地址（0x76 vs 0x77）並以 UM10204 估算 RC 上升沿。",
                suggested_options=[
                    "SDO=GND (0x76)，上拉電阻為 47kΩ 故障檔（+470pF）",
                    "SDO=GND (0x76)，未接外部上拉電阻（OPEN）",
                    "SDO=GND (0x76)，已接 4.7kΩ 正常上拉",
                ],
                target_layer=2,
            )
        )
        if cfg_addr:
            causal_chain.append(
                WhatIfCausalItem(
                    cause=f"若硬體 SDO=GND (0x76) 但 {code_file}:L{addr_line} 設為 {cfg_addr}",
                    effect="I2C 定址幀第 9 位收不到 ACK",
                    consequence="感測器無回應、初始化回傳錯誤",
                    severity="medium",
                )
            )
        actions.append(
            RecommendedAction(
                priority=len(actions) + 1,
                domain="measurement",
                action="先確認硬體 SDO 接線與板載／外部上拉電阻狀態（或上傳 netlist.json）",
                rationale="目前僅有 Layer 1 證據，禁止猜測硬體變更；補齊 Layer 2 拓撲即可縮小根因。",
                evidence_ids=[ev_code, ev_ds],
                target_label="硬體與 EDA 檔案",
            )
        )
        clk_note = f"時鐘 {clock_hz / 1000:g} kHz" if clock_hz is not None else "未指定時鐘頻率"
        addr_note = f"I2C 地址 {cfg_addr}" if cfg_addr else "未抽出 I2C 地址"
        summary = (
            f"【Layer 1 冷啟動 · 低證據強度】已掃描 {code_file}（{addr_note}、{clk_note}）。"
            + (" 偵測到不合法時鐘頻率單位，請先修正為 100 kHz / 400 kHz。" if state["clock_invalid"] else "")
            + " 因尚未收到硬體 Netlist 與示波器波形，請先回覆追問確認 SDO 腳位與板載上拉狀態，再補傳波形 CSV 收斂證據。"
        )
    else:
        if state["addr_mismatch"]:
            target_fix = expected_addr or "0x76"
            causal_chain.append(
                WhatIfCausalItem(
                    cause=f"{code_file} 第 {addr_line} 行地址 {cfg_addr or '未指定'}（或實測解碼 {state['wf_addr'] or '未解出'}）與硬體預期 {target_fix} 不一致",
                    effect="定址位元組無法匹配從機，第 9 個時鐘週期出現 NACK",
                    consequence="BME280 無回應、讀不到 Chip ID (0x60)",
                    severity="high",
                )
            )
            actions.append(
                RecommendedAction(
                    priority=len(actions) + 1,
                    domain="software",
                    action=f"將 {code_file} 第 {addr_line} 行的 I2C 地址對齊硬體設定（改為 {target_fix}）",
                    rationale="對齊硬體 SDO 腳位地址，消除第 9 位 NACK。",
                    evidence_ids=[eid for eid in (ev_code, ev_circuit, ev_wf, ev_ds) if eid],
                    target_label=f"{code_file}:L{addr_line}",
                    highlight_target=CodeLineHighlight(file=code_file, line=addr_line),
                )
            )

        if state["rise_failed"]:
            causal_chain.append(
                WhatIfCausalItem(
                    cause=(
                        f"上拉阻值偏大（{circuit_info['pullup_ohm'] / 1000:g} kΩ）或缺少適當上拉"
                        if circuit_info["pullup_ohm"] is not None
                        else "I2C 匯流排 RC 充電時間過長"
                    ),
                    effect=(
                        f"UM10204 (0.3–0.7 VDD) 實測上升時間達 {wf_rise_um_ns:g} ns"
                        if wf_rise_um_ns is not None
                        else (
                            "SDA 實測高電平峰值未達 0.7 VDD 邏輯高電平門檻"
                            if state["failed_vih"]
                            else (
                                f"理論上升時間高達 {theo_tr_ns:g} ns"
                                if theo_tr_ns is not None
                                else "I2C 上升沿時序不符 UM10204 規範"
                            )
                        )
                    ),
                    consequence=f"違反 NXP UM10204 {mode_label} ≤ {spec_limit_ns:g} ns 時序規範",
                    severity="high" if state["has_layer3"] else "medium",
                )
            )
            if state["allow_pullup_mod"]:
                actions.append(
                    RecommendedAction(
                        priority=len(actions) + 1,
                        domain="hardware",
                        action="確認斷電且無重複板載上拉後，將 Zone A 上拉跳帽 J_PU 切至 4.7 kΩ 檔位（並以 I2C 計算器覆核 I_OL ≤ 3 mA）",
                        rationale=f"降低 R_p·C_b 時間常數，將 0.3–0.7 VDD 上升時間壓回 ≤ {spec_limit_ns:g} ns。",
                        evidence_ids=[eid for eid in (ev_circuit, ev_wf, ev_ds) if eid],
                        recommended_calc="i2c",
                    )
                )
            else:
                actions.append(
                    RecommendedAction(
                        priority=len(actions) + 1,
                        domain="measurement",
                        action="先確認感測器模組是否已有內建板載上拉電阻並核對實際線路與等效阻抗，確認前暫停修改硬體",
                        rationale="安全門檻：未明確確認無板載上拉（onboard_pullup_confirmed=no）或未驗完上拉拓撲與 I_OL ≤ 3 mA 前，禁止直接建議並聯／改接電阻。",
                        evidence_ids=[eid for eid in (ev_circuit, ev_wf, ev_ds) if eid],
                    )
                )
                if state["onboard_pullup_confirmed"] == "unknown":
                    questions.append(
                        FollowUpQuestion(
                            id="q_onboard_pullup",
                            question="請確認感測器模組（如 BME280 分線板）是否已有內建板載上拉電阻？",
                            why_needed="安全門檻需先確認無衝突板載上拉電阻且並聯後 I_OL ≤ 3 mA，才能建議修改或切換 4.7 kΩ 上拉。",
                            suggested_options=[
                                "已確認無板載上拉（onboard_pullup=no）",
                                "模組已有板載上拉（onboard_pullup=yes）",
                                "尚未確認，需先斷電量測",
                            ],
                            target_layer=3,
                        )
                    )

        if current_layer == 2:
            missing.append("TP1 (SDA) / TP2 (SCL) 實測示波器波形 CSV")
            questions.append(
                FollowUpQuestion(
                    id="q_waveform_csv",
                    question="請上傳 TP1 (SDA) 與 TP2 (SCL) 示波器 3 欄 CSV 波形完成最終物理驗證。",
                    why_needed="確定性量測 0.3–0.7 VDD 實際上升時間（ns）並解碼第 9 位 ACK/NACK。",
                    suggested_options=["上傳 waveform_fault.csv 故障實測波形", "上傳 waveform_ok.csv 修復後對照波形"],
                    target_layer=3,
                )
            )
            actions.append(
                RecommendedAction(
                    priority=len(actions) + 1,
                    domain="measurement",
                    action="於 TP1 (SDA) 與 TP2 (SCL) 擷取示波器波形並匯入 CSV（探棒設 10×、地線夾僅夾 GND）",
                    rationale="以實測物理波形將診斷推進至 High Evidence。",
                    evidence_ids=[eid for eid in (ev_circuit, ev_ds) if eid],
                    target_label="通用波形與量測",
                )
            )
            summary = (
                "【Layer 2 中證據強度】已完成程式碼與硬體拓撲交叉比對"
                + ("，鎖定 I2C 地址衝突與上拉阻值風險；" if (state["addr_mismatch"] and state["rise_failed"]) else "；")
                + "請補傳 TP1/TP2 示波器 CSV 完成 Layer 3 物理驗證。"
            )
        else:
            if not actions:
                actions.append(
                    RecommendedAction(
                        priority=1,
                        domain="measurement",
                        action="已通過既有波形檢核，可於序列埠確認 BME280 Chip ID (0x60) 連續讀值穩定度",
                        rationale="確認通訊層與感測器初始化恢復正常。",
                        evidence_ids=[eid for eid in (ev_wf, ev_ds) if eid],
                    )
                )
            else:
                actions.append(
                    RecommendedAction(
                        priority=len(actions) + 1,
                        domain="measurement",
                        action="修改後於 TP1/TP2 重抓波形上傳驗證 UM10204 上升時間達標與 0x76 ACK",
                        rationale="閉環確認軟硬體修正皆已生效。",
                        evidence_ids=[eid for eid in (ev_wf, ev_ds) if eid],
                    )
                )

            if state["addr_mismatch"] and state["rise_failed"]:
                rise_desc = (
                    f"UM10204 (0.3–0.7 VDD) 實測上升時間 {wf_rise_um_ns:g} ns 超出 {mode_label} 上限（≤ {spec_limit_ns:g} ns）"
                    if wf_rise_um_ns is not None
                    else "SDA 高電平峰值未達 0.7 VDD 門檻"
                )
                summary = (
                    f"【Layer 3 鐵證確認（高證據強度）】四方交叉驗證鎖定雙重故障："
                    f"① 地址比對失敗（Code={cfg_addr or '未抽出'}、WF={state['wf_addr'] or '未解出'}({state['wf_ack'] or '?'}) vs 硬體預期 {expected_addr or '未提供'}）；"
                    f"② {rise_desc}。"
                )
            elif state["rise_failed"]:
                summary = (
                    f"【Layer 3 鐵證確認（高證據強度）】UM10204 (0.3–0.7 VDD) 實測上升時間達 {wf_rise_um_ns:g} ns，"
                    f"超出 {mode_label} 上限（≤ {spec_limit_ns:g} ns）。"
                    if wf_rise_um_ns is not None
                    else "【Layer 3 鐵證確認（高證據強度）】SDA 高電平峰值未達 0.7 VDD，無法形成合法邏輯高電平。"
                )
            elif state["addr_mismatch"]:
                summary = (
                    f"【Layer 3 鐵證確認（高證據強度）】上升沿未超標，但地址比對失敗"
                    f"（Code={cfg_addr or '未抽出'}、WF={state['wf_addr'] or '未解出'}({state['wf_ack'] or '?'}) vs 硬體預期 {expected_addr or '未提供'}）。"
                )
            elif state["addr_status"] == "PASS" and wf_rise_um_ns is not None and state["wf_ack"] == "ACK" and (state["wf_addr"] or cfg_addr):
                summary = (
                    f"【Layer 3 驗證通過（高證據強度）】UM10204 (0.3–0.7 VDD) 實測上升時間 {wf_rise_um_ns:g} ns，"
                    f"且 {state['wf_addr'] or cfg_addr} 收到正常 ACK，I2C 軟硬體與時序均達標。"
                )
            else:
                summary = (
                    "【Layer 3 局部波形驗證】已匯入實測波形，但尚未同時取得可互比的 I2C 地址、完整 0.3–0.7 VDD 上升沿與第 9 位 ACK 驗證，"
                    "維持局部待補狀態，請補齊程式碼／網表地址或完整示波器 CSV。"
                )

    return {
        "diagnosis_summary": summary,
        "what_if_causal_chain": causal_chain,
        "recommended_actions": actions,
        "missing_information": missing,
        "follow_up_questions": questions,
    }


def solve_i2c_zone_a(
    *,
    code_info: dict[str, Any],
    circuit_info: dict[str, Any],
    waveform_info: dict[str, Any],
    manual_measurements: list[dict[str, Any]],
    qa_answers: dict[str, str],
    onboard_pullup_confirmed: str = "unknown",
) -> dict[str, Any]:
    """Run deterministic Zone A I2C solver strictly prior to LLM synthesis."""
    state = _evaluate_i2c_state(
        code_info=code_info,
        circuit_info=circuit_info,
        waveform_info=waveform_info,
        manual_measurements=manual_measurements,
        qa_answers=qa_answers,
        onboard_pullup_confirmed=onboard_pullup_confirmed,
    )
    narrative = _build_i2c_narrative(state, code_info, circuit_info)
    return {
        "domain": "i2c",
        "recommended_calculator": "i2c",
        "current_layer": state["current_layer"],
        "evidence_strength": state["strength"],
        "evidence_items": state["ledger"].items,
        "deterministic_findings": state["findings"],
        "allow_pullup_modification": state["allow_pullup_mod"],
        **narrative,
    }
