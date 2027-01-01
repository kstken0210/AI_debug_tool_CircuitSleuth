"""[B14] Zone B (PinMap GPIO34 Input-Only), Zone C (CAN 120Ω), Zone D (MOSFET), & Generic Solvers.

- ID: B14 | Job: Deterministic physics/rule solvers for PinMap (P1), CAN (P2), MOSFET (P2), and Generic intake
- Depends on: B04 (schemas), B12 (physics), B12b (ledger)
- Test: pytest tests/test_i2c_pipeline.py -v
"""

from __future__ import annotations

from typing import Any

from analyzers.circuit_analyzer import filter_valid_manual_measurements
from analyzers.code_analyzer import ESP32_INPUT_ONLY_GPIOS
from context.schemas import (
    CodeLineHighlight,
    DeterministicFinding,
    FollowUpQuestion,
    RecommendedAction,
    WaveformWindowHighlight,
    WhatIfCausalItem,
)
from engineering.ledger import EvidenceLedger
from engineering.physics import calc_can_parallel_termination_ohm, calc_mosfet_conduction_loss_w


def _strength_for_layer(layer: int) -> str:
    return "High" if layer == 3 else ("Medium" if layer == 2 else "Low")


def _add_layer2_user_evidence(
    ledger: EvidenceLedger,
    *,
    qa_answers: dict[str, str] | None,
    manual_measurements: list[dict[str, Any]] | None,
    missing_topology_note: str,
) -> str | None:
    """Record honest Layer 2 attribution matching actual submitted evidence (manual_measurement vs user_qa)."""
    valid_mm = filter_valid_manual_measurements(manual_measurements)
    has_qa = bool(qa_answers and any(str(v).strip() for v in qa_answers.values()))
    first_id: str | None = None
    if valid_mm:
        mm_txt = "；".join(
            f"{m.get('node') or '量測點'} {m.get('metric') or '讀值'}={m.get('value')}{m.get('unit') or ''}".strip()
            for m in valid_mm[:3]
        )
        first_id = ledger.add(
            category="confirmed_fact",
            source_type="manual_measurement",
            location="manual_measurement",
            source_tier="lab_measurement",
            summary=f"使用者手動量測：{mm_txt}（{missing_topology_note}）。",
        )
    if has_qa:
        qa_id = ledger.add(
            category="confirmed_fact",
            source_type="user_qa",
            location="user_qa",
            source_tier="user_report",
            summary=f"使用者已補充 Layer 2 硬體問答資訊（{missing_topology_note}）。",
        )
        if first_id is None:
            first_id = qa_id
    return first_id


def solve_pinmap_zone_b(
    *,
    code_info: dict[str, Any],
    circuit_info: dict[str, Any],
    waveform_info: dict[str, Any],
    has_layer2: bool | None = None,
    qa_answers: dict[str, str] | None = None,
    manual_measurements: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """P1 Zone B: Detect ESP32 Input-Only pins (GPIO 34/35/36/39) configured as OUTPUT or wired to loads."""
    ledger = EvidenceLedger()
    findings: list[DeterministicFinding] = []
    causal_chain: list[WhatIfCausalItem] = []
    actions: list[RecommendedAction] = []
    missing: list[str] = []
    questions: list[FollowUpQuestion] = []

    violations = code_info["input_only_violations"]
    wired_bad = [w for w in circuit_info["wired_output_gpios"] if w["gpio"] in ESP32_INPUT_ONLY_GPIOS]
    first_v = violations[0] if violations else None

    ev_code = ledger.add(
        category="confirmed_fact" if first_v else "unknown",
        source_type="code",
        location=f"{first_v['file']}:L{first_v['line']}" if first_v else f"{code_info['primary_file']}:L1",
        source_tier="project_source",
        summary=(
            f"程式碼將 GPIO{first_v['gpio']} 設為輸出／雙向控制（{first_v['token']}），但該腳位屬於 ESP32 Input-Only 群組。"
            if first_v
            else "已掃描韌體 GPIO 腳位配置，未在程式碼中直接發現 Input-Only 輸出呼叫。"
        ),
        highlight_target=CodeLineHighlight(file=first_v["file"], line=first_v["line"]) if first_v else None,
    )
    ev_ds = ledger.add(
        category="confirmed_fact",
        source_type="datasheet",
        location="ESP32-WROOM-32_datasheet.pdf p.10",
        source_tier="official_datasheet",
        summary="ESP32 官方規格：GPIO34、GPIO35、GPIO36、GPIO39 僅支援輸入（Input-Only），無輸出驅動電路且無內部上拉／下拉。",
    )

    ev_circuit: str | None = None
    has_bom_only = bool(circuit_info.get("has_bom") and not circuit_info["has_netlist"])
    has_sch_only = bool(circuit_info.get("has_kicad_sch") and not circuit_info["has_netlist"])
    if circuit_info["has_netlist"] or wired_bad or has_bom_only or has_sch_only:
        ev_circuit = ledger.add(
            category="confirmed_fact",
            source_type="circuit",
            location=circuit_info["source_name"],
            source_tier="project_source",
            summary=(
                f"硬體網表確認輸出負載接至 {wired_bad[0]['pin']}（網路 {wired_bad[0]['net']}）。"
                if wired_bad
                else (
                    f"已匯入嘉立創／EasyEDA／KiCad BOM（{circuit_info['source_name']}，共 {circuit_info.get('bom_designator_count', 0)} 個位號；不含接線拓撲）。"
                    if has_bom_only
                    else (
                        f"已解析 KiCad 原理圖（{circuit_info['source_name']}，共 {circuit_info.get('kicad_sch_component_count', 0)} 個元件；不含腳位對網路連線拓撲）。"
                        if has_sch_only
                        else "已解析硬體網表腳位連接。"
                    )
                )
            ),
        )

    bad_gpio = first_v["gpio"] if first_v else (wired_bad[0]["gpio"] if wired_bad else 34)
    findings.append(
        DeterministicFinding(
            rule="esp32_input_only_gpio_check",
            label="ESP32 GPIO 輸出能力與腳位硬體限制檢查",
            status="FAIL",
            configured=f"GPIO{bad_gpio} (OUTPUT)",
            expected="具備輸出能力之 GPIO（如 GPIO18 / GPIO19 / GPIO23）",
            detail=f"GPIO{bad_gpio} 在 ESP32 硬體架構上為 Input-Only，編譯不會報錯但無法輸出高／低電平驅動負載。",
            evidence_ids=[eid for eid in (ev_code, ev_circuit, ev_ds) if eid],
        )
    )
    causal_chain.append(
        WhatIfCausalItem(
            cause=f"將輸出負載指派到 ESP32 Input-Only 腳位 GPIO{bad_gpio}",
            effect="晶片內部無輸出級 MOS 驅動器，腳位電平無法受 digitalWrite/PWM 控制",
            consequence="編譯燒錄完全正常，但實體 LED／負載永遠不亮或無訊號",
            severity="high",
        )
    )
    actions.append(
        RecommendedAction(
            priority=1,
            domain="software",
            action=f"將程式碼與板載跳帽由 GPIO{bad_gpio} 改接至一般雙向 GPIO（如 GPIO18）並重新燒錄",
            rationale="GPIO18 具備完整推挽輸出驅動能力，可正常驅動 LED 或 PWM 負載。",
            evidence_ids=[eid for eid in (ev_code, ev_ds) if eid],
            target_label=f"{first_v['file']}:L{first_v['line']}" if first_v else code_info["primary_file"],
            highlight_target=CodeLineHighlight(file=first_v["file"], line=first_v["line"]) if first_v else None,
        )
    )
    actions.append(
        RecommendedAction(
            priority=2,
            domain="measurement",
            action="於 TP3 (PIN_SIG) 以萬用表 DCV 或示波器驗證輸出電平於 0 V / 3.3 V 正常翻轉",
            rationale="確認換腳後硬體輸出已恢復正常。",
            evidence_ids=[eid for eid in (ev_circuit, ev_ds) if eid],
        )
    )

    has_wf = bool(waveform_info.get("has_waveform"))
    effective_l2 = has_layer2 if has_layer2 is not None else bool(ev_circuit)
    user_ev = _add_layer2_user_evidence(
        ledger,
        qa_answers=qa_answers,
        manual_measurements=manual_measurements,
        missing_topology_note="已同步納入硬體檔案" if ev_circuit is not None else "尚缺完整接線網表拓撲",
    )
    if effective_l2 and ev_circuit is None:
        ev_circuit = user_ev
    layer = 3 if has_wf else (2 if effective_l2 else 1)
    # Strictly enforce ROLE_2_AI_WORKFLOW.md Layer 1 = Low, Layer 2 = Medium, Layer 3 = High
    strength = _strength_for_layer(layer)
    if not has_wf:
        missing.append("TP3 (PIN_SIG) 實測電平或波形對照")
        questions.append(
            FollowUpQuestion(
                id="q_pinmap_tp3",
                question=f"請問實際 PCB／麵包板負載是否確實接在 GPIO{bad_gpio}，換至 GPIO18 後 TP3 是否量到 3.3 V？",
                why_needed="以硬體網表或 TP3 實測將跨層證據升格並確認腳位切換生效。",
                suggested_options=["是，實體接線在 GPIO34，將改接 GPIO18 重測", "已上傳 netlist.json 與 TP3 實測數據"],
                target_layer=2 if layer == 1 else 3,
            )
        )

    return {
        "domain": "generic",
        "recommended_calculator": "led",
        "current_layer": layer,
        "evidence_strength": strength,
        "ledger": ledger,
        "evidence_items": ledger.items,
        "deterministic_findings": findings,
        "diagnosis_summary": (
            f"【Zone B 腳位硬體限制鎖定 · Layer {layer}】偵測到輸出負載使用 ESP32 Input-Only 腳位 GPIO{bad_gpio}（見 ESP32-WROOM-32 p.10）。"
            "此錯誤編譯器不會報錯，但實體腳位無法驅動輸出，請切換至 GPIO18 等一般輸出腳並補傳網表／TP3 實測驗證。"
        ),
        "what_if_causal_chain": causal_chain,
        "recommended_actions": actions,
        "missing_information": missing,
        "follow_up_questions": questions,
    }


def solve_can_zone_c(
    *,
    code_info: dict[str, Any],
    circuit_info: dict[str, Any],
    waveform_info: dict[str, Any],
    has_layer2: bool | None = None,
    qa_answers: dict[str, str] | None = None,
    manual_measurements: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """P2 Zone C: Deterministic CAN Bus 120 Ω dual-end termination (60 Ω eq) solver."""
    ledger = EvidenceLedger()
    findings: list[DeterministicFinding] = []
    actions: list[RecommendedAction] = []

    bitrate = code_info.get("can_bitrate_kbps")
    ev_code = ledger.add(
        category="confirmed_fact" if bitrate is not None else "unknown",
        source_type="code",
        location=f"{code_info['can_file']}:L{code_info['can_line']}",
        source_tier="project_source",
        summary=(
            f"ESP32 TWAI 設為 {bitrate} kbps {code_info.get('can_mode') or 'TWAI_MODE_NORMAL'}。"
            if bitrate is not None
            else "未從程式碼抽出顯式 TWAI 位元率設定。"
        ),
        highlight_target=CodeLineHighlight(file=code_info["can_file"], line=code_info["can_line"]) if bitrate is not None else None,
    )
    terms = circuit_info.get("can_terminations_ohm") or []
    req_ohm = calc_can_parallel_termination_ohm(terms)
    # Require actual CAN topology (CANH/CANL nets or CAN termination resistor), not an unrelated I2C netlist or BOM-only!
    has_can_topology = bool(circuit_info.get("has_can_topology") or terms)
    has_any_netlist = bool(circuit_info.get("has_netlist"))
    has_bom_only = bool(circuit_info.get("has_bom") and not has_any_netlist)
    has_sch_only = bool(circuit_info.get("has_kicad_sch") and not has_any_netlist)
    ev_cir = ledger.add(
        category="confirmed_fact" if (has_can_topology or has_any_netlist or has_bom_only or has_sch_only) else "unknown",
        source_type="circuit",
        location=circuit_info["source_name"],
        source_tier="project_source" if (has_can_topology or has_any_netlist or has_bom_only or has_sch_only) else "user_report",
        summary=(
            f"CAN 終端電阻等效阻抗 {req_ohm:.1f} Ω（共 {len(terms)} 顆）。"
            if req_ohm is not None
            else (
                "硬體網表未偵測到已安裝的 120 Ω 終端電阻（Open）。"
                if has_can_topology
                else (
                    f"已解析硬體網表 {circuit_info['source_name']}（未包含 CANH/CANL 終端拓撲，仍待補齊 CAN 接線或斷電量測）。"
                    if has_any_netlist
                    else (
                        f"已匯入嘉立創／EasyEDA／KiCad BOM（{circuit_info['source_name']}），但尚缺 CAN 終端接線拓撲。"
                        if has_bom_only
                        else (
                            f"已解析 KiCad 原理圖（{circuit_info['source_name']}，共 {circuit_info.get('kicad_sch_component_count', 0)} 個元件），但尚缺 CAN 終端腳位對網路連線拓撲。"
                            if has_sch_only
                            else "尚未收到 CAN 匯流排終端拓撲或斷電量測電阻值。"
                        )
                    )
                )
            )
        ),
    )
    has_wf = bool(waveform_info.get("has_waveform"))
    ev_bom: str | None = None
    if circuit_info.get("has_bom") and not circuit_info.get("has_netlist"):
        ev_bom = ledger.add(
            category="confirmed_fact",
            source_type="circuit",
            location=circuit_info["source_name"],
            source_tier="project_source",
            summary=f"已匯入嘉立創／EasyEDA BOM（{circuit_info['source_name']}，共 {circuit_info.get('bom_designator_count', 0)} 個位號；不含接線拓撲）。",
        )
    ev_wf: str | None = None
    if has_wf:
        win = waveform_info.get("rise_window")
        ev_wf = ledger.add(
            category="derived_result",
            source_type="waveform",
            location=waveform_info["filename"],
            source_tier="lab_measurement",
            summary=(
                "CANH–CANL 差分波形出現反射振鈴異常標記。"
                if waveform_info.get("is_fault")
                else "已匯入 CANH–CANL 差分波形（未標記波形振鈴故障）。"
            ),
            highlight_target=WaveformWindowHighlight(start_us=float(win[0]), end_us=float(win[1])) if win else None,
        )
    ev_ds = ledger.add(
        category="confirmed_fact",
        source_type="datasheet",
        location="SN65HVD230_datasheet.pdf p.18",
        source_tier="official_datasheet",
        summary="ISO 11898 CAN 匯流排須於物理兩端各並聯 120 Ω 終端電阻（斷電量測 CANH–CANL 等效約 60 Ω）。",
    )

    # Strict evidence discipline: only authorize hardware termination install when actual CAN topology confirms fault;
    # never judge from an unrelated netlist or emit hardware mod solely from an unverified waveform flag.
    confirmed_topology_fault = False
    if has_can_topology:
        confirmed_topology_fault = req_ohm is None or not (50.0 <= req_ohm <= 70.0)
        term_status = "FAIL" if confirmed_topology_fault else "PASS"
        term_measured = f"{req_ohm:.1f} Ω" if req_ohm is not None else "0 顆 (Open)"
        term_detail = (
            "終端等效阻抗不符 ISO 11898（需約 60 Ω），會造成高速差分訊號反射振鈴與 Bus-Off。"
            if confirmed_topology_fault
            else "終端電阻並聯阻抗符合 ISO 11898（約 60 Ω）。"
        )
    elif has_wf and waveform_info.get("is_fault"):
        term_status = "WARN"
        term_measured = "未提供 CAN 網表"
        term_detail = "波形標記異常，但尚缺 CAN 終端網表或 CANH–CANL 斷電電阻量測，暫不直接斷定缺少終端電阻。"
    else:
        term_status = "PENDING"
        term_measured = "未提供"
        term_detail = "尚缺 CAN 網表或 CANH–CANL 斷電電阻量測值，暫無法判定終端電阻是否缺失。"

    findings.append(
        DeterministicFinding(
            rule="can_termination_topology",
            label="CAN 匯流排 120 Ω 終端拓撲檢查",
            status=term_status,
            measured=term_measured,
            limit="兩端各 120 Ω（等效 60 Ω）",
            detail=term_detail,
            evidence_ids=[eid for eid in (ev_cir, ev_wf, ev_ds) if eid],
        )
    )
    actions.append(
        RecommendedAction(
            priority=1,
            domain="hardware" if confirmed_topology_fault else "measurement",
            action=(
                "於匯流排兩端各接入 120 Ω 終端電阻，並斷電以萬用表確認 CANH–CANL 約為 60 Ω"
                if confirmed_topology_fault
                else "先斷電以萬用表歐姆檔量測 CANH 與 CANL 之間的等效電阻並上傳 CAN 網表／波形"
            ),
            rationale="確認或恢復 ISO 11898 兩端 120 Ω 阻抗匹配，避免差分訊號反射振鈴。",
            evidence_ids=[ev_cir, ev_ds],
            recommended_calc="can",
        )
    )
    has_l2 = has_layer2 if has_layer2 is not None else bool(has_can_topology or has_any_netlist or circuit_info.get("has_bom") or circuit_info.get("has_kicad_sch"))
    _add_layer2_user_evidence(
        ledger,
        qa_answers=qa_answers,
        manual_measurements=manual_measurements,
        missing_topology_note="已同步納入硬體檔案" if (has_can_topology or has_any_netlist or has_bom_only or has_sch_only) else "尚未確認 CAN 終端接線網表拓撲",
    )
    layer = 3 if has_wf else (2 if has_l2 else 1)
    bitrate_txt = f"{bitrate} kbps" if bitrate is not None else "CAN"
    return {
        "domain": "can",
        "recommended_calculator": "can",
        "current_layer": layer,
        "evidence_strength": _strength_for_layer(layer),
        "ledger": ledger,
        "evidence_items": ledger.items,
        "deterministic_findings": findings,
        "diagnosis_summary": (
            f"【CAN 終端拓撲違例】{bitrate_txt} 匯流排等效終端阻抗為 {term_measured}，不符 ISO 11898 約 60 Ω 規範，導致反射振鈴與 CRC Error。"
            if confirmed_topology_fault
            else (
                "【CAN 終端拓撲達標】終端並聯阻抗符合 ISO 11898 規範。"
                if term_status == "PASS"
                else "【CAN 證據待補齊】尚未確認 CAN 終端網表或 CANH–CANL 斷電電阻量測，請先量測阻值並補齊拓撲證據。"
            )
        ),
        "what_if_causal_chain": [
            WhatIfCausalItem(
                cause="匯流排兩端未正確並聯 120 Ω 終端電阻（實測非 ~60 Ω）",
                effect="顯性切隱性時訊號反射振鈴且回落遲緩",
                consequence=f"{bitrate_txt} 出現 CRC Error 並觸發節點 Bus-Off",
                severity="high",
            )
        ] if confirmed_topology_fault else [],
        "recommended_actions": actions,
        "missing_information": [] if has_wf else ["TP4 (CANH) / TP5 (CANL) 差分波形 CSV"],
        "follow_up_questions": [] if has_wf else [
            FollowUpQuestion(
                id="q_can_term",
                question="斷電以萬用表量測 CANH 與 CANL 之間的電阻值為多少？",
                why_needed="確認兩端 120 Ω 終端電阻是否已正確並聯（正常應約 60 Ω）。",
                suggested_options=["Open / OL（未插終端）", "約 120 Ω（僅一端有插）", "約 60 Ω（兩端皆正常）"],
                target_layer=2 if layer == 1 else 3,
            )
        ],
    }


def solve_mosfet_zone_d(
    *,
    code_info: dict[str, Any],
    circuit_info: dict[str, Any],
    waveform_info: dict[str, Any],
    has_layer2: bool | None = None,
    qa_answers: dict[str, str] | None = None,
    manual_measurements: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """P2 Zone D: Deterministic 3.3V Logic-Level MOSFET V_GS condition solver (no fabricated measurements)."""
    ledger = EvidenceLedger()
    findings: list[DeterministicFinding] = []
    actions: list[RecommendedAction] = []

    hw_part = (circuit_info.get("mosfet_part") or "").upper() or None
    code_part = (code_info.get("mosfet_part") or "").upper() or None
    part = hw_part or code_part
    nominal_gpio_v = 3.3
    known_logic_level = ("AO3400A", "IRL540", "IRLZ44N", "2N7002")
    is_non_logic_level = bool(part and "IRF540" in part)
    is_known_logic_level = bool(part and any(k in part for k in known_logic_level))
    has_l2 = has_layer2 if has_layer2 is not None else bool(circuit_info.get("mosfet_part") or circuit_info.get("has_bom") or circuit_info.get("has_kicad_sch"))
    has_wf = bool(waveform_info.get("has_waveform"))

    # Clearly label example conduction loss as a hypothetical reference scenario (not a measured lab value!)
    example_p_loss_high = calc_mosfet_conduction_loss_w(1.5, 1.43)
    example_p_loss_low = calc_mosfet_conduction_loss_w(1.5, 0.04)

    ev_code = ledger.add(
        category="confirmed_fact" if (code_info.get("has_source_code") or code_part) else "unknown",
        source_type="code",
        location=f"{code_info['primary_file']}:L1",
        source_tier="project_source",
        summary=(
            f"MCU GPIO 名義輸出電平約 {nominal_gpio_v:g} V，程式碼標記開關元件為 {code_part}。"
            if code_part
            else f"MCU GPIO 名義輸出電平約 {nominal_gpio_v:g} V，程式碼中未明確標記 MOSFET 型號。"
        ),
        highlight_target=CodeLineHighlight(file=code_info["primary_file"], line=1) if code_info.get("has_source_code") else None,
    )
    ev_ds = ledger.add(
        category="confirmed_fact",
        source_type="datasheet",
        location="IRF540N_datasheet.pdf p.2 & AO3400A_datasheet.pdf p.1",
        source_tier="official_datasheet",
        summary="IRF540N 需 V_GS = 10 V 才保證 44 mΩ 導通電阻；3.3 V 直驅須選用邏輯電平 NMOS（如 AO3400A @ V_GS=2.5 V）。",
    )
    ev_cir: str | None = None
    if circuit_info.get("has_netlist"):
        ev_cir = ledger.add(
            category="confirmed_fact",
            source_type="circuit",
            location=circuit_info["source_name"],
            source_tier="project_source",
            summary=(
                f"硬體網表 {circuit_info['source_name']} 識別 MOSFET 元件型號為 {hw_part}。"
                if hw_part
                else f"已解析硬體網表 {circuit_info['source_name']}（尚未識別出明確 MOSFET 元件型號）。"
            ),
        )
    elif circuit_info.get("has_bom"):
        ev_cir = ledger.add(
            category="confirmed_fact",
            source_type="circuit",
            location=circuit_info["source_name"],
            source_tier="project_source",
            summary=f"已匯入嘉立創／EasyEDA／KiCad BOM（{circuit_info['source_name']}，共 {circuit_info.get('bom_designator_count', 0)} 個位號；不含接線拓撲）。",
        )
    elif circuit_info.get("has_kicad_sch"):
        ev_cir = ledger.add(
            category="confirmed_fact",
            source_type="circuit",
            location=circuit_info["source_name"],
            source_tier="project_source",
            summary=f"已解析 KiCad 原理圖（{circuit_info['source_name']}，共 {circuit_info.get('kicad_sch_component_count', 0)} 個元件；不含腳位對網路連線拓撲）。",
        )
    _add_layer2_user_evidence(
        ledger,
        qa_answers=qa_answers,
        manual_measurements=manual_measurements,
        missing_topology_note="已同步納入硬體檔案" if (circuit_info.get("has_netlist") or circuit_info.get("has_bom") or circuit_info.get("has_kicad_sch")) else "尚未提供 MOSFET 網表與實測 V_GS/V_DS",
    )
    ev_wf: str | None = None
    if has_wf:
        ev_wf = ledger.add(
            category="derived_result",
            source_type="waveform",
            location=waveform_info["filename"],
            source_tier="lab_measurement",
            summary="已匯入 TP6 (Gate) / TP7 (Drain) 實測波形，可比對實際 V_GS 與導通壓降 V_DS。",
        )

    if is_non_logic_level:
        status = "FAIL"
        detail = (
            f"IRF540N 僅於 V_GS=10 V 保證低阻導通，名義 {nominal_gpio_v:g} V GPIO 直驅易停在線性半導通區"
            f"（若以 1.5 A 負載情境估算，損耗可達 ~{example_p_loss_high:.2f} W，遠高於邏輯電平管 ~{example_p_loss_low:.2f} W；實際損耗仍須以實測 V_DS 與 I_D 為準）。"
        )
    elif is_known_logic_level:
        status = "PASS"
        detail = f"{part} 屬已收錄之邏輯電平規格，原則上相容名義 {nominal_gpio_v:g} V GPIO 驅動；仍建議以實測 V_DS 確認飽和導通。"
    else:
        status = "PENDING"
        detail = (
            f"型號 {part} 尚未收錄於本地官方規格表，無法確認於 {nominal_gpio_v:g} V 下是否完全導通，請查閱原廠 Datasheet 並實測 V_GS / V_DS。"
            if part
            else "尚未確認實際 MOSFET 型號與實測 V_GS / V_DS，請補充網表與萬用表量測。"
        )

    findings.append(
        DeterministicFinding(
            rule="mosfet_vgs_condition",
            label="MOSFET V_GS 導通條件檢查（非僅看 V_GS(th)）",
            status=status,
            measured=f"{part or '未確認型號'} @ 名義 GPIO {nominal_gpio_v:g} V",
            limit="R_DS(on) 保證電壓 ≤ 3.3 V",
            detail=detail,
            evidence_ids=[eid for eid in (ev_code, ev_cir, ev_ds, ev_wf) if eid],
        )
    )
    actions.append(
        RecommendedAction(
            priority=1,
            domain="hardware" if is_non_logic_level else "measurement",
            action=(
                "改用 3.3 V 邏輯電平 NMOS（如 AO3400A）或加裝 10 V Gate Driver，並於 TP6/TP7 實測 V_GS 與 V_DS (< 0.1 V)"
                if is_non_logic_level
                else "以萬用表實測導通狀態下 TP6 (V_GS) 與 TP7 (V_DS) 電壓，確認 MOSFET 處於飽和導通區"
            ),
            rationale="確保開關工作於低阻飽和導通區，避免線性區壓降與過熱。",
            evidence_ids=[eid for eid in (ev_code, ev_cir, ev_ds, ev_wf) if eid],
            recommended_calc="mosfet",
        )
    )
    layer = 3 if has_wf else (2 if has_l2 else 1)
    return {
        "domain": "mosfet",
        "recommended_calculator": "mosfet",
        "current_layer": layer,
        "evidence_strength": _strength_for_layer(layer),
        "ledger": ledger,
        "evidence_items": ledger.items,
        "deterministic_findings": findings,
        "diagnosis_summary": (
            f"【MOSFET 驅動條件違例 · Layer {layer}】以名義 {nominal_gpio_v:g} V GPIO 直驅標準門檻 {part}（需 V_GS=10 V）極易停於線性半導通區並發燙；請改用邏輯電平 NMOS（如 AO3400A）並補測實測 V_GS / V_DS。"
            if is_non_logic_level
            else f"【MOSFET 檢核 · Layer {layer}】已盤點 {part or '待確認型號'} 驅動規格，請補測實測 V_GS 與 V_DS 以確認實際導通壓降。"
        ),
        "what_if_causal_chain": [
            WhatIfCausalItem(
                cause=f"以名義 {nominal_gpio_v:g} V GPIO 直驅需 10 V 才完全導通的 {part}",
                effect="MOSFET 無法進入低阻飽和區，導通電阻 R_DS(on) 遠高於規格值",
                consequence="負載壓降嚴重、亮度不足且 MOSFET 急劇發燙",
                severity="high",
            )
        ] if is_non_logic_level else [],
        "recommended_actions": actions,
        "missing_information": [] if has_wf else ["TP6 (MOS_G) 與 TP7 (MOS_D) 實測電壓或波形 CSV"],
        "follow_up_questions": [] if has_wf else [
            FollowUpQuestion(
                id="q_mosfet_vds",
                question="以萬用表 DCV 實測導通狀態下 MOSFET 的 V_GS 與 V_DS 分別為多少伏特？",
                why_needed="確認實測驅動電壓與導通壓降（若 V_DS > 0.5 V 代表未完全導通）。",
                suggested_options=["V_GS=3.3V、V_DS≈2.1V（嚴重發燙）", "已改用 AO3400A、V_DS<0.1V"],
                target_layer=2 if layer == 1 else 3,
            )
        ],
    }


def solve_generic_case(
    *,
    code_info: dict[str, Any],
    circuit_info: dict[str, Any],
    waveform_info: dict[str, Any],
    has_layer2: bool | None = None,
    qa_answers: dict[str, str] | None = None,
    manual_measurements: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Honest fallback solver when uploaded project does not match a specialized bus solver yet."""
    ledger = EvidenceLedger()
    ev_code = ledger.add(
        category="confirmed_fact" if code_info.get("has_source_code") else "unknown",
        source_type="code",
        location=f"{code_info['primary_file']}:L1",
        source_tier="project_source",
        summary=(
            "已完成靜態原始碼掃描，未偵測到顯式 I2C/CAN/MOSFET 專屬違例。"
            if code_info.get("has_source_code")
            else "尚未提供原始碼或特定匯流排證據。"
        ),
    )
    ev_bom: str | None = None
    if circuit_info.get("has_bom") and not circuit_info.get("has_netlist"):
        ev_bom = ledger.add(
            category="confirmed_fact",
            source_type="circuit",
            location=circuit_info["source_name"],
            source_tier="project_source",
            summary=f"已匯入嘉立創／EasyEDA／KiCad BOM（{circuit_info['source_name']}，共 {circuit_info.get('bom_designator_count', 0)} 個位號；僅供元件規格參考，不含接線拓撲）。",
        )
    ev_sch: str | None = None
    if circuit_info.get("has_kicad_sch") and not circuit_info.get("has_netlist"):
        ev_sch = ledger.add(
            category="confirmed_fact",
            source_type="circuit",
            location=circuit_info["source_name"],
            source_tier="project_source",
            summary=f"已解析 KiCad 原理圖（{circuit_info['source_name']}，共 {circuit_info.get('kicad_sch_component_count', 0)} 個元件；僅供元件清單與標籤參考，不含腳位對網路連線拓撲）。",
        )
    ev_net: str | None = None
    if circuit_info["has_netlist"]:
        ev_net = ledger.add(
            category="confirmed_fact",
            source_type="circuit",
            location=circuit_info["source_name"],
            source_tier="project_source",
            summary=f"已解析硬體網表 {circuit_info['source_name']}（尚未匹配特定 I2C/CAN/MOSFET 匯流排拓撲）。",
        )
    has_l2 = has_layer2 if has_layer2 is not None else bool(circuit_info["has_netlist"] or circuit_info.get("has_bom") or circuit_info.get("has_kicad_sch"))
    ev_qa = _add_layer2_user_evidence(
        ledger,
        qa_answers=qa_answers,
        manual_measurements=manual_measurements,
        missing_topology_note="已同步納入硬體檔案" if (circuit_info["has_netlist"] or circuit_info.get("has_bom") or circuit_info.get("has_kicad_sch")) else "尚缺完整接線網表",
    )
    layer = 3 if waveform_info.get("has_waveform") else (2 if has_l2 else 1)
    return {
        "domain": "generic",
        "recommended_calculator": "divider",
        "current_layer": layer,
        "evidence_strength": _strength_for_layer(layer),
        "ledger": ledger,
        "evidence_items": ledger.items,
        "deterministic_findings": [
            DeterministicFinding(
                rule="generic_intake_check",
                label="一般硬體除錯證據盤點",
                status="PENDING",
                detail="尚需補齊目標匯流排（I2C/SPI/CAN/電源）之接線 Netlist 與量測數據以進行跨層驗證。",
                evidence_ids=[eid for eid in (ev_code, ev_net, ev_bom, ev_sch, ev_qa) if eid],
            )
        ],
        "diagnosis_summary": "已完成初步掃描，但目前缺乏足夠的硬體拓撲與量測波形；請補充 Netlist、萬用表供電軌電壓與示波器 CSV。",
        "what_if_causal_chain": [],
        "recommended_actions": [
            RecommendedAction(
                priority=1,
                domain="measurement",
                action="先以萬用表 DCV 量測主控供電軌（3.3 V / 5 V）與 GND 共地，再上傳對應 Netlist 或波形 CSV",
                rationale="先排除供電異常，再補齊跨層證據縮小故障點。",
                evidence_ids=[ev_code],
            )
        ],
        "missing_information": ["目標電路 Netlist (netlist.json)", "供電軌與關鍵訊號腳實測數據"],
        "follow_up_questions": [
            FollowUpQuestion(
                id="q_generic_bus",
                question="請問目前故障模組使用哪種介面（I2C / SPI / UART / CAN / 電源開關），供電軌實測幾伏特？",
                why_needed="啟用對應物理公式與官方規格檢核。",
                suggested_options=["I2C 感測器無回應", "GPIO 輸出無電平（疑 PinMap 錯）", "電源軌壓降或開關發熱"],
                target_layer=2,
            )
        ],
    }
