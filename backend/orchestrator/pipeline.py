"""[B19] Master 4-Stage Orchestrator: Redact -> Analyzers -> Solvers -> RAG -> Prompt+LLM -> Validator.

- ID: B19 | Job: Orchestrate progressive Layer 1->2->3 analysis and emit DiagnosisReport + pipeline_debug trace
- Depends on: B04, B06, B08, B09, B10, B11, B13, B14, B15, B17
- Test: pytest tests/test_i2c_pipeline.py tests/test_validator.py tests/test_api.py -v
"""

from __future__ import annotations

from datetime import datetime, timezone, timedelta
import time
from typing import Any

from ai.llm_client import synthesize_with_llm_or_fallback
from analyzers.circuit_analyzer import (
    analyze_circuit,
    extract_parsed_netlist,
    has_layer2_evidence,
    normalize_hardware_files,
)
from analyzers.code_analyzer import ESP32_INPUT_ONLY_GPIOS, analyze_firmware
from analyzers.measurement_analyzer import analyze_waveform_metrics
from analyzers.redactor import redact_sensitive_text
from context.builder import build_outbound_deidentified_context
from context.schemas import (
    DiagnosisReport,
    FirmwareFileInput,
    FollowUpQuestion,
    HardwareFilePayload,
    RecommendedAction,
    UniversalWaveform,
    WhatIfCausalItem,
)
from engineering.circuit_graph import build_circuit_graph
from engineering.domain_solvers import (
    solve_can_zone_c,
    solve_generic_case,
    solve_mosfet_zone_d,
    solve_pinmap_zone_b,
)
from engineering.ee_beginner_rules import (
    append_ee_beginner_findings,
    detect_classic_esp32_target,
    evaluate_esp32_overvoltage_paths,
)
from engineering.i2c_solver import can_authorize_pullup_modification, solve_i2c_zone_a
from engineering.ledger import EvidenceLedger
from knowledge.retriever import retrieve_datasheet_chunks

HKT = timezone(timedelta(hours=8))
TOTAL_ANALYSIS_BUDGET_SECONDS = 6.5


def _hk_time_str() -> str:
    return datetime.now(HKT).strftime("%H:%M:%S")


def run_project_analysis(project: dict[str, Any]) -> tuple[DiagnosisReport, dict[str, Any]]:
    """Execute the full deterministic + RAG + constrained LLM 4-stage pipeline within shared deadline budget."""
    deadline_monotonic = time.monotonic() + TOTAL_ANALYSIS_BUDGET_SECONDS
    project_id = project["project_id"]
    symptom = str(project.get("symptom", ""))
    fw_files = [FirmwareFileInput.model_validate(f) for f in project.get("firmware_files", [])]
    hw_files = normalize_hardware_files(project.get("hardware_files", []))
    manual_meas = list(project.get("manual_measurements", []))
    qa_answers = dict(project.get("qa_answers", {}))
    netlist_json = project.get("netlist_json")
    onboard_pullup = str(project.get("onboard_pullup_confirmed") or "unknown")
    wf_raw = project.get("waveform")
    waveform = UniversalWaveform.model_validate(wf_raw) if isinstance(wf_raw, dict) else None

    # Step A: Deterministic Analyzers (Code + single-parse Circuit + pre-solver over-voltage check + domain-aligned Waveform)
    board_type = str(project.get("board_type", ""))
    code_info = analyze_firmware(fw_files, symptom=symptom, board_type=board_type)
    parsed_nl_tuple = extract_parsed_netlist(hw_files, netlist_json)
    circuit_info = analyze_circuit(
        hardware_files=hw_files,
        netlist_json=netlist_json,
        qa_answers=qa_answers,
        parsed_netlist=parsed_nl_tuple,
    )
    # Pre-check classic ESP32 path-bound >3.6V exposure BEFORE Zone A runs can_authorize_pullup_modification!
    is_classic_esp32 = detect_classic_esp32_target(
        code_info=code_info,
        netlist_obj=parsed_nl_tuple[0],
        board_type=board_type,
    )
    overvoltage_eval = evaluate_esp32_overvoltage_paths(
        netlist_obj=parsed_nl_tuple[0],
        is_classic_esp32=is_classic_esp32,
    )
    circuit_info["has_esp32_gpio_overvoltage"] = bool(overvoltage_eval["has_overvoltage_fail"])
    waveform_info = analyze_waveform_metrics(
        waveform,
        vdd_v=float(circuit_info.get("vcc_v") or 3.3),
        domain_hint=code_info["domain"],
    )
    warnings = (
        list(project.get("redaction_warnings", []))
        + list(project.get("hardware_warnings", []))
        + list(code_info["warnings"])
        + list(circuit_info["warnings"])
        + list(project.get("waveform_warnings", []))
        + list(waveform_info.get("warnings", []))
    )

    # Select domain solver (PinMap P1 takes priority if ESP32 Input-Only GPIO violation is detected!)
    has_pinmap_fault = bool(
        code_info["input_only_violations"]
        or any(w["gpio"] in ESP32_INPUT_ONLY_GPIOS for w in circuit_info["wired_output_gpios"])
    )
    domain = code_info["domain"]
    if waveform_info.get("has_waveform") and waveform is not None and waveform.domain != "generic":
        domain = waveform.domain

    # Single-source-of-truth Layer 2 predicate shared identically with /evidence across ALL domains
    has_l2_shared = has_layer2_evidence(
        hardware_files=hw_files,
        netlist_json=netlist_json,
        qa_answers=qa_answers,
        manual_measurements=manual_meas,
    )

    if has_pinmap_fault:
        solved = solve_pinmap_zone_b(
            code_info=code_info,
            circuit_info=circuit_info,
            waveform_info=waveform_info,
            has_layer2=has_l2_shared,
            qa_answers=qa_answers,
            manual_measurements=manual_meas,
        )
    elif domain == "i2c":
        solved = solve_i2c_zone_a(
            code_info=code_info,
            circuit_info=circuit_info,
            waveform_info=waveform_info,
            manual_measurements=manual_meas,
            qa_answers=qa_answers,
            onboard_pullup_confirmed=onboard_pullup,
            has_layer2=has_l2_shared,
        )
    elif domain == "can":
        solved = solve_can_zone_c(
            code_info=code_info,
            circuit_info=circuit_info,
            waveform_info=waveform_info,
            has_layer2=has_l2_shared,
            qa_answers=qa_answers,
            manual_measurements=manual_meas,
        )
    elif domain == "mosfet":
        solved = solve_mosfet_zone_d(
            code_info=code_info,
            circuit_info=circuit_info,
            waveform_info=waveform_info,
            has_layer2=has_l2_shared,
            qa_answers=qa_answers,
            manual_measurements=manual_meas,
        )
    else:
        solved = solve_generic_case(
            code_info=code_info,
            circuit_info=circuit_info,
            waveform_info=waveform_info,
            has_layer2=has_l2_shared,
            qa_answers=qa_answers,
            manual_measurements=manual_meas,
        )

    shared_ledger: EvidenceLedger = solved.get("ledger") or EvidenceLedger()
    if "ledger" not in solved:
        shared_ledger.items = list(solved["evidence_items"])
    evidence_items = shared_ledger.items
    findings = list(solved["deterministic_findings"])

    # Additive EE beginner detectors share the EXACT SAME EvidenceLedger without disturbing Zone A/B/C/D routing or Layer!
    beginner_res = append_ee_beginner_findings(
        ledger=shared_ledger,
        code_info=code_info,
        circuit_info=circuit_info,
        netlist_obj=parsed_nl_tuple[0],
        overvoltage_eval=overvoltage_eval,
        is_classic_esp32=is_classic_esp32,
    )
    if beginner_res["findings"]:
        findings.extend(beginner_res["findings"])
    circuit_info["beginner_fault_refs"] = sorted(beginner_res["fault_refs"])
    circuit_info["beginner_fault_nets"] = sorted(beginner_res["fault_nets"])
    circuit_info["beginner_warn_refs"] = sorted(beginner_res["warn_refs"])
    circuit_info["beginner_warn_nets"] = sorted(beginner_res["warn_nets"])

    # Optional circuit_graph must never break core diagnosis with HTTP 500; omit cleanly with traceable debug error
    circuit_graph = None
    circuit_graph_error: str | None = None
    try:
        circuit_graph = build_circuit_graph(
            netlist_obj=parsed_nl_tuple[0],
            circuit_info=circuit_info,
            deterministic_findings=findings,
            evidence_items=evidence_items,
            hotspot_map=project.get("hotspot_map"),
            confirmed_hotspots=project.get("confirmed_hotspots"),
        )
    except Exception as exc:
        circuit_graph = None
        # Redact the full exception string BEFORE truncating so multi-line PEM blocks/tokens spanning the 240-char boundary are masked
        safe_exc_msg = redact_sensitive_text(str(exc)).text[:240]
        circuit_graph_error = f"{type(exc).__name__}: {safe_exc_msg}" if safe_exc_msg else type(exc).__name__
        warnings.append(
            f"網表拓撲無法建立可靠電路圖（{type(exc).__name__}），已依 Round 1 規則略過可選 circuit_graph 並維持診斷輸出。"
        )

    # Shared single-source-of-truth pull-up safety gate for BOTH offline solver and LLM output validator
    allow_pullup_mod = can_authorize_pullup_modification(
        domain=solved["domain"],
        current_layer=solved["current_layer"],
        circuit_info=circuit_info,
        onboard_pullup_confirmed=onboard_pullup,
    )

    # Build strict schema-validated outbound context JSON (zero PII / raw paths / unvalidated strings)
    outbound_ctx = build_outbound_deidentified_context(
        domain=solved["domain"],
        current_layer=solved["current_layer"],
        evidence_strength=solved["evidence_strength"],
        symptom=symptom,
        code_info=code_info,
        circuit_info=circuit_info,
        waveform_info=waveform_info,
        evidence_items=evidence_items,
        deterministic_findings=findings,
        onboard_pullup_confirmed=onboard_pullup,
        allow_pullup_modification=allow_pullup_mod,
    )

    # Step B: Official Datasheet RAG Retrieval (deterministic pinning for triggered beginner rules + domain scoring)
    triggered_rules = [f.rule for f in findings if f.status in ("FAIL", "WARN", "MISMATCH")]
    rag_query = " ".join(
        filter(
            None,
            [
                solved["domain"],
                " ".join(outbound_ctx["symptom_tags"]),
                " ".join(triggered_rules),
                str(code_info.get("mosfet_part") or ""),
                str(circuit_info.get("mosfet_part") or ""),
                "bme280 um10204" if solved["domain"] == "i2c" else "",
                "gpio34 esp32" if has_pinmap_fault else "",
            ],
        )
    )
    rag_chunks = retrieve_datasheet_chunks(
        domain=solved["domain"],
        query_text=rag_query,
        top_k=4,
        triggered_rules=triggered_rules,
    )

    # Step C & D: Prompt Assembly + Optional Live API LLM (validator strictly uses EXACT outbound valid_evidence_ids!)
    outbound_valid_ids = set(outbound_ctx["valid_evidence_ids"])
    llm_res = synthesize_with_llm_or_fallback(
        outbound_context=outbound_ctx,
        rag_chunks=rag_chunks,
        deterministic_findings=findings,
        valid_evidence_ids=outbound_valid_ids,
        current_layer=solved["current_layer"],
        allow_pullup_modification=allow_pullup_mod,
        deadline_monotonic=deadline_monotonic,
    )

    has_overvoltage_fail = bool(overvoltage_eval["has_overvoltage_fail"])
    diagnosis_summary = solved["diagnosis_summary"]
    causal_chain = list(solved["what_if_causal_chain"]) + list(beginner_res["causal_chain"])
    mandatory_ov_actions = list(beginner_res["actions"])
    if has_overvoltage_fail:
        # During active > 3.6 V ESP32 over-voltage FAIL, surface ONLY authoritative deterministic stop-power
        # hardware action plus post-isolation pure-software actions (never live-power probing/hardware mods).
        safe_sw_actions = [
            act.model_copy(
                update={
                    "action": (
                        act.action
                        if act.action.startswith(("斷電", "隔離"))
                        else f"斷電並隔離過壓路徑後再執行：{act.action}"
                    )
                }
            )
            for act in solved["recommended_actions"]
            if act.domain == "software"
        ]
        actions = list(mandatory_ov_actions) + safe_sw_actions
        diagnosis_summary = (
            "【安全停機優先 · ESP32 > 3.6 V 過壓風險】偵測到 ESP32 GPIO 暴露於超過 3.6 V 絕對最大額定值路徑，"
            "請立即斷電並移除／隔離過壓來源後，再處理其餘項目。"
            f"{diagnosis_summary}"
        )
    else:
        actions = list(mandatory_ov_actions) + list(solved["recommended_actions"])
        if solved["domain"] == "generic" and beginner_res["findings"]:
            highlights = "；".join(f"{f.label}（{f.status}）" for f in beginner_res["findings"][:3])
            diagnosis_summary = f"【EE 基礎檢核 · Layer {solved['current_layer']}】已偵測到：{highlights}。{diagnosis_summary}"
    # Re-number combined deterministic actions cleanly from priority 1..N
    actions = [act.model_copy(update={"priority": min(20, idx)}) for idx, act in enumerate(actions, start=1)]
    missing_info = list(solved["missing_information"])
    det_follow_ups = list(solved["follow_up_questions"]) + list(beginner_res["follow_ups"])
    follow_ups = list(det_follow_ups)

    # Authoritative deterministic safety/upload/missing-wiring follow-ups MUST override any same-ID LLM question verbatim
    mandatory_det_fqs: dict[str, FollowUpQuestion] = {}
    for det_fq in det_follow_ups:
        if det_fq.id.startswith(("q_onboard", "q_upload")) or det_fq.id in ("q_sdo_pullup", "q_esp32_overvoltage"):
            mandatory_det_fqs[det_fq.id] = det_fq
    for raw_fq in project.get("hardware_follow_ups", []):
        if isinstance(raw_fq, dict):
            fq_obj = FollowUpQuestion.model_validate(raw_fq)
            if fq_obj.id.startswith(("q_onboard", "q_upload")):
                mandatory_det_fqs.setdefault(fq_obj.id, fq_obj)

    # Defense-in-depth: never apply LLM free-text override to user-visible output when active > 3.6 V FAIL is enforced
    if llm_res["llm_override"] is not None and not has_overvoltage_fail:
        ov = llm_res["llm_override"]
        diagnosis_summary = ov["diagnosis_summary"]
        causal_chain = [WhatIfCausalItem.model_validate(item) for item in ov["what_if_causal_chain"]]
        llm_actions = [RecommendedAction.model_validate(item) for item in ov["recommended_actions"]]
        actions = llm_actions
        missing_info = list(ov["missing_information"])
        llm_fqs = [FollowUpQuestion.model_validate(item) for item in ov["follow_up_questions"]]
        follow_ups = [fq for fq in llm_fqs if fq.id not in mandatory_det_fqs]
        follow_ups.extend(mandatory_det_fqs.values())

    # Append any remaining hardware follow-ups without duplicating existing IDs
    existing_fq_ids = {fq.id for fq in follow_ups}
    for raw_fq in project.get("hardware_follow_ups", []):
        if isinstance(raw_fq, dict):
            fq_obj = FollowUpQuestion.model_validate(raw_fq)
            if fq_obj.id not in existing_fq_ids:
                existing_fq_ids.add(fq_obj.id)
                follow_ups.append(fq_obj)

    report = DiagnosisReport(
        project_id=project_id,
        domain=solved["domain"],
        recommended_calculator=solved["recommended_calculator"],
        current_layer=solved["current_layer"],
        evidence_strength=solved["evidence_strength"],
        evidence_items=evidence_items,
        deterministic_findings=findings,
        extracted_code_params=code_info["extracted_code_params"],
        circuit_graph=circuit_graph,
        diagnosis_summary=diagnosis_summary,
        what_if_causal_chain=causal_chain,
        recommended_actions=actions,
        missing_information=missing_info,
        follow_up_questions=follow_ups,
        warnings=warnings,
        updated_at=_hk_time_str(),
        mode="live",
    )

    pipeline_debug = {
        "project_id": project_id,
        "execution_mode": llm_res["execution_mode"],
        "provider": llm_res["provider"],
        "model": llm_res["model"],
        "actual_model_version": llm_res.get("actual_model_version"),
        "latency_ms": llm_res.get("latency_ms"),
        "validator_passed": llm_res["validator_passed"],
        "validator_notes": llm_res["validator_notes"],
        "circuit_graph_error": circuit_graph_error,
        "outbound_deidentified_input": outbound_ctx,
        "rag_hits": rag_chunks,
        "assembled_prompt": llm_res["assembled_prompt"],
    }
    return report, pipeline_debug
