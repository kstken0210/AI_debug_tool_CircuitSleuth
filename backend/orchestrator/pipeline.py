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
from analyzers.circuit_analyzer import analyze_circuit
from analyzers.code_analyzer import ESP32_INPUT_ONLY_GPIOS, analyze_firmware
from analyzers.measurement_analyzer import analyze_waveform_metrics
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
from engineering.domain_solvers import (
    solve_can_zone_c,
    solve_generic_case,
    solve_mosfet_zone_d,
    solve_pinmap_zone_b,
)
from engineering.i2c_solver import can_authorize_pullup_modification, solve_i2c_zone_a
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
    hw_files = [HardwareFilePayload.model_validate(h) for h in project.get("hardware_files", [])]
    manual_meas = list(project.get("manual_measurements", []))
    qa_answers = dict(project.get("qa_answers", {}))
    netlist_json = project.get("netlist_json")
    onboard_pullup = str(project.get("onboard_pullup_confirmed") or "unknown")
    wf_raw = project.get("waveform")
    waveform = UniversalWaveform.model_validate(wf_raw) if isinstance(wf_raw, dict) else None

    # Step A: Deterministic Analyzers (Code + Circuit + Waveform)
    code_info = analyze_firmware(fw_files, symptom=symptom)
    circuit_info = analyze_circuit(
        hardware_files=hw_files,
        netlist_json=netlist_json,
        qa_answers=qa_answers,
    )
    waveform_info = analyze_waveform_metrics(waveform, vdd_v=float(circuit_info.get("vcc_v") or 3.3))
    warnings = (
        list(project.get("redaction_warnings", []))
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

    if has_pinmap_fault:
        solved = solve_pinmap_zone_b(
            code_info=code_info,
            circuit_info=circuit_info,
            waveform_info=waveform_info,
        )
    elif domain == "i2c":
        solved = solve_i2c_zone_a(
            code_info=code_info,
            circuit_info=circuit_info,
            waveform_info=waveform_info,
            manual_measurements=manual_meas,
            qa_answers=qa_answers,
            onboard_pullup_confirmed=onboard_pullup,
        )
    elif domain == "can":
        solved = solve_can_zone_c(
            code_info=code_info,
            circuit_info=circuit_info,
            waveform_info=waveform_info,
        )
    elif domain == "mosfet":
        solved = solve_mosfet_zone_d(
            code_info=code_info,
            circuit_info=circuit_info,
            waveform_info=waveform_info,
        )
    else:
        solved = solve_generic_case(
            code_info=code_info,
            circuit_info=circuit_info,
            waveform_info=waveform_info,
        )

    evidence_items = solved["evidence_items"]
    findings = solved["deterministic_findings"]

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

    # Step B: Official Datasheet RAG Retrieval
    rag_query = " ".join(
        filter(
            None,
            [
                solved["domain"],
                " ".join(outbound_ctx["symptom_tags"]),
                str(code_info.get("mosfet_part") or ""),
                str(circuit_info.get("mosfet_part") or ""),
                "bme280 um10204" if solved["domain"] == "i2c" else "",
                "gpio34 esp32" if has_pinmap_fault else "",
            ],
        )
    )
    rag_chunks = retrieve_datasheet_chunks(domain=solved["domain"], query_text=rag_query, top_k=4)

    # Step C & D: Prompt Assembly + Optional Live API LLM (within shared request deadline) + Output Validator
    llm_res = synthesize_with_llm_or_fallback(
        outbound_context=outbound_ctx,
        rag_chunks=rag_chunks,
        deterministic_findings=findings,
        valid_evidence_ids={ev.id for ev in evidence_items},
        current_layer=solved["current_layer"],
        allow_pullup_modification=allow_pullup_mod,
        deadline_monotonic=deadline_monotonic,
    )

    diagnosis_summary = solved["diagnosis_summary"]
    causal_chain = solved["what_if_causal_chain"]
    actions = solved["recommended_actions"]
    missing_info = solved["missing_information"]
    follow_ups = solved["follow_up_questions"]

    if llm_res["llm_override"] is not None:
        ov = llm_res["llm_override"]
        diagnosis_summary = ov["diagnosis_summary"]
        causal_chain = [WhatIfCausalItem.model_validate(item) for item in ov["what_if_causal_chain"]]
        actions = [RecommendedAction.model_validate(item) for item in ov["recommended_actions"]]
        missing_info = list(ov["missing_information"])
        follow_ups = [FollowUpQuestion.model_validate(item) for item in ov["follow_up_questions"]]

    report = DiagnosisReport(
        project_id=project_id,
        domain=solved["domain"],
        recommended_calculator=solved["recommended_calculator"],
        current_layer=solved["current_layer"],
        evidence_strength=solved["evidence_strength"],
        evidence_items=evidence_items,
        deterministic_findings=findings,
        extracted_code_params=code_info["extracted_code_params"],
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
        "validator_passed": llm_res["validator_passed"],
        "validator_notes": llm_res["validator_notes"],
        "outbound_deidentified_input": outbound_ctx,
        "rag_hits": rag_chunks,
        "assembled_prompt": llm_res["assembled_prompt"],
    }
    return report, pipeline_debug
