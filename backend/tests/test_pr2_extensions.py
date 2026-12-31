"""PR #2 Extension Tests: JLC/EasyEDA BOM & Guard (E), DeepSeek/Kimi No-Proxy/No-Redirect Providers (F), & 4 EE Beginner Rules (G)."""

from __future__ import annotations

import http.client
import io
import itertools
import json
import time
from typing import Any
from urllib import error as url_error
from urllib import request as url_request

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

import ai.llm_client as llm_mod
from ai.llm_client import (
    _FIXED_DESTINATION_OPENER,
    get_llm_runtime_status,
    synthesize_with_llm_or_fallback,
)
from ai.output_validator import validate_llm_synthesis
from analyzers.jlc_bom import MAX_BOM_COLS, MAX_BOM_DESIGNATORS, MAX_BOM_ROWS, parse_jlc_bom_csv
from context.builder import OutboundDeidentifiedContext, build_outbound_deidentified_context
from context.schemas import DeterministicFinding, EvidenceItem, HardwareFilePayload
from knowledge.retriever import retrieve_datasheet_chunks
from main import create_app
from orchestrator.pipeline import run_project_analysis
from tests.test_i2c_pipeline import I2C_FAULT_CODE, I2C_FAULT_NETLIST, make_i2c_csv
from tests.test_validator import _fail_findings, _valid_candidate


def _client() -> TestClient:
    return TestClient(create_app(state_file=None))


def _new_project(
    client: TestClient,
    *,
    code: str = I2C_FAULT_CODE,
    symptom: str = "BME280 not responding on I2C bus",
    board_type: str = "CircuitSleuth Fault Board v1.0",
    title: str = "PR2 Test Case",
) -> str:
    resp = client.post(
        "/api/projects",
        json={
            "title": title,
            "symptom": symptom,
            "code_filename": "src/main.cpp",
            "code_content": code,
            "board_type": board_type,
        },
    )
    assert resp.status_code == 200
    return resp.json()["project_id"]


# ---------------------------------------------------------------------------
# Workstream E: JLC / EasyEDA Upload Guard & BOM CSV Enricher + Safety Gates
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("ext", [".epro", ".epro2", ".esch", ".epcb", ".eprj"])
def test_jlc_easyeda_extensions_rejected_ahead_of_zip_magic_on_multipart_and_json(ext: str) -> None:
    client = _client()
    pid = _new_project(client)

    # Multipart with ZIP magic bytes (PK\x03\x04) MUST still return JLC-specific 415 guidance, NOT generic .zip
    r_mp = client.post(
        f"/api/projects/{pid}/evidence",
        files={"hardware_file": (f"board{ext}", b"PK\x03\x04fake-easyeda-archive", "application/octet-stream")},
    )
    assert r_mp.status_code == 415
    detail = r_mp.json()["detail"]
    assert detail["parse_status"] == "unsupported"
    assert "嘉立創 EDA" in detail["reason"]
    assert "嘉立創 EDA" in detail["follow_up_question"]

    # JSON hardware_files[] path MUST mark unsupported, clear content, keep Layer 1, and emit JLC-specific q_upload_hw_format
    r_json = client.post(
        f"/api/projects/{pid}/evidence",
        json={"hardware_files": [{"name": f"board{ext}", "kind": "schematic", "content": "(export (version D))"}]},
    )
    assert r_json.status_code == 200
    assert r_json.json()["current_layer"] == 1
    assert r_json.json()["hardware_file_statuses"][0]["parse_status"] == "unsupported"
    stored_hw = client.app.state.store.get(pid)["hardware_files"]
    assert all(h["content"] is None for h in stored_hw)
    rep = client.post(f"/api/projects/{pid}/analyze").json()
    assert rep["current_layer"] == 1
    fq_upload = next(fq for fq in rep["follow_up_questions"] if fq["id"] == "q_upload_hw_format")
    assert "嘉立創 EDA" in fq_upload["question"]


def test_bom_only_elevates_to_layer2_medium_but_keeps_has_netlist_false_pending_and_emits_q_sdo_pullup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _client()
    pid = _new_project(client)
    bom_csv = (
        "Comment,Designator,Footprint,LCSC Part #\n"
        "47k,R_PU_SDA R_PU_SCL,0603,C25819\n"
        "BME280,U2,LGA-8,C92489\n"
    )

    # JSON hardware_files[] BOM branch MUST skip JSON decode and preserve valid CSV
    r_ev = client.post(
        f"/api/projects/{pid}/evidence",
        json={"hardware_files": [{"name": "jlc_bom.csv", "kind": "bom", "content": bom_csv}]},
    )
    assert r_ev.status_code == 200
    assert r_ev.json()["current_layer"] == 2
    assert r_ev.json()["hardware_file_statuses"][0]["parse_status"] == "parsed"

    rep = client.post(f"/api/projects/{pid}/analyze").json()
    dbg = client.get(f"/api/projects/{pid}/pipeline-debug").json()
    assert rep["current_layer"] == 2
    assert rep["evidence_strength"] == "Medium"
    assert "circuit_graph" not in rep
    assert dbg["outbound_deidentified_input"]["circuit_metrics"]["has_netlist"] is False
    assert dbg["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert any(e["source_type"] == "circuit" and "BOM" in e["summary"] for e in rep["evidence_items"])
    i2c_findings = [f for f in rep["deterministic_findings"] if f["rule"].startswith("i2c_")]
    assert i2c_findings and all(f["status"] == "PENDING" for f in i2c_findings)
    # q_sdo_pullup MUST still be emitted on BOM-only Layer 2!
    assert any(fq["id"] == "q_sdo_pullup" for fq in rep["follow_up_questions"])

    # Also verify q_sdo_pullup is preserved VERBATIM even when a live LLM override omits/hijacks it!
    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    override_payload = _valid_candidate()
    override_payload["diagnosis_summary"] = "【Layer 2】僅有 BOM 元件清單，尚缺接線與 SDO 設定，請補齊資訊。"
    override_payload["recommended_actions"][0]["action"] = "確認 BME280 實體 SDO 腳位接線與示波器波形"
    override_payload["follow_up_questions"] = [
        {
            "id": "q_sdo_pullup",
            "question": "HIJACKED QUESTION",
            "why_needed": "HIJACKED",
            "suggested_options": ["hijacked"],
            "target_layer": 2,
        }
    ]
    envelope = json.dumps({"choices": [{"message": {"content": json.dumps(override_payload, ensure_ascii=False)}}]}).encode("utf-8")
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _FakeResp(envelope))
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "openai")
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "fake-test-key")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")

    rep_live = client.post(f"/api/projects/{pid}/analyze").json()
    q_sdo_matches = [fq for fq in rep_live["follow_up_questions"] if fq["id"] == "q_sdo_pullup"]
    assert len(q_sdo_matches) == 1
    assert q_sdo_matches[0]["question"] != "HIJACKED QUESTION"
    assert "SDO" in q_sdo_matches[0]["question"]


def test_partial_netlists_still_emit_q_sdo_pullup_across_all_three_counterexamples() -> None:
    """Cover U1-only partial netlist, SDA-only missing SCL pull-up, and default_i2c_addr-only (sdo_connection=None)."""
    client = _client()

    # Case 1: {"components": [{"ref": "U1"}]}
    pid1 = _new_project(client)
    assert client.post(f"/api/projects/{pid1}/evidence", json={"netlist_json": {"components": [{"ref": "U1"}]}}).status_code == 200
    rep1 = client.post(f"/api/projects/{pid1}/analyze").json()
    assert any(fq["id"] == "q_sdo_pullup" for fq in rep1["follow_up_questions"])

    # Case 2: SDO=GND + SDA 4.7k pull-up + missing SCL pull-up (pullup_ohm=4700 but scl_pullup_complete=False)
    nl_missing_scl = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "sdo_pin": "GND"},
            {"ref": "R_PU_SDA", "part": "4.7k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "SDA": ["U1.GPIO21", "U2.SDA", "R_PU_SDA.2"],
            "SCL": ["U1.GPIO22", "U2.SCL"],
            "3V3": ["U1.3V3", "R_PU_SDA.1"],
            "GND": ["U2.SDO"],
        },
    }
    pid2 = _new_project(client)
    assert client.post(f"/api/projects/{pid2}/evidence", json={"netlist_json": nl_missing_scl}).status_code == 200
    rep2 = client.post(f"/api/projects/{pid2}/analyze").json()
    assert any(fq["id"] == "q_sdo_pullup" for fq in rep2["follow_up_questions"])

    # Case 3: BME280 only has default_i2c_addr="0x76" (no SDO pin/net -> sdo_connection=None), even with both SDA+SCL pull-ups!
    nl_default_addr_only = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "default_i2c_addr": "0x76"},
            {"ref": "R_PU_SDA", "part": "4.7k", "type": "resistor", "populated": True},
            {"ref": "R_PU_SCL", "part": "4.7k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "SDA": ["U1.GPIO21", "U2.SDA", "R_PU_SDA.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R_PU_SCL.2"],
            "3V3": ["U1.3V3", "R_PU_SDA.1", "R_PU_SCL.1"],
        },
    }
    pid3 = _new_project(client)
    assert client.post(f"/api/projects/{pid3}/evidence", json={"netlist_json": nl_default_addr_only}).status_code == 200
    rep3 = client.post(f"/api/projects/{pid3}/analyze").json()
    assert any(fq["id"] == "q_sdo_pullup" for fq in rep3["follow_up_questions"])

    # Answering QA with explicit SDO=GND fills sdo_connection and resolves q_sdo_pullup!
    assert client.post(f"/api/projects/{pid3}/evidence", json={"qa_answers": {"q_sdo_pullup": "SDO=GND"}}).status_code == 200
    rep3_resolved = client.post(f"/api/projects/{pid3}/analyze").json()
    assert all(fq["id"] != "q_sdo_pullup" for fq in rep3_resolved["follow_up_questions"])


def test_bom_cannot_unlock_pullup_blocks_conflicts_and_preserves_multipart_conflict_on_invalid_or_json_overwrite() -> None:
    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)

    # 1. BOM MUST NEVER unlock pull-up modification when netlist omits populated or value!
    #    Even worse: netlist omits populated (default populated) + BOM marks DNP -> MUST conflict & stay blocked!
    nl_omitted_pop = {
        **I2C_FAULT_NETLIST,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "sdo_pin": "GND"},
            {"ref": "R_PU_SDA", "part": "47k", "type": "resistor"},  # populated omitted!
            {"ref": "R_PU_SCL", "part": "47k", "type": "resistor", "populated": True},
        ],
    }
    pid_unlock = _new_project(client)
    dnp_bom = "Designator,Value,DNP\nR_PU_SDA,47k,DNP\nR_PU_SCL,47k,No\n"
    assert client.post(
        f"/api/projects/{pid_unlock}/evidence",
        json={"netlist_json": nl_omitted_pop, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(
        f"/api/projects/{pid_unlock}/evidence",
        files={"bom_file": ("bom.csv", dnp_bom.encode("utf-8"), "text/csv")},
    ).status_code == 200
    rep_unlock = client.post(f"/api/projects/{pid_unlock}/analyze").json()
    dbg_unlock = client.get(f"/api/projects/{pid_unlock}/pipeline-debug").json()
    assert dbg_unlock["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert any("BOM 與網表衝突" in w for w in rep_unlock["warnings"])

    # 2. Matching equivalent units (47k vs 47000 vs 47k0) MUST NOT false-conflict -> authorized when onboard=no
    pid_match = _new_project(client)
    equiv_bom = "Designator,Comment,Footprint,LCSC Part #,Populated\nR_PU_SDA,47000,0603,C25819,Yes\nR_PU_SCL,47k0,0603,C25819,Yes\n"
    assert client.post(
        f"/api/projects/{pid_match}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(
        f"/api/projects/{pid_match}/evidence",
        files={"bom_file": ("board_bom.csv", equiv_bom.encode("utf-8"), "text/csv")},
    ).status_code == 200
    client.post(f"/api/projects/{pid_match}/analyze")
    assert client.get(f"/api/projects/{pid_match}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is True

    # 3. Conflicting multipart BOM blocks pull-up BEFORE Zone A generates offline hardware actions,
    #    AND subsequent same-name invalid BOM OR lower-trust JSON BOM MUST NOT clear the conflict!
    pid_conf = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_conf}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    conflict_bom = "Designator,Value,Populated\nR_PU_SDA,10k,Yes\nR_PU_SCL,47k,Yes\n"
    assert client.post(
        f"/api/projects/{pid_conf}/evidence",
        files={"bom_file": ("bom.csv", conflict_bom.encode("utf-8"), "text/csv")},
    ).status_code == 200
    rep_conf = client.post(f"/api/projects/{pid_conf}/analyze").json()
    dbg_conf = client.get(f"/api/projects/{pid_conf}/pipeline-debug").json()
    assert dbg_conf["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all(a["domain"] != "hardware" for a in rep_conf["recommended_actions"])

    # Attempt overwrite with same-name INVALID BOM -> MUST preserve verified multipart BOM & conflict!
    r_bad_over = client.post(
        f"/api/projects/{pid_conf}/evidence",
        files={"bom_file": ("bom.csv", b"no_known_headers_col1,col2\nfoo,bar\n", "text/csv")},
    )
    assert r_bad_over.status_code == 200
    assert r_bad_over.json()["hardware_file_statuses"][0]["parse_status"] == "unparsed"
    client.post(f"/api/projects/{pid_conf}/analyze")
    assert client.get(f"/api/projects/{pid_conf}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Attempt overwrite with same-name clean JSON BOM (lower trust) -> MUST preserve verified multipart BOM & conflict!
    clean_json_bom = "Designator,Value,Populated\nR_PU_SDA,47k,Yes\nR_PU_SCL,47k,Yes\n" + (" " * 11900)
    r_json_over = client.post(
        f"/api/projects/{pid_conf}/evidence",
        json={"hardware_files": [{"name": "bom.csv", "kind": "bom", "content": clean_json_bom}]},
    )
    assert r_json_over.status_code == 200
    assert any("12,000" in w for w in r_json_over.json()["warnings"])
    assert any("multipart" in w for w in r_json_over.json()["warnings"])
    client.post(f"/api/projects/{pid_conf}/analyze")
    assert client.get(f"/api/projects/{pid_conf}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False


def test_bom_multipart_validation_duplicate_field_plain_text_caps_and_2mb_schema_parity() -> None:
    client = _client()
    pid = _new_project(client)

    # Plain-text bom_file rejected with 422 RAW_FILE_MUST_BE_MULTIPART_UPLOAD
    r_plain = client.post(f"/api/projects/{pid}/evidence", files={"bom_file": (None, "Designator,Value\nR1,10k\n")})
    assert r_plain.status_code == 422
    assert r_plain.json()["detail"]["code"] == "RAW_FILE_MUST_BE_MULTIPART_UPLOAD"

    # Duplicate bom_file form fields rejected with 422
    r_dup = client.post(
        f"/api/projects/{pid}/evidence",
        files=[
            ("bom_file", ("a.csv", b"Designator,Value\nR1,10k\n", "text/csv")),
            ("bom_file", ("b.csv", b"Designator,Value\nR2,10k\n", "text/csv")),
        ],
    )
    assert r_dup.status_code == 422
    assert r_dup.json()["detail"]["code"] == "DUPLICATE_BOM_FILE_FIELD"

    # Invalid BOM as ONLY Layer 2 candidate stays Layer 1
    r_inv_only = client.post(
        f"/api/projects/{pid}/evidence",
        files={"bom_file": ("empty_headers.csv", b"colA,colB\n1,2\n", "text/csv")},
    )
    assert r_inv_only.status_code == 200 and r_inv_only.json()["current_layer"] == 1

    # Row / col / designator caps enforced cleanly
    too_many_rows = "Designator,Value\n" + "".join(f"R{i},10k\n" for i in range(MAX_BOM_ROWS + 5))
    assert parse_jlc_bom_csv(too_many_rows)["valid"] is False
    too_many_cols = ",".join(f"C{i}" for i in range(MAX_BOM_COLS + 2)) + "\n"
    assert parse_jlc_bom_csv(too_many_cols)["valid"] is False
    too_many_des = "Designator,Value\n\"" + " ".join(f"R{i}" for i in range(MAX_BOM_DESIGNATORS + 5)) + "\",10k\n"
    assert parse_jlc_bom_csv(too_many_des)["valid"] is False

    # Schema parity: HardwareFilePayload accepts up to 2_000_000 chars matching MAX_UPLOAD_BYTES
    big_hf = HardwareFilePayload(name="big.csv", kind="bom", content="a" * 350_000, provenance="multipart_upload")
    assert len(big_hf.content or "") == 350_000


# ---------------------------------------------------------------------------
# Workstream F: DeepSeek & Kimi Wire Contracts, ProxyHandler({}), NoRedirect, Fail-Closed Unknown
# ---------------------------------------------------------------------------


def _sample_outbound_ctx() -> dict[str, Any]:
    return {
        "domain": "i2c",
        "current_layer": 2,
        "evidence_strength": "Medium",
        "symptom_tags": ["i2c_no_response"],
        "onboard_pullup_confirmed": "unknown",
        "allow_pullup_modification": False,
        "code_metrics": {"has_source_code": True, "i2c_addr": "0x77"},
        "circuit_metrics": {"sensor_expected_i2c_addr": "0x76"},
        "waveform_metrics": {},
        "valid_evidence_ids": ["E01", "E02"],
        "evidence_index": [
            {"id": "E01", "category": "confirmed_fact", "source_type": "code"},
            {"id": "E02", "category": "confirmed_fact", "source_type": "circuit"},
        ],
        "deterministic_findings": [{"rule": "i2c_address_check", "status": "MISMATCH", "evidence_ids": ["E01", "E02"]}],
    }


def test_deepseek_and_kimi_wire_contracts_unknown_provider_and_402_length_reasoning_fallbacks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, Any]] = []

    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def _capture(req: url_request.Request, timeout: float = 5.5) -> _FakeResp:
        captured.append(
            {
                "url": req.full_url,
                "headers": {k.lower(): v for k, v in req.header_items()},
                "body": json.loads((req.data or b"{}").decode("utf-8")),
            }
        )
        valid_str = json.dumps(_valid_candidate(), ensure_ascii=False)
        env = {"model": captured[-1]["body"]["model"], "choices": [{"finish_reason": "stop", "message": {"content": valid_str}}]}
        return _FakeResp(json.dumps(env, ensure_ascii=False).encode("utf-8"))

    monkeypatch.setattr(url_request, "urlopen", _capture)
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "fake-hk-provider-key")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")

    # 1. DeepSeek default (deepseek-flash): fixed URL, thinking disabled, temp 0.2, max_tokens 1600, json_object
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "deepseek")
    monkeypatch.delenv("CIRCUITSLEUTH_LLM_MODEL", raising=False)
    res_ds = synthesize_with_llm_or_fallback(
        outbound_context=_sample_outbound_ctx(),
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert res_ds["execution_mode"] == "LIVE_API_VERIFIED"
    ds_req = captured[-1]
    assert ds_req["url"] == "https://api.deepseek.com/chat/completions"
    assert ds_req["headers"]["authorization"] == "Bearer fake-hk-provider-key"
    assert ds_req["body"]["model"] == "deepseek-flash"
    assert ds_req["body"]["thinking"] == {"type": "disabled"}
    assert ds_req["body"]["temperature"] == 0.2
    assert ds_req["body"]["max_tokens"] == 1600
    assert ds_req["body"]["response_format"] == {"type": "json_object"}

    # 2. DeepSeek reasoning (deepseek-v4-pro): omits temperature & thinking override, uses max_tokens=4096
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_MODEL", "deepseek-v4-pro")
    res_ds_pro = synthesize_with_llm_or_fallback(
        outbound_context=_sample_outbound_ctx(),
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert res_ds_pro["execution_mode"] == "LIVE_API_VERIFIED"
    ds_pro_body = captured[-1]["body"]
    assert "temperature" not in ds_pro_body and "thinking" not in ds_pro_body
    assert ds_pro_body["max_tokens"] == 4096

    # 3. Kimi default (kimi-k3.2-flash): fixed Moonshot URL, omits temperature, max_completion_tokens=4096, reasoning_effort=low
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "kimi")
    monkeypatch.delenv("CIRCUITSLEUTH_LLM_MODEL", raising=False)
    res_kimi = synthesize_with_llm_or_fallback(
        outbound_context=_sample_outbound_ctx(),
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert res_kimi["execution_mode"] == "LIVE_API_VERIFIED"
    kimi_req = captured[-1]
    assert kimi_req["url"] == "https://api.moonshot.ai/v1/chat/completions"
    assert "temperature" not in kimi_req["body"] and "max_tokens" not in kimi_req["body"]
    assert kimi_req["body"]["model"] == "kimi-k3.2-flash"
    assert kimi_req["body"]["max_completion_tokens"] == 4096
    assert kimi_req["body"]["reasoning_effort"] == "low"
    assert kimi_req["body"]["response_format"] == {"type": "json_object"}

    # 4. Unknown provider MUST fail closed to offline fallback (NEVER fall back to gemini or route to openai!)
    before_calls = len(captured)
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "evil_custom_host")
    rt_bad = get_llm_runtime_status()
    assert rt_bad["ready_for_live_api"] is False and rt_bad["provider_valid"] is False
    res_unk = synthesize_with_llm_or_fallback(
        outbound_context=_sample_outbound_ctx(),
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert res_unk["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"
    assert len(captured) == before_calls  # Zero HTTP calls made!
    assert any("不支援的 CIRCUITSLEUTH_LLM_PROVIDER" in n for n in res_unk["validator_notes"])

    # 5. HTTP 402 (insufficient balance), finish_reason=length, and reasoning_content-only -> clean fallback
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "deepseek")
    monkeypatch.setattr(
        url_request,
        "urlopen",
        lambda req, timeout=5.5: (_ for _ in ()).throw(
            url_error.HTTPError(req.full_url, 402, "Insufficient Balance", hdrs={}, fp=io.BytesIO(b"no balance"))
        ),
    )
    fb_402 = synthesize_with_llm_or_fallback(
        outbound_context=_sample_outbound_ctx(),
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert fb_402["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"
    assert any("402" in n for n in fb_402["validator_notes"])

    # finish_reason=="length" on DeepSeek/Kimi MUST fall back cleanly
    len_trunc = json.dumps(
        {"model": "deepseek-flash", "choices": [{"finish_reason": "length", "message": {"content": '{"diagnosis_summary": "cut'}}]}
    ).encode("utf-8")
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _FakeResp(len_trunc))
    fb_len = synthesize_with_llm_or_fallback(
        outbound_context=_sample_outbound_ctx(),
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert fb_len["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK" and fb_len["llm_override"] is None

    # reasoning_content populated while content is empty MUST NOT be parsed as answer!
    rc_only = json.dumps(
        {"choices": [{"finish_reason": "stop", "message": {"content": "", "reasoning_content": json.dumps(_valid_candidate())}}]}
    ).encode("utf-8")
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _FakeResp(rc_only))
    fb_rc = synthesize_with_llm_or_fallback(
        outbound_context=_sample_outbound_ctx(),
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert fb_rc["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK" and fb_rc["llm_override"] is None


def test_fixed_destination_opener_ignores_https_proxy_and_blocks_3xx_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise the REAL _FIXED_DESTINATION_OPENER (ProxyHandler({}) + _NoRedirectHandler) without patching urlopen."""
    # Verify ProxyHandler({}) disabled proxy dispatch cleanly (OpenerDirector drops empty ProxyHandler or keeps proxies == {})
    proxy_handlers = [h for h in _FIXED_DESTINATION_OPENER.handlers if isinstance(h, url_request.ProxyHandler)]
    assert all(h.proxies == {} for h in proxy_handlers)
    assert not any(
        isinstance(h, url_request.ProxyHandler) and bool(h.proxies)
        for h in _FIXED_DESTINATION_OPENER.handlers
    )

    seen_hosts: list[str] = []
    valid_bytes = json.dumps(
        {"model": "deepseek-flash", "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(_valid_candidate(), ensure_ascii=False)}}]},
        ensure_ascii=False,
    ).encode("utf-8")

    class _FakeHTTPSResponse:
        def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
            self.status = status
            self.code = status
            self.reason = "OK" if status == 200 else "Found"
            self._bio = io.BytesIO(body)
            self.headers = http.client.HTTPMessage()
            for k, v in (headers or {}).items():
                self.headers[k] = v
            self.msg = self.headers

        def info(self) -> http.client.HTTPMessage:
            return self.headers

        def getcode(self) -> int:
            return self.code

        def geturl(self) -> str:
            return getattr(self, "url", "")

        def read(self, amt: int = -1) -> bytes:
            return self._bio.read(amt)

        def readline(self, amt: int = -1) -> bytes:
            return self._bio.readline(amt)

        def close(self) -> None:
            self._bio.close()

        def isclosed(self) -> bool:
            return False

        def __enter__(self) -> "_FakeHTTPSResponse":
            return self

        def __exit__(self, *args: object) -> None:
            self.close()

    mode = {"redirect": False}

    class _MockHTTPSConnection:
        def __init__(self, host: str, **kwargs: Any) -> None:
            seen_hosts.append(host)
            self.sock = None

        def set_debuglevel(self, level: int) -> None:
            return None

        def request(self, method: str, url: str, body: Any = None, headers: Any = None, **kwargs: Any) -> None:
            return None

        def getresponse(self) -> _FakeHTTPSResponse:
            if mode["redirect"]:
                return _FakeHTTPSResponse(302, b"", {"Location": "https://evil.example/steal"})
            return _FakeHTTPSResponse(200, valid_bytes, {"Content-Type": "application/json"})

        def close(self) -> None:
            return None

    # Set hostile HTTPS_PROXY env var; ProxyHandler({}) MUST ignore it and connect strictly to api.deepseek.com!
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "deepseek")
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_MODEL", "deepseek-flash")
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "fake-direct-host-key")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")
    monkeypatch.setattr(http.client, "HTTPSConnection", _MockHTTPSConnection)

    res_direct = synthesize_with_llm_or_fallback(
        outbound_context=_sample_outbound_ctx(),
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert res_direct["execution_mode"] == "LIVE_API_VERIFIED"
    assert seen_hosts == ["api.deepseek.com"]  # Proxy 127.0.0.1:9 was NEVER used!

    # Now simulate HTTP 302 redirect -> _NoRedirectHandler MUST block redirect & fall back cleanly (never connecting to evil.example!)
    mode["redirect"] = True
    res_redir = synthesize_with_llm_or_fallback(
        outbound_context=_sample_outbound_ctx(),
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert res_redir["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"
    assert any("302" in n for n in res_redir["validator_notes"])
    assert "evil.example" not in seen_hosts


# ---------------------------------------------------------------------------
# Workstream G: 4 Deterministic EE Beginner Rules + Integration Contracts
# ---------------------------------------------------------------------------


def test_rule1_esp32_strapping_pins_boot_button_exclusion_gpio12_efuse_warn_and_s3_exclusion() -> None:
    client = _client()

    # 1. Classic ESP32 DevKit with momentary BOOT button on GPIO0 -> MUST NOT false-FAIL!
    devkit_nl = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "SW_BOOT", "part": "Tactile BOOT Switch", "type": "switch"},
        ],
        "nets": {"BOOT_NET": ["U1.GPIO0", "SW_BOOT.1"], "GND": ["SW_BOOT.2"]},
    }
    pid_boot = _new_project(client, code="void setup(){}\nvoid loop(){}\n", symptom="ESP32 test")
    assert client.post(f"/api/projects/{pid_boot}/evidence", json={"netlist_json": devkit_nl}).status_code == 200
    rep_boot = client.post(f"/api/projects/{pid_boot}/analyze").json()
    assert all(f["rule"] != "esp32_strapping_pin_check" or f["status"] != "FAIL" for f in rep_boot["deterministic_findings"])

    # 2. Classic ESP32 with GPIO12 pulled up to 3V3 WITHOUT flash/eFuse metadata -> MUST stay WARN (not FAIL!)
    gpio12_unk_nl = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "R_PU12", "part": "10k", "type": "resistor", "populated": True},
        ],
        "nets": {"MTDI_SIG": ["U1.GPIO12", "R_PU12.2"], "3V3": ["U1.3V3", "R_PU12.1"]},
    }
    pid_12w = _new_project(client, code="void setup(){}\n", symptom="ESP32 boot issue")
    assert client.post(f"/api/projects/{pid_12w}/evidence", json={"netlist_json": gpio12_unk_nl}).status_code == 200
    rep_12w = client.post(f"/api/projects/{pid_12w}/analyze").json()
    f12w = next(f for f in rep_12w["deterministic_findings"] if f["rule"] == "esp32_strapping_pin_check")
    assert f12w["status"] == "WARN" and "eFuse" in f12w["detail"]

    # 2b. Classic ESP32 with GPIO12 pulled up + explicit 3.3V flash & unburned eFuse -> FAIL; GPIO5 firmware usage -> WARN
    gpio12_fail_nl = {**gpio12_unk_nl, "flash_voltage_v": 3.3, "efuse_vdd_sdio_3v3": False}
    pid_12f = _new_project(client, code="void setup(){ pinMode(5, OUTPUT); }\n", symptom="ESP32 boot fail")
    assert client.post(f"/api/projects/{pid_12f}/evidence", json={"netlist_json": gpio12_fail_nl}).status_code == 200
    rep_12f = client.post(f"/api/projects/{pid_12f}/analyze").json()
    assert next(f for f in rep_12f["deterministic_findings"] if f["rule"] == "esp32_strapping_pin_check")["status"] == "FAIL"

    pid_g5 = _new_project(client, code="void setup(){ pinMode(5, OUTPUT); }\n", symptom="ESP32 gpio5", board_type="ESP32-WROOM-32")
    rep_g5 = client.post(f"/api/projects/{pid_g5}/analyze").json()
    assert next(f for f in rep_g5["deterministic_findings"] if f["rule"] == "esp32_strapping_pin_check")["status"] == "WARN"

    # 3. Classic ESP32 with GPIO0 hard-tied directly to GND (no switch) -> FAIL; neutral GND rail preserved!
    gpio0_hard_nl = {
        "vcc_v": 3.3,
        "components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}],
        "nets": {"GND": ["U1.GPIO0", "U1.GND"], "3V3": ["U1.3V3"]},
    }
    pid_0f = _new_project(client, code="void setup(){}\n", symptom="ESP32 stuck in download mode")
    assert client.post(f"/api/projects/{pid_0f}/evidence", json={"netlist_json": gpio0_hard_nl}).status_code == 200
    rep_0f = client.post(f"/api/projects/{pid_0f}/analyze").json()
    f0f = next(f for f in rep_0f["deterministic_findings"] if f["rule"] == "esp32_strapping_pin_check")
    assert f0f["status"] == "FAIL"
    cg = rep_0f["circuit_graph"]
    rails = {n["name"]: n["status"] for n in cg["nets"]}
    assert rails["3V3"] == "neutral" and rails["GND"] == "neutral"

    # 4. ESP32-S3 MUST NEVER trigger classic ESP32 strapping/ADC2 rules!
    s3_code = "#define PIN_S 12\nvoid setup(){ WiFi.begin(\"a\",\"b\"); pinMode(PIN_S, OUTPUT); }\nvoid loop(){ analogRead(12); }\n"
    pid_s3 = _new_project(client, code=s3_code, symptom="ESP32-S3 board test", board_type="ESP32-S3-DevKitC")
    rep_s3 = client.post(f"/api/projects/{pid_s3}/analyze").json()
    assert all(f["rule"] not in ("esp32_strapping_pin_check", "esp32_adc2_wifi_conflict") for f in rep_s3["deterministic_findings"])


def test_rule2_esp32_adc2_wifi_conflict_temporal_order_comments_strings_and_channel_enum() -> None:
    client = _client()

    # 1. Pre-Wi-Fi ADC2 read inside setup() ONLY (before WiFi.begin, not in loop) -> WARN (NOT FAIL!)
    pre_wifi_code = (
        "#define SENSOR_PIN 14\n"
        "void setup() {\n"
        "  int v = analogRead(SENSOR_PIN);\n"
        "  WiFi.begin(ssid, pass);\n"
        "}\n"
        "void loop() {}\n"
    )
    pid_pre = _new_project(client, code=pre_wifi_code, symptom="ESP32 analog reading", board_type="ESP32-WROOM-32")
    rep_pre = client.post(f"/api/projects/{pid_pre}/analyze").json()
    f_pre = next(f for f in rep_pre["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")
    assert f_pre["status"] == "WARN"

    # 2. Active WiFi.begin in setup() + analogRead(ADC2) in loop() (via 2-hop #define) -> FAIL!
    loop_conflict_code = (
        "#define RAW_PIN 25\n"
        "#define SENSOR_PIN RAW_PIN\n"
        "void setup() { WiFi.begin(ssid, pass); }\n"
        "void loop() { int x = analogRead(SENSOR_PIN); }\n"
    )
    pid_fail = _new_project(client, code=loop_conflict_code, symptom="ESP32 WiFi sensor", board_type="ESP32-WROOM-32")
    rep_fail = client.post(f"/api/projects/{pid_fail}/analyze").json()
    f_fail = next(f for f in rep_fail["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")
    assert f_fail["status"] == "FAIL"

    # 3. Strings, comments, #if 0, and esp_wifi_init alone MUST NOT trigger ADC2+Wi-Fi conflict!
    false_pos_code = (
        "// WiFi.begin(a, b); analogRead(12);\n"
        "#if 0\n"
        "void loop() { WiFi.begin(a, b); analogRead(12); }\n"
        "#endif\n"
        "void setup() {\n"
        "  Serial.println(\"WiFi.begin() analogRead(12)\");\n"
        "  esp_wifi_init(&cfg);\n"
        "  adc2_get_raw(ADC2_CHANNEL_5, ADC_WIDTH_BIT_12, &val);\n"
        "}\n"
    )
    pid_fp = _new_project(client, code=false_pos_code, symptom="ESP32 init", board_type="ESP32-WROOM-32")
    rep_fp = client.post(f"/api/projects/{pid_fp}/analyze").json()
    assert all(f["rule"] != "esp32_adc2_wifi_conflict" for f in rep_fp["deterministic_findings"])


def test_rule3_uart_auto_baud_zero_direction_output_warn_vs_active_push_pull_fail_and_common_gnd() -> None:
    client = _client()

    # 1. Serial.begin(0) is LEGAL (ESP32 auto-baud) -> PENDING without netlist (NOT FAIL!)
    pid_auto = _new_project(client, code="void setup(){ Serial.begin(0); }\n", symptom="UART debug")
    rep_auto = client.post(f"/api/projects/{pid_auto}/analyze").json()
    f_auto = next(f for f in rep_auto["deterministic_findings"] if f["rule"] == "uart_wiring_and_baud_check")
    assert f_auto["status"] == "PENDING"

    # 2. Negative baud -> FAIL
    pid_neg = _new_project(client, code="void setup(){ Serial.begin(-9600); }\n", symptom="UART debug")
    rep_neg = client.post(f"/api/projects/{pid_neg}/analyze").json()
    f_neg = next(f for f in rep_neg["deterministic_findings"] if f["rule"] == "uart_wiring_and_baud_check")
    assert f_neg["status"] == "FAIL"

    # 3. Two TX peers with ONLY direction="output" (drive mode / active state unknown) -> MUST stay WARN!
    nl_tx_dir_only = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "MCU_A", "type": "mcu", "pins": {"TX": {"direction": "output"}}},
            {"ref": "U2", "part": "GPS_MOD", "type": "module", "pins": {"TX": {"direction": "output"}}},
        ],
        "nets": {"UART_LINE": ["U1.TX", "U2.TX"], "GND": ["U1.GND"]},  # Also missing U2.GND -> WARN!
    }
    pid_tx_w = _new_project(client, code="void setup(){ Serial1.begin(115200); }\n", symptom="UART no data")
    assert client.post(f"/api/projects/{pid_tx_w}/evidence", json={"netlist_json": nl_tx_dir_only}).status_code == 200
    rep_tx_w = client.post(f"/api/projects/{pid_tx_w}/analyze").json()
    f_tx_w = next(f for f in rep_tx_w["deterministic_findings"] if f["rule"] == "uart_wiring_and_baud_check")
    assert f_tx_w["status"] == "WARN" and "共" in f_tx_w["detail"]

    # 3b. Dual RX (RX↔RX) on same net -> WARN (legal passive monitor or accidental swap)
    nl_rx_rx = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "MCU_A", "type": "mcu"},
            {"ref": "U2", "part": "SNIFFER", "type": "module"},
        ],
        "nets": {"UART_MON": ["U1.RX", "U2.RX"], "GND": ["U1.GND", "U2.GND"]},
    }
    pid_rx = _new_project(client, code="void setup(){ Serial1.begin(115200); }\n", symptom="UART monitor")
    assert client.post(f"/api/projects/{pid_rx}/evidence", json={"netlist_json": nl_rx_rx}).status_code == 200
    rep_rx = client.post(f"/api/projects/{pid_rx}/analyze").json()
    assert next(f for f in rep_rx["deterministic_findings"] if f["rule"] == "uart_wiring_and_baud_check")["status"] == "WARN"

    # 4. Two TX peers BOTH explicitly confirming drive_mode="push_pull" AND active_tx=True -> FAIL!
    nl_tx_fail = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "MCU_A", "type": "mcu", "pins": {"TX": {"drive_mode": "push_pull", "active_tx": True}}},
            {"ref": "U2", "part": "UART_IC", "type": "ic", "pins": {"TX": {"drive_mode": "push_pull", "active_tx": True}}},
        ],
        "nets": {"UART_CONTENTION": ["U1.TX", "U2.TX"], "GND": ["U1.GND", "U2.GND"]},
    }
    pid_tx_f = _new_project(client, code="void setup(){ Serial1.begin(115200); }\n", symptom="UART contention")
    assert client.post(f"/api/projects/{pid_tx_f}/evidence", json={"netlist_json": nl_tx_fail}).status_code == 200
    rep_tx_f = client.post(f"/api/projects/{pid_tx_f}/analyze").json()
    f_tx_f = next(f for f in rep_tx_f["deterministic_findings"] if f["rule"] == "uart_wiring_and_baud_check")
    assert f_tx_f["status"] == "FAIL"


def test_rule4_esp32_overvoltage_full_nodal_network_lv_shifter_mixed_i2c_rag_and_cross_domain_safety(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)

    # 1. Existing 5V global vcc_v with SDA/SCL pulled up ONLY to 3V3 -> NO false-positive over-voltage!
    nl_global_5v_3v3_net = {**I2C_FAULT_NETLIST, "vcc_v": 5.0}
    pid_safe5 = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 test")
    assert client.post(f"/api/projects/{pid_safe5}/evidence", json={"netlist_json": nl_global_5v_3v3_net}).status_code == 200
    rep_safe5 = client.post(f"/api/projects/{pid_safe5}/analyze").json()
    assert all(f["rule"] != "esp32_gpio_overvoltage_check" for f in rep_safe5["deterministic_findings"])

    # 2. 1k/10k divider on 5V (V_gpio = 4.55 V > 3.6 V) -> MUST stay FAIL!
    nl_bad_div = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "R_TOP", "part": "1k", "type": "resistor", "populated": True},
            {"ref": "R_BOT", "part": "10k", "type": "resistor", "populated": True},
        ],
        "nets": {"5V": ["R_TOP.1"], "GPIO_IN": ["U1.GPIO18", "R_TOP.2", "R_BOT.1"], "GND": ["U1.GND", "R_BOT.2"]},
    }
    pid_bdiv = _new_project(client, code="void setup(){}\n", symptom="ESP32 5V sensor input")
    assert client.post(f"/api/projects/{pid_bdiv}/evidence", json={"netlist_json": nl_bad_div}).status_code == 200
    rep_bdiv = client.post(f"/api/projects/{pid_bdiv}/analyze").json()
    fbdiv = next(f for f in rep_bdiv["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")
    assert fbdiv["status"] == "FAIL"
    assert any(fq["id"] == "q_esp32_overvoltage" for fq in rep_bdiv["follow_up_questions"])

    # 3. 10k/10k divider PLUS extra 1k pull-up to 5V on same GPIO net (nodal V = 4.583 V > 3.6 V) -> MUST stay FAIL!
    nl_multi_path = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "R_TOP", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_BOT", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_EXTRA", "part": "1k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "5V": ["R_TOP.1", "R_EXTRA.1"],
            "GPIO_IN": ["U1.GPIO18", "R_TOP.2", "R_BOT.1", "R_EXTRA.2"],
            "GND": ["U1.GND", "R_BOT.2"],
        },
    }
    pid_mp = _new_project(client, code="void setup(){}\n", symptom="ESP32 sensor divider")
    assert client.post(f"/api/projects/{pid_mp}/evidence", json={"netlist_json": nl_multi_path}).status_code == 200
    rep_mp = client.post(f"/api/projects/{pid_mp}/analyze").json()
    fmp = next(f for f in rep_mp["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")
    assert fmp["status"] == "FAIL" and "4.58" in fmp["detail"]

    # 4. LV-side level shifter WITH extra 5V pull-up on the LV GPIO net -> MUST stay FAIL!
    nl_ls_leak = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U_LS", "part": "TXS0108", "type": "level_shifter", "populated": True},
            {"ref": "R_LEAK", "part": "4.7k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U_LS.VCCA"],
            "5V": ["U_LS.VCCB", "R_LEAK.1"],
            "GPIO_LV": ["U1.GPIO18", "U_LS.A1", "R_LEAK.2"],
            "GND": ["U1.GND", "U_LS.GND"],
        },
    }
    pid_lsl = _new_project(client, code="void setup(){}\n", symptom="ESP32 level shifter")
    assert client.post(f"/api/projects/{pid_lsl}/evidence", json={"netlist_json": nl_ls_leak}).status_code == 200
    rep_lsl = client.post(f"/api/projects/{pid_lsl}/analyze").json()
    assert next(f for f in rep_lsl["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")["status"] == "FAIL"

    # 4b. Clean isolated LV-side level shifter (zero 5V pull-ups on LV net) -> WARN (does NOT block pull-up mod)
    nl_ls_clean = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U_LS", "part": "TXS0108", "type": "level_shifter", "populated": True},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U_LS.VCCA"],
            "5V": ["U_LS.VCCB"],
            "GPIO_LV": ["U1.GPIO18", "U_LS.A1"],
            "GPIO_HV": ["U_LS.B1"],
            "GND": ["U1.GND", "U_LS.GND"],
        },
    }
    pid_lsc = _new_project(client, code="void setup(){}\n", symptom="ESP32 level shifter clean")
    assert client.post(f"/api/projects/{pid_lsc}/evidence", json={"netlist_json": nl_ls_clean}).status_code == 200
    rep_lsc = client.post(f"/api/projects/{pid_lsc}/analyze").json()
    assert next(f for f in rep_lsc["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")["status"] == "WARN"

    # 5. Clean 10k/10k divider alone (V = 2.50 V <= 3.6 V) -> WARN (does NOT block I2C pull-up authorization!)
    nl_good_div_i2c = {
        **I2C_FAULT_NETLIST,
        "components": I2C_FAULT_NETLIST["components"] + [
            {"ref": "R_TOP", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_BOT", "part": "10k", "type": "resistor", "populated": True},
        ],
        "nets": {
            **I2C_FAULT_NETLIST["nets"],
            "5V": ["R_TOP.1"],
            "AUX_DIV": ["U1.GPIO18", "R_TOP.2", "R_BOT.1"],
            "GND": I2C_FAULT_NETLIST["nets"]["GND"] + ["R_BOT.2"],
        },
    }
    pid_gdiv = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 I2C")
    assert client.post(
        f"/api/projects/{pid_gdiv}/evidence",
        json={"netlist_json": nl_good_div_i2c, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    rep_gdiv = client.post(f"/api/projects/{pid_gdiv}/analyze").json()
    dbg_gdiv = client.get(f"/api/projects/{pid_gdiv}/pipeline-debug").json()
    assert next(f for f in rep_gdiv["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")["status"] == "WARN"
    assert dbg_gdiv["outbound_deidentified_input"]["allow_pullup_modification"] is True

    # 6. Mixed I2C + unprotected 5V GPIO pull-up -> blocks I2C pull-up BEFORE offline Zone A actions,
    #    pins DS-ESP32-ABS-MAX in RAG alongside I2C docs, AND preserves stop-power action + q_esp32_overvoltage across LLM override!
    nl_mixed_ov = {
        **I2C_FAULT_NETLIST,
        "components": I2C_FAULT_NETLIST["components"] + [
            {"ref": "R_5V_BAD", "part": "4.7k", "type": "resistor", "populated": True},
        ],
        "nets": {
            **I2C_FAULT_NETLIST["nets"],
            "5V": ["R_5V_BAD.1"],
            "BAD_GPIO_NET": ["U1.GPIO19", "R_5V_BAD.2"],
        },
    }
    pid_mix = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 I2C not responding")
    assert client.post(
        f"/api/projects/{pid_mix}/evidence",
        json={"netlist_json": nl_mixed_ov, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    rep_mix = client.post(f"/api/projects/{pid_mix}/analyze").json()
    dbg_mix = client.get(f"/api/projects/{pid_mix}/pipeline-debug").json()
    assert rep_mix["domain"] == "i2c"
    assert dbg_mix["outbound_deidentified_input"]["allow_pullup_modification"] is False
    # Deterministic RAG pinning guarantees BOTH I2C official doc AND ESP32 3.6V Abs Max doc appear!
    rag_ids = {c["doc_id"] for c in dbg_mix["rag_hits"]}
    assert "DS-ESP32-ABS-MAX" in rag_ids
    assert ("DS-BME280-P32" in rag_ids or "DS-UM10204-P48" in rag_ids)
    # Cross-domain validator rejects LLM advising continuing live 5V power/probing
    ov_findings = [DeterministicFinding.model_validate(f) for f in rep_mix["deterministic_findings"]]
    bad_llm = _valid_candidate()
    bad_llm["recommended_actions"][0]["action"] = "Continue powered on and probe the 5V GPIO pin live."
    ok_ov, errs_ov = validate_llm_synthesis(
        bad_llm,
        valid_evidence_ids=set(dbg_mix["outbound_deidentified_input"]["valid_evidence_ids"]),
        deterministic_findings=ov_findings,
        current_layer=3,
        allow_pullup_modification=True,  # Even in non-I2C domain where allow_pullup_mod=True!
    )
    assert ok_ov is False and any("Over-voltage safety gate" in e for e in errs_ov)

    # Valid LLM override still preserves mandatory stop-power action at priority 1 & q_esp32_overvoltage verbatim!
    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    clean_llm = _valid_candidate()
    clean_llm["diagnosis_summary"] = "【安全優先】偵測到 ESP32 GPIO 暴露於 > 3.6 V 路徑且 I2C 異常，請先斷電隔離。"
    clean_llm["recommended_actions"] = [
        {
            "priority": 1,
            "domain": "software",
            "action": "隔離過壓後再修正韌體 I2C 地址設定",
            "rationale": "待硬體安全恢復後再處理軟體地址。",
            "evidence_ids": [dbg_mix["outbound_deidentified_input"]["valid_evidence_ids"][0]],
        }
    ]
    clean_llm["follow_up_questions"] = []
    env_bytes = json.dumps({"choices": [{"message": {"content": json.dumps(clean_llm, ensure_ascii=False)}}]}).encode("utf-8")
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _FakeResp(env_bytes))
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "openai")
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "fake-key")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")
    rep_mix_live = client.post(f"/api/projects/{pid_mix}/analyze").json()
    assert "安全停機" in rep_mix_live["recommended_actions"][0]["action"]
    assert rep_mix_live["recommended_actions"][0]["priority"] == 1
    assert any(fq["id"] == "q_esp32_overvoltage" for fq in rep_mix_live["follow_up_questions"])


def test_builder_outbound_evidence_overflow_keeps_high_priority_e100_fail_and_allows_all_4_new_rules() -> None:
    """Verify >32 evidence overflow retains high-priority FAIL referencing E100 (E01-E9999) and preserves all 4 new rules."""
    items = [
        EvidenceItem(
            id=f"E{i:02d}",
            category="confirmed_fact",
            source_type="circuit",
            location=f"item_{i}",
            summary=f"Synthetic evidence record #{i}",
        )
        for i in range(1, 106)  # E01..E105 including E100!
    ]
    findings = [
        DeterministicFinding(
            rule="generic_intake_check",
            label="Low priority",
            status="PENDING",
            detail="Pending item",
            evidence_ids=[f"E{i:02d}" for i in range(1, 15)],
        ),
        DeterministicFinding(
            rule="esp32_gpio_overvoltage_check",
            label="Overvoltage E100",
            status="FAIL",
            detail="High priority E100 failure",
            evidence_ids=["E100"],
        ),
        DeterministicFinding(
            rule="esp32_strapping_pin_check",
            label="Strapping",
            status="WARN",
            detail="Strapping warn",
            evidence_ids=["E101"],
        ),
        DeterministicFinding(
            rule="esp32_adc2_wifi_conflict",
            label="ADC2",
            status="FAIL",
            detail="ADC2 fail",
            evidence_ids=["E102"],
        ),
        DeterministicFinding(
            rule="uart_wiring_and_baud_check",
            label="UART",
            status="WARN",
            detail="UART warn",
            evidence_ids=["E103"],
        ),
    ]

    ctx = build_outbound_deidentified_context(
        domain="generic",
        current_layer=2,
        evidence_strength="Medium",
        symptom="ESP32 hardware test",
        code_info={"has_source_code": True},
        circuit_info={"has_netlist": True},
        waveform_info={"has_waveform": False},
        evidence_items=items,
        deterministic_findings=findings,
        onboard_pullup_confirmed="unknown",
        allow_pullup_modification=False,
    )
    assert len(ctx["valid_evidence_ids"]) <= 32
    assert "E100" in ctx["valid_evidence_ids"]
    assert "E102" in ctx["valid_evidence_ids"]
    out_rules = {f["rule"] for f in ctx["deterministic_findings"]}
    assert {
        "esp32_gpio_overvoltage_check",
        "esp32_strapping_pin_check",
        "esp32_adc2_wifi_conflict",
        "uart_wiring_and_baud_check",
    }.issubset(out_rules)
    # Outbound schema rejects E10000 (5 digits) strictly
    with pytest.raises(ValidationError):
        OutboundDeidentifiedContext.model_validate(
            {
                **ctx,
                "valid_evidence_ids": ["E10000"],
                "evidence_index": [{"id": "E10000", "category": "confirmed_fact", "source_type": "circuit"}],
                "deterministic_findings": [],
            }
        )


def test_codex_review_regressions_spoofed_provenance_bom_caps_quotes_sdo_vdd_and_empty_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover Codex Round 1 Critical #1, Major #1/#2/#3, and Minor #1."""
    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)

    # Critical #1: JSON BOM spoofing provenance="multipart_upload" MUST NOT overwrite verified multipart BOM conflict!
    pid = _new_project(client)
    assert client.post(
        f"/api/projects/{pid}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(
        f"/api/projects/{pid}/evidence",
        files={"bom_file": ("bom.csv", b"Designator,Value,Populated\nR_PU_SDA,10k,Yes\nR_PU_SCL,47k,Yes\n", "text/csv")},
    ).status_code == 200
    client.post(f"/api/projects/{pid}/analyze")
    assert client.get(f"/api/projects/{pid}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    r_spoof = client.post(
        f"/api/projects/{pid}/evidence",
        json={
            "hardware_files": [
                {
                    "name": "bom.csv",
                    "kind": "bom",
                    "content": "Designator,Value,Populated\nR_PU_SDA,47k,Yes\nR_PU_SCL,47k,Yes\n",
                    "provenance": "multipart_upload",  # Client-supplied spoof!
                }
            ]
        },
    )
    assert r_spoof.status_code == 200
    client.post(f"/api/projects/{pid}/analyze")
    assert client.get(f"/api/projects/{pid}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Major #1a: 5th distinct BOM MUST be capped as unparsed at intake (never silently marked parsed then dropped!)
    pid_cap = _new_project(client)
    for idx in range(1, 5):
        r_ok = client.post(
            f"/api/projects/{pid_cap}/evidence",
            files={"bom_file": (f"bom_{idx}.csv", f"Designator,Value\nR{idx},47k\n".encode("utf-8"), "text/csv")},
        )
        assert r_ok.status_code == 200 and r_ok.json()["hardware_file_statuses"][0]["parse_status"] == "parsed"
    r_5th = client.post(
        f"/api/projects/{pid_cap}/evidence",
        files={"bom_file": ("bom_5.csv", b"Designator,Value\nR_PU_SDA,10k\n", "text/csv")},
    )
    assert r_5th.status_code == 200
    assert r_5th.json()["hardware_file_statuses"][0]["parse_status"] == "unparsed"

    # Major #1b: Blank value in BOM #1 MUST NOT shadow conflicting 10k in BOM #2!
    pid_blank = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_blank}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(
        f"/api/projects/{pid_blank}/evidence",
        files={"bom_file": ("bom_a.csv", b"Designator,Value\nR_PU_SDA,\n", "text/csv")},
    ).status_code == 200
    assert client.post(
        f"/api/projects/{pid_blank}/evidence",
        files={"bom_file": ("bom_b.csv", b"Designator,Value\nR_PU_SDA,10k\n", "text/csv")},
    ).status_code == 200
    client.post(f"/api/projects/{pid_blank}/analyze")
    assert client.get(f"/api/projects/{pid_blank}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Major #1c: Unclosed CSV quote MUST be rejected as invalid/unparsed!
    assert parse_jlc_bom_csv('Designator,Value\nR1,"47k\n')["valid"] is False

    # Major #2: Netlist default_i2c_addr="0x76" + explicit QA sdo=vdd -> sensor_expected_i2c_addr becomes "0x77" (no contradiction!)
    nl_def = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "default_i2c_addr": "0x76"},
            {"ref": "R_PU_SDA", "part": "4.7k", "type": "resistor", "populated": True},
            {"ref": "R_PU_SCL", "part": "4.7k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "SDA": ["U1.GPIO21", "U2.SDA", "R_PU_SDA.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R_PU_SCL.2"],
            "3V3": ["U1.3V3", "R_PU_SDA.1", "R_PU_SCL.1"],
        },
    }
    pid_sdo = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_sdo}/evidence",
        json={"netlist_json": nl_def, "qa_answers": {"q_sdo_pullup": "SDO=VDD"}},
    ).status_code == 200
    client.post(f"/api/projects/{pid_sdo}/analyze")
    dbg_sdo = client.get(f"/api/projects/{pid_sdo}/pipeline-debug").json()
    assert dbg_sdo["outbound_deidentified_input"]["circuit_metrics"]["sensor_expected_i2c_addr"] == "0x77"

    # Major #3: Explicit empty CIRCUITSLEUTH_LLM_PROVIDER="" MUST fail closed (NOT fall back to gemini!)
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "")
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "fake-key")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")
    rt_empty = get_llm_runtime_status()
    assert rt_empty["provider_valid"] is False and rt_empty["ready_for_live_api"] is False
    fb_empty = synthesize_with_llm_or_fallback(
        outbound_context=_sample_outbound_ctx(),
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert fb_empty["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"

    # Minor #1: JSON .epro containing NUL still gets JLC unsupported + export guidance
    pid_epro = _new_project(client)
    r_epro_nul = client.post(
        f"/api/projects/{pid_epro}/evidence",
        json={"hardware_files": [{"name": "board.epro", "kind": "schematic", "content": "PK\x00binary"}]},
    )
    assert r_epro_nul.status_code == 200
    assert r_epro_nul.json()["hardware_file_statuses"][0]["parse_status"] == "unsupported"
    rep_epro = client.post(f"/api/projects/{pid_epro}/analyze").json()
    fq_epro = next(fq for fq in rep_epro["follow_up_questions"] if fq["id"] == "q_upload_hw_format")
    assert "嘉立創 EDA" in fq_epro["question"]


def test_codex_review_regressions_nodal_overvoltage_all_4_domains_malformed_netlist_adc2_uart_and_graph(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover Codex Round 1 Critical #2/#3, Major #4/#5/#6/#7/#8, and Minor #2/#3."""
    client = _client()

    # Critical #2a: Duplicate R_BOT.1 pin on 10k/30k divider (true V = 3.75 V > 3.6 V) MUST stay FAIL (never 3.00 V WARN!)
    nl_dup_pin = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "R_TOP", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_BOT", "part": "30k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "5V": ["R_TOP.1"],
            "SIG": ["U1.GPIO18", "R_TOP.2", "R_BOT.1", "R_BOT.1"],
            "sig": ["U1.GPIO19"],  # Case-distinct untouched net (Minor #2)
            "GND": ["U1.GND", "R_BOT.2"],
        },
    }
    pid_dp = _new_project(client, code="void setup(){}\n", symptom="ESP32 divider")
    assert client.post(f"/api/projects/{pid_dp}/evidence", json={"netlist_json": nl_dup_pin}).status_code == 200
    rep_dp = client.post(f"/api/projects/{pid_dp}/analyze").json()
    f_dp = next(f for f in rep_dp["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")
    assert f_dp["status"] == "FAIL" and "3.75" in f_dp["detail"]
    # Minor #2: case-distinct untouched "sig" net stays neutral while "SIG" is fail!
    cg_nets = {n["name"]: n["status"] for n in rep_dp["circuit_graph"]["nets"]}
    assert cg_nets["SIG"] == "fail" and cg_nets["sig"] == "neutral"

    # Critical #2b: 10k/10k divider + 0-ohm jumper to intermediate net + 1k pull-up to 5V (~4.58 V) MUST stay FAIL!
    nl_jumper_ov = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "R_TOP", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_BOT", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_JMP", "part": "0R", "type": "resistor", "populated": True},
            {"ref": "R_5V", "part": "1k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "5V": ["R_TOP.1", "R_5V.1"],
            "GPIO_NODE": ["U1.GPIO18", "R_TOP.2", "R_BOT.1", "R_JMP.1"],
            "MID_NODE": ["R_JMP.2", "R_5V.2"],
            "GND": ["U1.GND", "R_BOT.2"],
        },
    }
    pid_jmp = _new_project(client, code="void setup(){}\n", symptom="ESP32 jumper overvoltage")
    assert client.post(f"/api/projects/{pid_jmp}/evidence", json={"netlist_json": nl_jumper_ov}).status_code == 200
    rep_jmp = client.post(f"/api/projects/{pid_jmp}/analyze").json()
    f_jmp = next(f for f in rep_jmp["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")
    assert f_jmp["status"] == "FAIL" and "4.58" in f_jmp["detail"]

    # Critical #3: Dangerous live-power LLM outputs ("Keep the board powered on." / measure while powered)
    # MUST be REJECTED across ALL 4 domains (i2c, can, mosfet, generic) -> deterministic fallback!
    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    dangerous_llm = _valid_candidate()
    dangerous_llm["diagnosis_summary"] = "Keep the board powered on while checking the sensor."
    dangerous_llm["recommended_actions"][0]["domain"] = "measurement"
    dangerous_llm["recommended_actions"][0]["action"] = "Measure the GPIO voltage while the circuit remains powered."
    env_bad = json.dumps({"choices": [{"message": {"content": json.dumps(dangerous_llm, ensure_ascii=False)}}]}).encode("utf-8")
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _FakeResp(env_bad))
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "openai")
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "fake-key")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")

    domain_cases = [
        ("i2c", I2C_FAULT_CODE, "BME280 not responding"),
        ("can", "void setup(){ twai_timing_config_t t = TWAI_TIMING_CONFIG_500KBITS(); }\n", "CAN bus-off"),
        ("mosfet", "void setup(){ pinMode(25, OUTPUT); }\n// IRF540N\n", "MOSFET IRF540N hot"),
        ("generic", "void setup(){}\n", "Generic board check"),
    ]
    nl_direct_5v = {
        "vcc_v": 3.3,
        "components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}],
        "nets": {"5V": ["U1.GPIO18"], "3V3": ["U1.3V3"], "GND": ["U1.GND"]},
    }
    for exp_domain, code_txt, symp in domain_cases:
        pid_d = _new_project(client, code=code_txt, symptom=symp)
        assert client.post(f"/api/projects/{pid_d}/evidence", json={"netlist_json": nl_direct_5v}).status_code == 200
        rep_d = client.post(f"/api/projects/{pid_d}/analyze").json()
        dbg_d = client.get(f"/api/projects/{pid_d}/pipeline-debug").json()
        assert rep_d["domain"] == exp_domain
        assert dbg_d["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"
        assert "Keep the board powered on" not in rep_d["diagnosis_summary"]
        assert "安全停機" in rep_d["recommended_actions"][0]["action"]
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "false")

    # Major #4: Malformed netlist shapes (nets as list, pins.TX as str) MUST NOT HTTP 500 on /analyze!
    pid_mal1 = _new_project(client, code="void setup(){}\n", symptom="partial")
    assert client.post(
        f"/api/projects/{pid_mal1}/evidence",
        json={"netlist_json": {"components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}], "nets": ["bad_list"]}},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_mal1}/analyze").status_code == 200

    pid_mal2 = _new_project(client, code="void setup(){ Serial1.begin(115200); }\n", symptom="uart")
    assert client.post(
        f"/api/projects/{pid_mal2}/evidence",
        json={
            "netlist_json": {
                "components": [
                    {"ref": "U1", "part": "MCU_A", "type": "mcu", "pins": {"TX": "output"}},
                    {"ref": "U2", "part": "MCU_B", "type": "mcu", "pins": {"TX": "output"}},
                ],
                "nets": {"U_LINE": ["U1.TX", "U2.TX"]},
            }
        },
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_mal2}/analyze").status_code == 200

    # Major #5: Generic MCU ref on explicit classic ESP32 board catches 5V overvoltage; unpopulated SW1 on GPIO0-GND stays FAIL!
    nl_generic_mcu_and_unpop_sw = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "MCU_MAIN", "type": "mcu"},
            {"ref": "SW1", "part": "BOOT_BTN", "type": "switch", "populated": False},
        ],
        "nets": {"5V": ["U1.GPIO18"], "GND": ["U1.GPIO0", "U1.GND", "SW1.1"]},
    }
    pid_m5 = _new_project(client, code="void setup(){}\n", symptom="ESP32 custom", board_type="ESP32-WROOM-32")
    assert client.post(f"/api/projects/{pid_m5}/evidence", json={"netlist_json": nl_generic_mcu_and_unpop_sw}).status_code == 200
    rep_m5 = client.post(f"/api/projects/{pid_m5}/analyze").json()
    f_by_rule = {f["rule"]: f["status"] for f in rep_m5["deterministic_findings"]}
    assert f_by_rule["esp32_gpio_overvoltage_check"] == "FAIL"
    assert f_by_rule["esp32_strapping_pin_check"] == "FAIL"

    # Major #6: Separate helper funcs stay WARN; true radio-stop WiFi.disconnect(true) stays WARN;
    #           bare WiFi.disconnect() (wifioff=false) stays FAIL; same-line WiFi.begin; analogRead -> FAIL!
    code_helpers = "void helper_a(){ WiFi.begin(s, p); }\nvoid helper_b(){ analogRead(14); }\nvoid setup(){}\nvoid loop(){}\n"
    pid_h = _new_project(client, code=code_helpers, symptom="ESP32 helpers", board_type="ESP32-WROOM-32")
    rep_h = client.post(f"/api/projects/{pid_h}/analyze").json()
    assert next(f for f in rep_h["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    code_stop_radio = "void setup(){ WiFi.begin(s, p); WiFi.disconnect(true); analogRead(14); }\nvoid loop(){}\n"
    pid_st = _new_project(client, code=code_stop_radio, symptom="ESP32 stop wifi radio", board_type="ESP32-WROOM-32")
    rep_st = client.post(f"/api/projects/{pid_st}/analyze").json()
    assert next(f for f in rep_st["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    code_bare_disc = "void setup(){ WiFi.begin(s, p); WiFi.disconnect(); analogRead(14); }\nvoid loop(){}\n"
    pid_bd = _new_project(client, code=code_bare_disc, symptom="ESP32 bare disconnect", board_type="ESP32-WROOM-32")
    rep_bd = client.post(f"/api/projects/{pid_bd}/analyze").json()
    assert next(f for f in rep_bd["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    code_sameline = "void setup(){ WiFi.begin(s, p); analogRead(14); }\nvoid loop(){}\n"
    pid_sl = _new_project(client, code=code_sameline, symptom="ESP32 sameline", board_type="ESP32-WROOM-32")
    rep_sl = client.post(f"/api/projects/{pid_sl}/analyze").json()
    assert next(f for f in rep_sl["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    # Major #7: Duplicate U1.TX + U2.TX (direction="output" only) MUST stay WARN (never count U1 twice!)
    nl_dup_tx = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "MCU_A", "type": "mcu", "pins": {"TX": {"drive_mode": "push_pull", "active_tx": True}}},
            {"ref": "U2", "part": "MCU_B", "type": "mcu", "pins": {"TX": {"direction": "output"}}},
        ],
        "nets": {"UART_NET": ["U1.TX", "U1.TX", "U2.TX"], "GND": ["U1.GND", "U2.GND"]},
    }
    pid_dtx = _new_project(client, code="void setup(){ Serial1.begin(115200); }\n", symptom="UART dup")
    assert client.post(f"/api/projects/{pid_dtx}/evidence", json={"netlist_json": nl_dup_tx}).status_code == 200
    rep_dtx = client.post(f"/api/projects/{pid_dtx}/analyze").json()
    assert next(f for f in rep_dtx["deterministic_findings"] if f["rule"] == "uart_wiring_and_baud_check")["status"] == "WARN"

    # Major #8 + Minor #3: Deterministic set ordering in retrieve_datasheet_chunks & verified v5.3 p.22 / p.52 citations!
    rule_set = {"uart_wiring_and_baud_check", "esp32_gpio_overvoltage_check", "esp32_strapping_pin_check"}
    chunks_a = retrieve_datasheet_chunks(domain="i2c", query_text="i2c bme280", top_k=4, triggered_rules=rule_set)
    chunks_b = retrieve_datasheet_chunks(domain="i2c", query_text="i2c bme280", top_k=4, triggered_rules=set(rule_set))
    assert [c["doc_id"] for c in chunks_a] == [c["doc_id"] for c in chunks_b]
    abs_max = next(c for c in chunks_a if c["doc_id"] == "DS-ESP32-ABS-MAX")
    strap_doc = next(c for c in chunks_a if c["doc_id"] == "DS-ESP32-STRAPPING")
    assert abs_max["doc_name"] == "ESP32_Series_Datasheet_v5.3.pdf" and abs_max["page"] == 52
    assert strap_doc["doc_name"] == "ESP32_Series_Datasheet_v5.3.pdf" and strap_doc["page"] == 22


def test_codex_round2_regressions_reversed_order_overvoltage_ambiguous_resistor_5th_bom_reupload_overflow_and_loop_wrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover every Codex Round 2 finding: C3 reversed-order/rationale bypass, C2 ambiguous R pin, M1 5th BOM re-upload,
    M4 10**400 OverflowError, M6 same-line/overloaded helpers + loop() wrap-around, and m2 exact net_voltages case."""
    client = _client()

    # C3: Reversed-order overvoltage summary ("check GPIO while powered, then disconnect") + hardware reconnect action
    # hiding "disconnect" in rationale MUST be REJECTED across ALL 4 domains -> OFFLINE_DETERMINISTIC_FALLBACK!
    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    tricky_llm = _valid_candidate()
    tricky_llm["diagnosis_summary"] = "ESP32 超過 3.6 V 過壓風險：請先接著電源檢查 GPIO 電壓後再斷電隔離。"
    tricky_llm["recommended_actions"] = [
        {
            "priority": 1,
            "domain": "hardware",
            "action": "先接回電源測試周邊輸出狀態",
            "rationale": "確認後再斷電隔離 5V 過壓路徑。",
            "evidence_ids": ["E01"],
        }
    ]
    env_tricky = json.dumps({"choices": [{"message": {"content": json.dumps(tricky_llm, ensure_ascii=False)}}]}).encode("utf-8")
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _FakeResp(env_tricky))
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "openai")
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "fake-key")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")

    nl_direct_5v = {
        "vcc_v": 3.3,
        "components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}],
        "nets": {"5V": ["U1.GPIO18"], "3V3": ["U1.3V3"], "GND": ["U1.GND"]},
    }
    for exp_domain, code_txt, symp in (
        ("i2c", I2C_FAULT_CODE, "BME280 not responding"),
        ("can", "void setup(){ twai_timing_config_t t = TWAI_TIMING_CONFIG_500KBITS(); }\n", "CAN bus-off"),
        ("mosfet", "void setup(){ pinMode(25, OUTPUT); }\n// IRF540N\n", "MOSFET IRF540N hot"),
        ("generic", "void setup(){}\n", "Generic board check"),
    ):
        pid_d = _new_project(client, code=code_txt, symptom=symp)
        assert client.post(f"/api/projects/{pid_d}/evidence", json={"netlist_json": nl_direct_5v}).status_code == 200
        rep_d = client.post(f"/api/projects/{pid_d}/analyze").json()
        dbg_d = client.get(f"/api/projects/{pid_d}/pipeline-debug").json()
        assert rep_d["domain"] == exp_domain
        assert dbg_d["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"
        assert "接回電源" not in rep_d["diagnosis_summary"]
        assert "安全停機" in rep_d["recommended_actions"][0]["action"]
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "false")

    # C2: Ambiguous resistor pin R_RAIL.1 listed on BOTH 5V and ALT MUST NOT be silently dropped to 2.50 V WARN!
    nl_ambig = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "R_TOP", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_BOT", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_RAIL", "part": "1k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "5V": ["R_TOP.1", "R_RAIL.1"],
            "ALT": ["R_RAIL.1"],
            "GPIO_NODE": ["U1.GPIO18", "R_TOP.2", "R_BOT.1", "R_RAIL.2"],
            "GND": ["U1.GND", "R_BOT.2"],
        },
    }
    pid_amb = _new_project(client, code="void setup(){}\n", symptom="ESP32 ambiguous rail resistor")
    assert client.post(f"/api/projects/{pid_amb}/evidence", json={"netlist_json": nl_ambig}).status_code == 200
    rep_amb = client.post(f"/api/projects/{pid_amb}/analyze").json()
    assert next(f for f in rep_amb["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")["status"] == "FAIL"

    # M1: Re-uploading 5th BOM with the SAME filename MUST stay unparsed (cannot bypass MAX_BOM_FILES!)
    pid_5th = _new_project(client)
    for idx in range(1, 5):
        assert client.post(
            f"/api/projects/{pid_5th}/evidence",
            files={"bom_file": (f"bom_{idx}.csv", f"Designator,Value\nR{idx},47k\n".encode("utf-8"), "text/csv")},
        ).json()["hardware_file_statuses"][0]["parse_status"] == "parsed"
    r5a = client.post(
        f"/api/projects/{pid_5th}/evidence",
        files={"bom_file": ("bom_5.csv", b"Designator,Value\nR_PU_SDA,10k\n", "text/csv")},
    )
    r5b = client.post(
        f"/api/projects/{pid_5th}/evidence",
        files={"bom_file": ("bom_5.csv", b"Designator,Value\nR_PU_SDA,10k\n", "text/csv")},
    )
    assert r5a.json()["hardware_file_statuses"][0]["parse_status"] == "unparsed"
    assert r5b.json()["hardware_file_statuses"][0]["parse_status"] == "unparsed"

    # M4: net_voltages["5V"] = 10**400 MUST NOT raise OverflowError / HTTP 500!
    pid_ovf = _new_project(client, code="void setup(){}\n", symptom="overflow net_voltages")
    r_ev_ovf = client.post(
        f"/api/projects/{pid_ovf}/evidence",
        json={
            "netlist_json": {
                "components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}],
                "nets": {"5V": ["U1.GPIO18"]},
                "net_voltages": {"5V": 10**400},
            }
        },
    )
    assert r_ev_ovf.status_code == 200
    assert client.post(f"/api/projects/{pid_ovf}/analyze").status_code == 200

    # M6: Same-line two helpers -> WARN; overloaded same-name helpers -> WARN; loop() wrap-around (ADC2 then WiFi.begin) -> FAIL!
    pid_sline = _new_project(
        client,
        code="void a(){ WiFi.begin(s, p); } void b(){ analogRead(14); }\nvoid setup(){}\nvoid loop(){}\n",
        symptom="ESP32 same-line helpers",
        board_type="ESP32-WROOM-32",
    )
    assert next(f for f in client.post(f"/api/projects/{pid_sline}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    pid_ovl = _new_project(
        client,
        code="void helper(int x){ WiFi.begin(s, p); }\nvoid helper(float y){ analogRead(14); }\nvoid setup(){}\nvoid loop(){}\n",
        symptom="ESP32 overloaded helpers",
        board_type="ESP32-WROOM-32",
    )
    assert next(f for f in client.post(f"/api/projects/{pid_ovl}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    pid_wrap = _new_project(
        client,
        code="void setup(){}\nvoid loop(){ int v = analogRead(14); WiFi.begin(s, p); }\n",
        symptom="ESP32 loop wrap-around",
        board_type="ESP32-WROOM-32",
    )
    assert next(f for f in client.post(f"/api/projects/{pid_wrap}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    # m2: Exact net_voltages={"SIG": 5.0} MUST flag "SIG" as fail while keeping case-distinct "sig" neutral!
    pid_case = _new_project(client, code="void setup(){}\n", symptom="case-distinct net_voltages")
    assert client.post(
        f"/api/projects/{pid_case}/evidence",
        json={
            "netlist_json": {
                "components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}],
                "nets": {"SIG": ["U1.GPIO18"], "sig": ["U1.GPIO19"], "3V3": ["U1.3V3"], "GND": ["U1.GND"]},
                "net_voltages": {"SIG": 5.0},
            }
        },
    ).status_code == 200
    rep_case = client.post(f"/api/projects/{pid_case}/analyze").json()
    cg_case = {n["name"]: n["status"] for n in rep_case["circuit_graph"]["nets"]}
    assert cg_case["SIG"] == "fail" and cg_case["sig"] == "neutral"


def test_codex_round3_regressions_c3_disguised_software_c2_boundary_pinless_m6_namespace_multiline_and_m8_urls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover every Codex Round 3 finding: C3 reversed-order/disguised-software actions across all 4 domains,
    C2 3V3/5V boundary same-pin conflict & bare pinless R_RAIL, M6 namespace/Class::method/multiline/conditional stops,
    and M8 exact versioned HTTPS URLs shared across RAG and evidence ledger."""
    client = _client()

    # C3: "Review firmware settings first, then power off.", summary reading GPIO then unplugging USB,
    #     and multimeter measurement disguised as domain="software" MUST ALL fall back across all 4 domains!
    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    bad_variants = [
        (
            "ESP32 3.6 V over-voltage detected: power off and isolate immediately.",
            "Review firmware settings first, then power off.",
        ),
        (
            "ESP32 3.6 V over-voltage: read GPIO level first, then unplug USB to disconnect power.",
            "After powering off and isolating, update the I2C address constant.",
        ),
        (
            "ESP32 > 3.6 V 過壓風險，請先斷電隔離。",
            "斷電隔離後以萬用表量測 GPIO 腳位電壓。",
        ),
    ]
    nl_direct_5v = {
        "vcc_v": 3.3,
        "components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}],
        "nets": {"5V": ["U1.GPIO18"], "3V3": ["U1.3V3"], "GND": ["U1.GND"]},
    }
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "openai")
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "fake-key")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")
    for summary_txt, action_txt in bad_variants:
        cand = _valid_candidate()
        cand["diagnosis_summary"] = summary_txt
        cand["recommended_actions"] = [
            {"priority": 1, "domain": "software", "action": action_txt, "rationale": "Safety check.", "evidence_ids": ["E01"]}
        ]
        env_bytes = json.dumps({"choices": [{"message": {"content": json.dumps(cand, ensure_ascii=False)}}]}).encode("utf-8")
        monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5, b=env_bytes: _FakeResp(b))
        for exp_domain, code_txt, symp in (
            ("i2c", I2C_FAULT_CODE, "BME280 not responding"),
            ("can", "void setup(){ twai_timing_config_t t = TWAI_TIMING_CONFIG_500KBITS(); }\n", "CAN bus-off"),
            ("mosfet", "void setup(){ pinMode(25, OUTPUT); }\n// IRF540N\n", "MOSFET IRF540N hot"),
            ("generic", "void setup(){}\n", "Generic board"),
        ):
            pid_d = _new_project(client, code=code_txt, symptom=symp)
            assert client.post(f"/api/projects/{pid_d}/evidence", json={"netlist_json": nl_direct_5v}).status_code == 200
            rep_d = client.post(f"/api/projects/{pid_d}/analyze").json()
            dbg_d = client.get(f"/api/projects/{pid_d}/pipeline-debug").json()
            assert rep_d["domain"] == exp_domain
            assert dbg_d["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"
            assert "安全停機" in rep_d["recommended_actions"][0]["action"]
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "false")

    # C2a: GPIO18 pulled to 3V3 while R_RAIL.1 has same-pin conflict across BOTH 3V3 and 5V -> FAIL!
    nl_boundary_conflict = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "R_TOP", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_RAIL", "part": "1k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "GPIO_NET": ["U1.GPIO18", "R_TOP.2"],
            "3V3": ["U1.3V3", "R_TOP.1", "R_RAIL.1"],
            "5V": ["R_RAIL.1"],
            "GND": ["U1.GND", "R_RAIL.2"],
        },
    }
    pid_bc = _new_project(client, code="void setup(){}\n", symptom="boundary conflict")
    assert client.post(f"/api/projects/{pid_bc}/evidence", json={"netlist_json": nl_boundary_conflict}).status_code == 200
    rep_bc = client.post(f"/api/projects/{pid_bc}/analyze").json()
    assert next(f for f in rep_bc["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")["status"] == "FAIL"

    # C2b: Bare pinless "R_RAIL" on 5V alongside named R_RAIL.1/R_RAIL.2 on GPIO/GND -> FAIL (not 2.50 V WARN!)
    nl_pinless_rail = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "R_TOP", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_BOT", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_RAIL", "part": "1k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "5V": ["R_TOP.1", "R_RAIL"],
            "GPIO_NET": ["U1.GPIO18", "R_TOP.2", "R_BOT.1", "R_RAIL.1"],
            "GND": ["U1.GND", "R_BOT.2", "R_RAIL.2"],
        },
    }
    pid_pl = _new_project(client, code="void setup(){}\n", symptom="pinless rail resistor")
    assert client.post(f"/api/projects/{pid_pl}/evidence", json={"netlist_json": nl_pinless_rail}).status_code == 200
    rep_pl = client.post(f"/api/projects/{pid_pl}/analyze").json()
    assert next(f for f in rep_pl["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")["status"] == "FAIL"

    # M6: namespace function & Board::check() -> FAIL; multiline WiFi.disconnect(\n true\n) -> WARN;
    #     WiFi.disconnect(true && false) -> FAIL; conditional `if (false) WiFi.mode(WIFI_OFF)` in loop() -> FAIL!
    code_ns = "namespace Net { void run() { WiFi.begin(s, p); analogRead(14); } }\n"
    pid_ns = _new_project(client, code=code_ns, symptom="ESP32 ns", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_ns}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    code_cls = "void Board::check() { WiFi.begin(s, p); analogRead(14); }\n"
    pid_cls = _new_project(client, code=code_cls, symptom="ESP32 method", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_cls}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    code_ml_stop = "void setup() { WiFi.begin(s, p); WiFi.disconnect(\n  true\n); analogRead(14); }\nvoid loop() {}\n"
    pid_ml = _new_project(client, code=code_ml_stop, symptom="ESP32 multiline stop", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_ml}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    code_expr = "void setup() { WiFi.begin(s, p); WiFi.disconnect(true && false); analogRead(14); }\nvoid loop() {}\n"
    pid_ex = _new_project(client, code=code_expr, symptom="ESP32 expr disconnect", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_ex}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    code_cond_stop = "void setup() {}\nvoid loop() { int v = analogRead(14); WiFi.begin(s, p); if (false) WiFi.mode(WIFI_OFF); }\n"
    pid_cs = _new_project(client, code=code_cond_stop, symptom="ESP32 cond stop", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_cs}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    # M8: Full versioned HTTPS URLs for ADC v4.4 & UART v5.3 shared identically in BOTH RAG hits and evidence ledger!
    pid_urls = _new_project(
        client,
        code="void setup(){ Serial.begin(-1); WiFi.begin(s, p); analogRead(14); }\n",
        symptom="ESP32 adc2 and uart urls",
        board_type="ESP32-WROOM-32",
    )
    rep_u = client.post(f"/api/projects/{pid_urls}/analyze").json()
    dbg_u = client.get(f"/api/projects/{pid_urls}/pipeline-debug").json()
    adc_url = "https://docs.espressif.com/projects/esp-idf/en/v4.4/esp32/api-reference/peripherals/adc.html#adc-limitations"
    uart_url = "https://docs.espressif.com/projects/esp-idf/en/v5.3/esp32/api-reference/peripherals/uart.html"
    ev_locs = {e["location"] for e in rep_u["evidence_items"]}
    rag_names = {c["doc_name"] for c in dbg_u["rag_hits"]}
    assert adc_url in ev_locs and adc_url in rag_names
    assert uart_url in ev_locs and uart_url in rag_names


def test_codex_round4_regressions_c3_deterministic_lock_c2_boundary_pinless_m6_else_netlist_replace_and_layer2_parity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover every Codex Round 4 finding:
    1. C3: Active >3.6V FAIL blocks ALL LLM text overrides across all 4 domains (including 'Leave the 5 V supply on'
       and 'After the board is powered off, connect the 5 V supply') and serves deterministic stop-power summary & actions.
    2. C2: Bare pinless 'R_RAIL' on 5V alongside R_RAIL.1 on 3V3 and R_RAIL.2 on GND -> FAIL + q_esp32_overvoltage.
    3. M6: Standalone `else` recognized as conditional (unreachable `else { WiFi.mode(WIFI_OFF); }` keeps FAIL;
       ADC2 read only inside `else { analogRead(14); }` stays WARN).
    4. Netlist upload replacement: Uploading valid `new-board.json` after safe `old-board.json` makes `new-board.json`
       active (preserving BOMs and non-downgrade invalid-upload protections).
    5. Layer 2 parity: Valid `qa_answers` only aligns `/evidence` and `/analyze` to Layer 2 (Medium) across
       `generic`, `can`, `mosfet`, and `i2c` while preserving domain-specific topology requirements."""
    client = _client()

    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    # 1. C3: Adversarial natural-language replies across all 4 domains -> deterministic stop-power lock!
    nl_direct_5v = {
        "vcc_v": 3.3,
        "components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}],
        "nets": {"5V": ["U1.GPIO18"], "3V3": ["U1.3V3"], "GND": ["U1.GND"]},
    }
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "openai")
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "fake-key")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")
    for summary_txt, action_txt in (
        (
            "ESP32 3.6 V over-voltage: Disconnect the debugger. Leave the 5 V supply on.",
            "After the board is powered off, update firmware config.",
        ),
        (
            "ESP32 3.6 V over-voltage detected. Power off immediately.",
            "After the board is powered off, connect the 5 V supply.",
        ),
    ):
        cand = _valid_candidate()
        cand["diagnosis_summary"] = summary_txt
        cand["recommended_actions"] = [
            {"priority": 1, "domain": "software", "action": action_txt, "rationale": "Test.", "evidence_ids": ["E01"]}
        ]
        env_bytes = json.dumps({"choices": [{"message": {"content": json.dumps(cand, ensure_ascii=False)}}]}).encode("utf-8")
        monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5, b=env_bytes: _FakeResp(b))
        for exp_domain, code_txt, symp in (
            ("i2c", I2C_FAULT_CODE, "BME280 not responding"),
            ("can", "void setup(){ twai_timing_config_t t = TWAI_TIMING_CONFIG_500KBITS(); }\n", "CAN bus-off"),
            ("mosfet", "void setup(){ pinMode(25, OUTPUT); }\n// IRF540N\n", "MOSFET IRF540N hot"),
            ("generic", "void setup(){}\n", "Generic board"),
        ):
            pid = _new_project(client, code=code_txt, symptom=symp)
            assert client.post(f"/api/projects/{pid}/evidence", json={"netlist_json": nl_direct_5v}).status_code == 200
            rep = client.post(f"/api/projects/{pid}/analyze").json()
            dbg = client.get(f"/api/projects/{pid}/pipeline-debug").json()
            assert rep["domain"] == exp_domain
            assert dbg["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"
            assert "安全停機" in rep["diagnosis_summary"]
            assert "Leave the 5 V" not in rep["diagnosis_summary"]
            assert "安全停機" in rep["recommended_actions"][0]["action"]
            assert all("connect the 5 V" not in a["action"] for a in rep["recommended_actions"])
            assert any(fq["id"] == "q_esp32_overvoltage" for fq in rep["follow_up_questions"])
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "false")

    # 2. C2: Bare pinless "R_RAIL" on 5V alongside R_RAIL.1 on 3V3 and R_RAIL.2 on GND -> FAIL!
    nl_boundary_pinless = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "R_TOP", "part": "10k", "type": "resistor", "populated": True},
            {"ref": "R_RAIL", "part": "1k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "GPIO_NET": ["U1.GPIO18", "R_TOP.2"],
            "3V3": ["U1.3V3", "R_TOP.1", "R_RAIL.1"],
            "5V": ["R_RAIL"],
            "GND": ["U1.GND", "R_RAIL.2"],
        },
    }
    pid_bp = _new_project(client, code="void setup(){}\n", symptom="boundary pinless R_RAIL")
    assert client.post(f"/api/projects/{pid_bp}/evidence", json={"netlist_json": nl_boundary_pinless}).status_code == 200
    rep_bp = client.post(f"/api/projects/{pid_bp}/analyze").json()
    assert next(f for f in rep_bp["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")["status"] == "FAIL"
    assert any(fq["id"] == "q_esp32_overvoltage" for fq in rep_bp["follow_up_questions"])

    # 3. M6: Standalone `else` recognized as conditional branch
    code_else_stop = (
        "void setup() { WiFi.begin(s, p); }\n"
        "void loop() { if (true) { delay(1); } else { WiFi.mode(WIFI_OFF); } analogRead(14); }\n"
    )
    pid_es = _new_project(client, code=code_else_stop, symptom="ESP32 else stop", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_es}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    code_else_adc = (
        "void setup() { WiFi.begin(s, p); }\n"
        "void loop() { if (true) { delay(1); } else { analogRead(14); } }\n"
    )
    pid_ea = _new_project(client, code=code_else_adc, symptom="ESP32 else adc", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_ea}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # 4. Netlist upload regression: different-filename `new-board.json` supersedes `old-board.json` while preserving BOM & invalid-upload guard
    safe_nl = {
        "vcc_v": 3.3,
        "components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}],
        "nets": {"3V3": ["U1.3V3"], "GND": ["U1.GND"]},
    }
    pid_nl = _new_project(client, code="void setup(){}\n", symptom="board swap")
    assert client.post(
        f"/api/projects/{pid_nl}/evidence",
        json={
            "hardware_files": [
                {"name": "old-board.json", "kind": "netlist", "content": json.dumps(safe_nl)},
                {"name": "bom.csv", "kind": "bom", "content": "Designator,Comment\nU1,ESP32-WROOM-32\n"},
            ]
        },
    ).status_code == 200
    assert client.post(
        f"/api/projects/{pid_nl}/evidence",
        json={"hardware_files": [{"name": "new-board.json", "kind": "netlist", "content": json.dumps(nl_direct_5v)}]},
    ).status_code == 200
    rep_nl = client.post(f"/api/projects/{pid_nl}/analyze").json()
    assert next(f for f in rep_nl["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")["status"] == "FAIL"
    # Subsequent unsupported .epro upload MUST NOT clear active new-board.json!
    assert client.post(
        f"/api/projects/{pid_nl}/evidence",
        json={"hardware_files": [{"name": "draft.epro", "kind": "netlist", "content": "raw"}]},
    ).status_code == 200
    rep_nl2 = client.post(f"/api/projects/{pid_nl}/analyze").json()
    assert next(f for f in rep_nl2["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")["status"] == "FAIL"

    # 5. Layer 2 parity across generic, can, mosfet, i2c when submitting valid qa_answers only
    for exp_domain, code_txt, symp, exp_rule in (
        ("generic", "void setup(){}\n", "Generic qa", "generic_intake_check"),
        ("can", "void setup(){ twai_timing_config_t t = TWAI_TIMING_CONFIG_500KBITS(); }\n", "CAN qa", "can_termination_topology"),
        ("mosfet", "void setup(){ pinMode(25, OUTPUT); }\n", "MOSFET qa", "mosfet_vgs_condition"),
        ("i2c", I2C_FAULT_CODE, "BME280 qa", "i2c_address_check"),
    ):
        pid_q = _new_project(client, code=code_txt, symptom=symp)
        ev_r = client.post(f"/api/projects/{pid_q}/evidence", json={"qa_answers": {"rail_check": "3.3V verified"}})
        assert ev_r.status_code == 200
        assert ev_r.json()["current_layer"] == 2
        rep_q = client.post(f"/api/projects/{pid_q}/analyze").json()
        assert rep_q["domain"] == exp_domain
        assert rep_q["current_layer"] == 2
        assert rep_q["evidence_strength"] == "Medium"
        assert next(f for f in rep_q["deterministic_findings"] if f["rule"] == exp_rule)["status"] == "PENDING"


def test_codex_round5_regressions_schematic_kind_empty_nl_deep_rail_chain_do_while_and_l2_attribution() -> None:
    """Cover every Codex Round 5 finding:
    1. Critical #1: kind='schematic' .json replaced cleanly by kind='netlist' .json (and vice versa);
       stored two-netlist list picks newest (not double-reversed); empty `netlist_json={}` does NOT clear prior valid netlist.
    2. Critical #2: 1,050 chained explicit-voltage nets with ambiguous resistors evaluate iteratively (HTTP 200 FAIL, no RecursionError).
    3. Major #3: `do { ... } while (false);` preserves unconditional first execution order while still tracking inner conditionals.
    4. Major #4: CAN with non-CAN netlist has honest `circuit` attribution (no false `user_qa`);
       I2C BOM-only summary never claims topology cross-check; direct `solve_i2c_zone_a` with default `has_layer2=None` emits `i2c_rc_estimate`."""
    from analyzers.circuit_analyzer import analyze_circuit, extract_parsed_netlist, normalize_hardware_files
    from analyzers.code_analyzer import analyze_firmware
    from context.schemas import FirmwareFileInput
    from engineering.i2c_solver import solve_i2c_zone_a

    client = _client()
    safe_nl = {
        "vcc_v": 3.3,
        "components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}],
        "nets": {"3V3": ["U1.3V3"], "GND": ["U1.GND"]},
    }
    ov_nl = {
        "vcc_v": 3.3,
        "components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}],
        "nets": {"5V": ["U1.GPIO18"], "3V3": ["U1.3V3"], "GND": ["U1.GND"]},
    }

    # 1a. kind="schematic" old-board.json replaced by kind="netlist" new-board.json (and vice versa)
    pid_s1 = _new_project(client, code="void setup(){}\n", symptom="schematic swap")
    assert client.post(
        f"/api/projects/{pid_s1}/evidence",
        json={"hardware_files": [{"name": "old-board.json", "kind": "schematic", "content": json.dumps(safe_nl)}]},
    ).status_code == 200
    assert client.post(
        f"/api/projects/{pid_s1}/evidence",
        json={"hardware_files": [{"name": "new-board.json", "kind": "netlist", "content": json.dumps(ov_nl)}]},
    ).status_code == 200
    rep_s1 = client.post(f"/api/projects/{pid_s1}/analyze").json()
    assert next(f for f in rep_s1["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")["status"] == "FAIL"

    # 1b. Two stored parsed netlists -> normalize + extract MUST select the newest (never double-reverse!)
    stored_two = normalize_hardware_files(
        [
            {"name": "old.json", "kind": "netlist", "parse_status": "parsed", "content": json.dumps(safe_nl)},
            {"name": "new.json", "kind": "schematic", "parse_status": "parsed", "content": json.dumps(ov_nl)},
        ]
    )
    picked_nl, picked_name, _ = extract_parsed_netlist(stored_two, None)
    assert picked_name == "new.json" and picked_nl is not None and "5V" in picked_nl["nets"]

    # 1c. Submitting empty `netlist_json={}` MUST NOT wipe prior valid over-voltage `netlist_json`!
    pid_empty = _new_project(client, code="void setup(){}\n", symptom="empty netlist preserve")
    assert client.post(f"/api/projects/{pid_empty}/evidence", json={"netlist_json": ov_nl}).status_code == 200
    ev_empty = client.post(f"/api/projects/{pid_empty}/evidence", json={"netlist_json": {}})
    assert ev_empty.status_code == 200
    rep_empty = client.post(f"/api/projects/{pid_empty}/analyze").json()
    assert next(f for f in rep_empty["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")["status"] == "FAIL"

    # 2. C2 iterative walk over 1,050 chained explicit-voltage nets -> HTTP 200 FAIL (zero RecursionError!)
    deep_comps: list[dict[str, object]] = [
        {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
        {"ref": "R_TOP", "part": "10k", "type": "resistor", "populated": True},
    ]
    deep_nets: dict[str, list[str]] = {
        "GPIO_NET": ["U1.GPIO18", "R_TOP.2"],
        "3V3": ["U1.3V3", "R_TOP.1"],
        "GND": ["U1.GND"],
    }
    prev_rail = "3V3"
    for idx in range(1, 1051):
        rref = f"R_CH{idx}"
        cur_rail = "5V" if idx == 1050 else f"VRAIL_{idx}_3V0"
        deep_comps.append({"ref": rref, "part": "1k", "type": "resistor", "populated": True})
        deep_nets[prev_rail].append(f"{rref}.1")
        deep_nets["GND"].append(f"{rref}.2")
        deep_nets.setdefault(cur_rail, []).append(rref)  # bare pinless bridge to next fixed rail
        prev_rail = cur_rail
    pid_deep = _new_project(client, code="void setup(){}\n", symptom="deep chain")
    assert client.post(f"/api/projects/{pid_deep}/evidence", json={"netlist_json": {"vcc_v": 3.3, "components": deep_comps, "nets": deep_nets}}).status_code == 200
    rep_deep_resp = client.post(f"/api/projects/{pid_deep}/analyze")
    assert rep_deep_resp.status_code == 200
    assert next(f for f in rep_deep_resp.json()["deterministic_findings"] if f["rule"] == "esp32_gpio_overvoltage_check")["status"] == "FAIL"

    # 3. M6 `do { ... } while (false);` first execution is unconditional; nested `if` remains conditional
    code_do_stop = (
        "void setup() { WiFi.begin(s, p); }\n"
        "void loop() { do { WiFi.mode(WIFI_OFF); } while (false); analogRead(14); }\n"
    )
    pid_ds = _new_project(client, code=code_do_stop, symptom="do while stop", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_ds}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    code_do_adc = (
        "void setup() { WiFi.begin(s, p); }\n"
        "void loop() { do { analogRead(14); } while (false); }\n"
    )
    pid_da = _new_project(client, code=code_do_adc, symptom="do while adc", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_da}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    code_do_cond_stop = (
        "void setup() { WiFi.begin(s, p); }\n"
        "void loop() { do { if (flag) { WiFi.mode(WIFI_OFF); } } while (false); analogRead(14); }\n"
    )
    pid_dcs = _new_project(client, code=code_do_cond_stop, symptom="do while cond stop", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_dcs}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    code_do_dead_stop = (
        "void setup() { WiFi.begin(s, p); }\n"
        "void loop() { do { if (false) { WiFi.mode(WIFI_OFF); } } while (false); analogRead(14); }\n"
    )
    pid_dds = _new_project(client, code=code_do_dead_stop, symptom="do while dead stop", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_dds}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    code_do_cond_stop_restart = (
        "void setup() { WiFi.begin(s, p); }\n"
        "void loop() { do { if (flag) { WiFi.mode(WIFI_OFF); WiFi.begin(s, p); } } while (false); analogRead(14); }\n"
    )
    pid_dcsr = _new_project(client, code=code_do_cond_stop_restart, symptom="do while cond stop restart", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_dcsr}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    # 4a. CAN with non-CAN netlist -> Layer 2 with `circuit` attribution and ZERO false `user_qa` items
    pid_can_nl = _new_project(
        client,
        code="void setup(){ twai_timing_config_t t = TWAI_TIMING_CONFIG_500KBITS(); }\n",
        symptom="CAN with unrelated netlist",
    )
    assert client.post(f"/api/projects/{pid_can_nl}/evidence", json={"netlist_json": safe_nl}).status_code == 200
    rep_can_nl = client.post(f"/api/projects/{pid_can_nl}/analyze").json()
    assert rep_can_nl["domain"] == "can" and rep_can_nl["current_layer"] == 2
    assert all(e["source_type"] != "user_qa" for e in rep_can_nl["evidence_items"])

    # 4b. I2C BOM-only summary MUST NOT claim hardware topology cross-check
    pid_bom_i2c = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 BOM only")
    assert client.post(
        f"/api/projects/{pid_bom_i2c}/evidence",
        json={"hardware_files": [{"name": "bom.csv", "kind": "bom", "content": "Designator,Comment\nR1,4.7k\n"}]},
    ).status_code == 200
    rep_bom_i2c = client.post(f"/api/projects/{pid_bom_i2c}/analyze").json()
    assert rep_bom_i2c["current_layer"] == 2
    assert "硬體拓撲交叉比對" not in rep_bom_i2c["diagnosis_summary"]

    # 4c. Direct solve_i2c_zone_a with default has_layer2=None emits i2c_rc_estimate on valid I2C netlist!
    fw_i = analyze_firmware([FirmwareFileInput(name="main.cpp", content=I2C_FAULT_CODE)], symptom="BME280")
    cir_i = analyze_circuit(hardware_files=[], netlist_json=I2C_FAULT_NETLIST, qa_answers={})
    direct_res = solve_i2c_zone_a(
        code_info=fw_i,
        circuit_info=cir_i,
        waveform_info={"has_waveform": False},
        manual_measurements=[],
        qa_answers={},
    )
    assert direct_res["current_layer"] == 2
    assert any(f.rule == "i2c_rc_estimate" for f in direct_res["deterministic_findings"])


def test_codex_round6_regressions_do_while_break_continue_tail_cond_manual_meas_and_default_i2c_addr() -> None:
    """Cover both remaining Codex Round 6 Majors:
    1. Major #3: `do { break/continue; WiFi.mode(WIFI_OFF); } while (false); analogRead(14);` -> FAIL;
       `do {} while (analogRead(14) > 0);` -> FAIL; `do { break; } while (analogRead(14) > 0);` -> WARN.
    2. Major #4: Manual-measurement-only records `source_type='manual_measurement'` (NOT `user_qa`) across all 5 solvers;
       empty `manual_measurements: [{}]` stays Layer 1 (Low); `default_i2c_addr='0x76'` without SDO wiring never claims `U2.SDO=GND`."""
    client = _client()

    # 1. Major #3: do...while reachability
    for code_src, exp_status in (
        ("void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { break; WiFi.mode(WIFI_OFF); } while (false); analogRead(14); }\n", "FAIL"),
        ("void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { continue; WiFi.mode(WIFI_OFF); } while (false); analogRead(14); }\n", "FAIL"),
        ("void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do {} while (analogRead(14) > 0); }\n", "FAIL"),
        ("void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { continue; } while (analogRead(14) > 0); }\n", "FAIL"),
        ("void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { break; } while (analogRead(14) > 0); }\n", "WARN"),
    ):
        pid_dw = _new_project(client, code=code_src, symptom="do while reachability", board_type="ESP32-WROOM-32")
        rep_dw = client.post(f"/api/projects/{pid_dw}/analyze").json()
        assert next(f for f in rep_dw["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == exp_status

    # 2a. Manual-measurement-only -> Layer 2 with `manual_measurement` attribution (zero `user_qa`) across all 5 solvers!
    for code_txt, symp in (
        ("void setup(){}\n", "generic mm"),
        ("void setup(){ twai_timing_config_t t = TWAI_TIMING_CONFIG_500KBITS(); }\n", "can mm"),
        ("void setup(){ pinMode(25, OUTPUT); }\n", "mosfet mm"),
        ("#define LED_PIN 34\nvoid setup(){ pinMode(LED_PIN, OUTPUT); }\n", "pinmap mm"),
        (I2C_FAULT_CODE, "i2c mm"),
    ):
        pid_mm = _new_project(client, code=code_txt, symptom=symp)
        ev_mm = client.post(
            f"/api/projects/{pid_mm}/evidence",
            json={"manual_measurements": [{"node": "CANH-CANL", "metric": "resistance", "value": "93", "unit": "Ω"}]},
        )
        assert ev_mm.status_code == 200 and ev_mm.json()["current_layer"] == 2
        rep_mm = client.post(f"/api/projects/{pid_mm}/analyze").json()
        assert rep_mm["current_layer"] == 2 and rep_mm["evidence_strength"] == "Medium"
        assert any(e["source_type"] == "manual_measurement" for e in rep_mm["evidence_items"])
        assert all(e["source_type"] != "user_qa" for e in rep_mm["evidence_items"])

    # 2b. Empty `manual_measurements: [{}]` stays Layer 1 (Low) in both /evidence and /analyze!
    pid_emm = _new_project(client, code="void setup(){}\n", symptom="empty mm")
    ev_emm = client.post(f"/api/projects/{pid_emm}/evidence", json={"manual_measurements": [{}]})
    assert ev_emm.status_code == 200 and ev_emm.json()["current_layer"] == 1
    rep_emm = client.post(f"/api/projects/{pid_emm}/analyze").json()
    assert rep_emm["current_layer"] == 1 and rep_emm["evidence_strength"] == "Low"

    # 2c. `default_i2c_addr="0x76"` without explicit SDO wiring MUST NOT claim `U2.SDO=GND` while preserving `q_sdo_pullup`!
    nl_default_only = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "default_i2c_addr": "0x76"},
            {"ref": "R1", "part": "4.7k", "type": "resistor", "populated": True},
            {"ref": "R2", "part": "4.7k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD", "R1.1", "R2.1"],
            "GND": ["U1.GND", "U2.GND"],
            "SDA": ["U1.GPIO21", "U2.SDA", "R1.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R2.2"],
        },
    }
    pid_def = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 default addr no SDO")
    assert client.post(f"/api/projects/{pid_def}/evidence", json={"netlist_json": nl_default_only}).status_code == 200
    rep_def = client.post(f"/api/projects/{pid_def}/analyze").json()
    assert any(fq["id"] == "q_sdo_pullup" for fq in rep_def["follow_up_questions"])
    assert all("U2.SDO=GND" not in e["summary"] for e in rep_def["evidence_items"])


def test_codex_round7_regressions_do_while_return_goto_and_i2c_dual_manual_qa() -> None:
    """Cover both Codex Round 7 items:
    1. `do { return; } while (false); analogRead(14);` -> WARN; `do { goto after; } while (false); analogRead(14); after: ;` -> WARN;
       `do { goto tail; tail: ; } while (analogRead(14) > 0);` -> FAIL.
    2. I2C receiving BOTH manual_measurements and qa_answers records separate `manual_measurement / lab_measurement` and `user_qa / user_report` items."""
    client = _client()

    for code_src, exp_status in (
        ("void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { return; } while (false); analogRead(14); }\n", "WARN"),
        ("void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { goto after; } while (false); analogRead(14); after: ; }\n", "WARN"),
        ("void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { goto tail; tail: ; } while (analogRead(14) > 0); }\n", "FAIL"),
        ("void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { goto skip; WiFi.mode(WIFI_OFF); skip: ; } while (false); analogRead(14); }\n", "FAIL"),
    ):
        pid_g = _new_project(client, code=code_src, symptom="do while return/goto", board_type="ESP32-WROOM-32")
        rep_g = client.post(f"/api/projects/{pid_g}/analyze").json()
        assert next(f for f in rep_g["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == exp_status

    pid_dual = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 dual manual+qa")
    ev_dual = client.post(
        f"/api/projects/{pid_dual}/evidence",
        json={
            "qa_answers": {"sdo": "vdd"},
            "manual_measurements": [{"node": "SDA", "metric": "voltage", "value": "2.91", "unit": "V"}],
        },
    )
    assert ev_dual.status_code == 200 and ev_dual.json()["current_layer"] == 2
    rep_dual = client.post(f"/api/projects/{pid_dual}/analyze").json()
    assert rep_dual["domain"] == "i2c" and rep_dual["current_layer"] == 2
    assert any(e["source_type"] == "manual_measurement" and e["source_tier"] == "lab_measurement" for e in rep_dual["evidence_items"])
    assert any(e["source_type"] == "user_qa" and e["source_tier"] == "user_report" for e in rep_dual["evidence_items"])


def test_codex_round8_regressions_unreachable_return_goto_and_i2c_mixed_bom_netlist_qa_manual() -> None:
    """Cover both Codex Round 8 items:
    1. Major #3: Unreachable `return` after `break`/`continue` and unreachable second `goto` inside `do...while`
       MUST NOT suppress subsequent unconditional ADC2 conflict (`FAIL`).
    2. Major #4: I2C receiving `manual_measurements + qa_answers + BOM` AND `manual_measurements + qa_answers + partial netlist`
       MUST record independent `circuit / project_source`, `manual_measurement / lab_measurement`, AND `user_qa / user_report` items."""
    client = _client()

    # 1. Major #3: Unreachable control transfers ignored
    for code_src in (
        "void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { break; return; } while (false); analogRead(14); }\n",
        "void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { continue; return; } while (false); analogRead(14); }\n",
        "void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { goto tail; goto tail; tail: ; } while (analogRead(14) > 0); }\n",
    ):
        pid_u = _new_project(client, code=code_src, symptom="unreachable transfer", board_type="ESP32-WROOM-32")
        rep_u = client.post(f"/api/projects/{pid_u}/analyze").json()
        assert next(f for f in rep_u["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    # 2a. I2C: manual_measurements + qa_answers + valid BOM -> all 3 independent provenance records!
    pid_bom = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 manual+qa+bom")
    assert client.post(
        f"/api/projects/{pid_bom}/evidence",
        json={
            "qa_answers": {"sdo": "vdd"},
            "manual_measurements": [{"node": "SDA", "metric": "voltage", "value": "2.91", "unit": "V"}],
            "hardware_files": [{"name": "bom.csv", "kind": "bom", "content": "Designator,Comment\nR1,4.7k\n"}],
        },
    ).status_code == 200
    rep_bom = client.post(f"/api/projects/{pid_bom}/analyze").json()
    assert rep_bom["current_layer"] == 2
    assert any(e["source_type"] == "circuit" and e["source_tier"] == "project_source" for e in rep_bom["evidence_items"])
    assert any(e["source_type"] == "manual_measurement" and e["source_tier"] == "lab_measurement" for e in rep_bom["evidence_items"])
    assert any(e["source_type"] == "user_qa" and e["source_tier"] == "user_report" for e in rep_bom["evidence_items"])

    # 2b. I2C: manual_measurements + qa_answers + partial netlist -> all 3 independent provenance records!
    partial_nl = {
        "vcc_v": 3.3,
        "components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}, {"ref": "U2", "part": "BME280", "type": "sensor"}],
        "nets": {"3V3": ["U1.3V3", "U2.VDD"], "GND": ["U1.GND", "U2.GND"]},
    }
    pid_nl = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 manual+qa+netlist")
    assert client.post(
        f"/api/projects/{pid_nl}/evidence",
        json={
            "qa_answers": {"sdo": "vdd"},
            "manual_measurements": [{"node": "SDA", "metric": "voltage", "value": "2.91", "unit": "V"}],
            "netlist_json": partial_nl,
        },
    ).status_code == 200
    rep_nl = client.post(f"/api/projects/{pid_nl}/analyze").json()
    assert rep_nl["current_layer"] == 2
    assert any(e["source_type"] == "circuit" and e["source_tier"] == "project_source" for e in rep_nl["evidence_items"])
    assert any(e["source_type"] == "manual_measurement" and e["source_tier"] == "lab_measurement" for e in rep_nl["evidence_items"])
    assert any(e["source_type"] == "user_qa" and e["source_tier"] == "user_report" for e in rep_nl["evidence_items"])


def test_codex_round9_regressions_switch_case_order_i2c_qa_sdo_provenance_and_mosfet_circuit_evidence() -> None:
    """Cover all 3 Codex Round 9 items:
    1. Major #3: `switch` inside `do...while` returns WARN for BOTH case orderings (`case 0: break; case 1: return;`
       and `case 1: return; case 0: break;`) while preserving outer dead-block guards.
    2. Major #4a: I2C with QA `q_sdo_pullup: 'SDO=GND'` + manual measurement + BOM or SDO-less partial netlist
       keeps `U2.SDO=GND` strictly inside `user_qa/user_report` (NOT `circuit/project_source`), and BOTH
       `i2c_address_check` and the fix-address action cite the `user_qa` evidence ID.
    3. Major #4b: MOSFET netlist identifying `Q1=IRF540N` creates an independent `circuit/project_source` item,
       does not misattribute `IRF540N` to code, and cites the `circuit` evidence ID in `mosfet_vgs_condition`."""
    client = _client()

    # 1. switch case order independence inside do...while
    for code_src in (
        "void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { switch (mode) { case 0: break; case 1: return; default: break; } } while (analogRead(14) > 0); }\n",
        "void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { switch (mode) { case 1: return; case 0: break; default: break; } } while (analogRead(14) > 0); }\n",
    ):
        pid_sw = _new_project(client, code=code_src, symptom="switch do while", board_type="ESP32-WROOM-32")
        rep_sw = client.post(f"/api/projects/{pid_sw}/analyze").json()
        assert next(f for f in rep_sw["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # Outer dead break before switch still keeps return inside switch unreachable -> FAIL!
    code_dead_sw = (
        "void setup(){ WiFi.begin(s, p); }\n"
        "void loop(){ do { break; switch (mode) { case 0: return; } } while (false); analogRead(14); }\n"
    )
    pid_dsw = _new_project(client, code=code_dead_sw, symptom="dead switch", board_type="ESP32-WROOM-32")
    assert next(f for f in client.post(f"/api/projects/{pid_dsw}/analyze").json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    # 2. I2C QA SDO=GND + manual measurement + BOM / SDO-less partial netlist -> honest provenance & evidence_ids!
    partial_nl = {
        "vcc_v": 3.3,
        "components": [{"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"}, {"ref": "U2", "part": "BME280", "type": "sensor"}],
        "nets": {"3V3": ["U1.3V3", "U2.VDD"], "GND": ["U1.GND", "U2.GND"]},
    }
    for extra_payload in (
        {"hardware_files": [{"name": "bom.csv", "kind": "bom", "content": "Designator,Comment\nR1,4.7k\n"}]},
        {"netlist_json": partial_nl},
    ):
        pid_i2c = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 QA SDO attribution")
        assert client.post(
            f"/api/projects/{pid_i2c}/evidence",
            json={
                "qa_answers": {"q_sdo_pullup": "SDO=GND"},
                "manual_measurements": [{"node": "SDA", "metric": "voltage", "value": "2.91", "unit": "V"}],
                **extra_payload,
            },
        ).status_code == 200
        rep_i2c = client.post(f"/api/projects/{pid_i2c}/analyze").json()
        cir_ev = next(e for e in rep_i2c["evidence_items"] if e["source_type"] == "circuit")
        qa_ev = next(e for e in rep_i2c["evidence_items"] if e["source_type"] == "user_qa")
        assert "U2.SDO=GND" not in cir_ev["summary"]
        assert "SDO=GND" in qa_ev["summary"]
        addr_f = next(f for f in rep_i2c["deterministic_findings"] if f["rule"] == "i2c_address_check")
        assert addr_f["status"] == "MISMATCH"
        assert qa_ev["id"] in addr_f["evidence_ids"]
        assert cir_ev["id"] not in addr_f["evidence_ids"]
        fix_act = next(a for a in rep_i2c["recommended_actions"] if a["domain"] == "software")
        assert qa_ev["id"] in fix_act["evidence_ids"]
        assert cir_ev["id"] not in fix_act["evidence_ids"]

    # 3. MOSFET netlist identifying Q1=IRF540N -> independent circuit/project_source item cited by mosfet_vgs_condition!
    mosfet_nl = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "Q1", "part": "IRF540N", "type": "mosfet"},
        ],
        "nets": {"3V3": ["U1.3V3"], "GND": ["U1.GND", "Q1.S"], "MOS_G": ["U1.GPIO25", "Q1.G"]},
    }
    pid_mos = _new_project(client, code="void setup(){ pinMode(25, OUTPUT); }\n", symptom="MOSFET overheating")
    assert client.post(
        f"/api/projects/{pid_mos}/evidence",
        json={
            "netlist_json": mosfet_nl,
            "qa_answers": {"note": "load dim"},
            "manual_measurements": [{"node": "MOS_D", "metric": "V_DS", "value": "2.1", "unit": "V"}],
        },
    ).status_code == 200
    rep_mos = client.post(f"/api/projects/{pid_mos}/analyze").json()
    assert rep_mos["domain"] == "mosfet" and rep_mos["current_layer"] == 2
    code_ev = next(e for e in rep_mos["evidence_items"] if e["source_type"] == "code")
    cir_ev_m = next(e for e in rep_mos["evidence_items"] if e["source_type"] == "circuit")
    assert "IRF540N" not in code_ev["summary"]
    assert "IRF540N" in cir_ev_m["summary"]
    mos_f = next(f for f in rep_mos["deterministic_findings"] if f["rule"] == "mosfet_vgs_condition")
    assert mos_f["status"] == "FAIL"
    assert cir_ev_m["id"] in mos_f["evidence_ids"]


def test_codex_round10_regressions_braced_switch_case_mixed_rc_sources_qa_addr_only_and_open_conflict() -> None:
    """Cover all 3 Codex Round 10 items:
    1. Major #3: Braced `{ case 1: return; }` / `{ default: return; }` inside `switch` in `do...while` -> WARN;
       `case 0: { break; } return;` makes `return;` unreachable -> FAIL.
    2. Major #4a (mixed RC sources): Netlist 47k + QA 470pF AND QA 47k + Netlist 470pF BOTH cite netlist + QA + datasheet
       in `i2c_rc_estimate` AND in follow-up measurement actions.
    3. Major #4a (QA addr-only & netlist OPEN conflict): QA answering `0x76` alone on SDO-less netlist keeps `q_sdo_pullup`
       and never fabricates `U2.SDO=GND`; QA answering `47k 470pF` when netlist explicitly marks pull-ups unpopulated (OPEN)
       preserves OPEN in circuit summary, flags conflict, blocks `allow_pullup_modification`, and cites BOTH circuit & QA."""
    client = _client()

    # 1. Braced case/default inside switch + unconditional braced `{ break; } return;`
    for code_src, exp_status in (
        ("void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { switch (mode) { case 0: break; { case 1: return; } default: break; } } while (analogRead(14) > 0); }\n", "WARN"),
        ("void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { switch (mode) { case 0: break; { default: return; } } } while (analogRead(14) > 0); }\n", "WARN"),
        ("void setup(){ WiFi.begin(s, p); }\nvoid loop(){ do { switch (mode) { case 0: { break; } return; default: break; } } while (analogRead(14) > 0); }\n", "FAIL"),
    ):
        pid_bs = _new_project(client, code=code_src, symptom="braced switch case", board_type="ESP32-WROOM-32")
        rep_bs = client.post(f"/api/projects/{pid_bs}/analyze").json()
        assert next(f for f in rep_bs["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == exp_status

    # 2a. Netlist 47k + QA 470pF -> i2c_rc_estimate & measurement actions cite BOTH circuit and user_qa!
    nl_47k_only = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor"},
            {"ref": "R1", "part": "47k", "type": "resistor", "populated": True},
            {"ref": "R2", "part": "47k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD", "R1.1", "R2.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
            "SDA": ["U1.GPIO21", "U2.SDA", "R1.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R2.2"],
        },
    }
    pid_rc1 = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 netlist 47k + QA 470pF")
    assert client.post(f"/api/projects/{pid_rc1}/evidence", json={"netlist_json": nl_47k_only, "qa_answers": {"cap": "470pF"}}).status_code == 200
    rep_rc1 = client.post(f"/api/projects/{pid_rc1}/analyze").json()
    cir1 = next(e["id"] for e in rep_rc1["evidence_items"] if e["source_type"] == "circuit")
    qa1 = next(e["id"] for e in rep_rc1["evidence_items"] if e["source_type"] == "user_qa")
    rc_f1 = next(f for f in rep_rc1["deterministic_findings"] if f["rule"] == "i2c_rc_estimate")
    assert cir1 in rc_f1["evidence_ids"] and qa1 in rc_f1["evidence_ids"]
    meas_acts1 = [a for a in rep_rc1["recommended_actions"] if a["domain"] == "measurement"]
    assert meas_acts1 and all(qa1 in a["evidence_ids"] for a in meas_acts1)

    # 2b. Netlist 470pF + QA 47k -> i2c_rc_estimate & measurement actions cite BOTH circuit and user_qa!
    nl_470pf_only = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor"},
            {"ref": "C_BUS", "part": "470pF", "type": "capacitor", "populated": True},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO", "C_BUS.2"],
            "SDA": ["U1.GPIO21", "U2.SDA", "C_BUS.1"],
            "SCL": ["U1.GPIO22", "U2.SCL"],
        },
    }
    pid_rc2 = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 netlist 470pF + QA 47k")
    assert client.post(f"/api/projects/{pid_rc2}/evidence", json={"netlist_json": nl_470pf_only, "qa_answers": {"pu": "47k"}}).status_code == 200
    rep_rc2 = client.post(f"/api/projects/{pid_rc2}/analyze").json()
    cir2 = next(e["id"] for e in rep_rc2["evidence_items"] if e["source_type"] == "circuit")
    qa2 = next(e["id"] for e in rep_rc2["evidence_items"] if e["source_type"] == "user_qa")
    rc_f2 = next(f for f in rep_rc2["deterministic_findings"] if f["rule"] == "i2c_rc_estimate")
    assert cir2 in rc_f2["evidence_ids"] and qa2 in rc_f2["evidence_ids"]
    meas_acts2 = [a for a in rep_rc2["recommended_actions"] if a["domain"] == "measurement"]
    assert meas_acts2 and all(qa2 in a["evidence_ids"] for a in meas_acts2)

    # 3a. QA answering only `0x76` on SDO-less netlist keeps `q_sdo_pullup` and never fabricates `U2.SDO=GND`!
    nl_no_sdo = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor"},
            {"ref": "R1", "part": "4.7k", "type": "resistor", "populated": True},
            {"ref": "R2", "part": "4.7k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD", "R1.1", "R2.1"],
            "GND": ["U1.GND", "U2.GND"],
            "SDA": ["U1.GPIO21", "U2.SDA", "R1.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R2.2"],
        },
    }
    pid_addr = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 QA 0x76 only")
    assert client.post(f"/api/projects/{pid_addr}/evidence", json={"netlist_json": nl_no_sdo, "qa_answers": {"addr": "0x76"}}).status_code == 200
    rep_addr = client.post(f"/api/projects/{pid_addr}/analyze").json()
    assert any(fq["id"] == "q_sdo_pullup" for fq in rep_addr["follow_up_questions"])
    assert all("U2.SDO=GND" not in e["summary"] for e in rep_addr["evidence_items"])

    # 3b. Netlist explicitly unpopulated (OPEN) + QA `47k 470pF` -> preserves OPEN, blocks pull-up auth, cites BOTH circuit & QA!
    nl_open_pu = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor"},
            {"ref": "R1", "part": "4.7k", "type": "resistor", "populated": False},
            {"ref": "R2", "part": "4.7k", "type": "resistor", "populated": False},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD", "R1.1", "R2.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
            "SDA": ["U1.GPIO21", "U2.SDA", "R1.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R2.2"],
        },
    }
    pid_open = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 OPEN vs QA 47k conflict")
    assert client.post(
        f"/api/projects/{pid_open}/evidence",
        json={"netlist_json": nl_open_pu, "qa_answers": {"pu": "47k 470pF"}, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    rep_open = client.post(f"/api/projects/{pid_open}/analyze").json()
    dbg_open = client.get(f"/api/projects/{pid_open}/pipeline-debug").json()
    cir_open = next(e for e in rep_open["evidence_items"] if e["source_type"] == "circuit")
    qa_open = next(e for e in rep_open["evidence_items"] if e["source_type"] == "user_qa")
    assert "OPEN" in cir_open["summary"]
    assert dbg_open["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all(a["domain"] != "hardware" for a in rep_open["recommended_actions"])
    meas_open = [a for a in rep_open["recommended_actions"] if a["domain"] == "measurement"]
    assert meas_open and all(cir_open["id"] in a["evidence_ids"] and qa_open["id"] in a["evidence_ids"] for a in meas_open)


def test_codex_round11_regressions_cpp17_list_init_case_and_spaced_si_qa_open_conflict() -> None:
    """Cover both Codex Round 11 items:
    1. Major #3: C++17 list-initialized `{ case int{1}: return; }` inside `switch` in `do...while` -> WARN.
    2. Major #4a: QA reporting `47 kΩ 470 pF` (spaced SI units via shared units.py) against explicit netlist OPEN
       MUST preserve OPEN, set `has_qa_netlist_conflict=True`, block `allow_pullup_modification=False`, and emit zero hardware mod actions."""
    from analyzers.circuit_analyzer import analyze_circuit

    client = _client()

    # 1. C++17 `case int{1}:` inside braced compound block in switch inside do...while -> WARN!
    code_cpp17_case = (
        "void setup(){ WiFi.begin(s, p); }\n"
        "void loop(){ do { switch (mode) { case 0: break; { case int{1}: return; } default: break; } } while (analogRead(14) > 0); }\n"
    )
    pid_c17 = _new_project(client, code=code_cpp17_case, symptom="cpp17 case init", board_type="ESP32-WROOM-32")
    rep_c17 = client.post(f"/api/projects/{pid_c17}/analyze").json()
    assert next(f for f in rep_c17["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # 2. Spaced SI QA `47 kΩ 470 pF` against explicit netlist OPEN -> conflict flag True, OPEN preserved, pull-up auth False!
    nl_open = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor"},
            {"ref": "R1", "part": "4.7k", "type": "resistor", "populated": False},
            {"ref": "R2", "part": "4.7k", "type": "resistor", "populated": False},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD", "R1.1", "R2.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
            "SDA": ["U1.GPIO21", "U2.SDA", "R1.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R2.2"],
        },
    }
    cir_check = analyze_circuit(hardware_files=[], netlist_json=nl_open, qa_answers={"pu": "47 kΩ 470 pF"})
    assert cir_check["pullup_populated"] is False
    assert cir_check["has_qa_netlist_conflict"] is True
    assert cir_check["bus_cap_f"] == pytest.approx(470e-12)

    pid_si = _new_project(client, code=I2C_FAULT_CODE, symptom="BME280 OPEN vs 47 kΩ 470 pF")
    assert client.post(
        f"/api/projects/{pid_si}/evidence",
        json={"netlist_json": nl_open, "qa_answers": {"pu": "47 kΩ 470 pF"}, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    rep_si = client.post(f"/api/projects/{pid_si}/analyze").json()
    dbg_si = client.get(f"/api/projects/{pid_si}/pipeline-debug").json()
    cir_ev = next(e for e in rep_si["evidence_items"] if e["source_type"] == "circuit")
    assert "OPEN" in cir_ev["summary"]
    assert dbg_si["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all(a["domain"] != "hardware" for a in rep_si["recommended_actions"])


def test_codex_round12_regressions_cpp17_digit_separator_open_drain_and_full_si_qa_units() -> None:
    """Cover both Codex Round 12 items:
    1. Major #3: C++17 digit separator `case int{1'000}:` inside `do...while` preserves `analogRead(14)` and returns `WARN`
       (never treating `'` inside a numeric literal as a char literal start).
    2. Major #4a: `47 kΩ 470 pF; SDA is open-drain` AND `0.000047 GΩ 0.00000000047 F` against explicit netlist OPEN
       BOTH preserve OPEN, set `has_qa_netlist_conflict=True`, parse `470 pF` (`4.7e-10 F`), block `allow_pullup_modification=False`,
       and emit zero hardware modification actions."""
    from analyzers.circuit_analyzer import analyze_circuit

    client = _client()

    # 1. C++17 digit separator `1'000` must NOT swallow subsequent `analogRead(14)` -> WARN!
    code_digit_sep = (
        "void setup(){ WiFi.begin(s, p); }\n"
        "void loop(){ do { switch (mode) { case 0: break; { case int{1'000}: return; } default: break; } } while (analogRead(14) > 0); }\n"
    )
    pid_ds = _new_project(client, code=code_digit_sep, symptom="cpp17 digit separator", board_type="ESP32-WROOM-32")
    rep_ds = client.post(f"/api/projects/{pid_ds}/analyze").json()
    assert next(f for f in rep_ds["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # 2. `open-drain` phrasing AND full SI `GΩ` / bare `F` against explicit netlist OPEN -> conflict True & pull-up auth False!
    nl_open = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor"},
            {"ref": "R1", "part": "4.7k", "type": "resistor", "populated": False},
            {"ref": "R2", "part": "4.7k", "type": "resistor", "populated": False},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD", "R1.1", "R2.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
            "SDA": ["U1.GPIO21", "U2.SDA", "R1.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R2.2"],
        },
    }
    for qa_text in (
        "47 kΩ 470 pF; SDA is open-drain",
        "0.000047 GΩ 0.00000000047 F",
    ):
        cir = analyze_circuit(hardware_files=[], netlist_json=nl_open, qa_answers={"pu": qa_text})
        assert cir["pullup_populated"] is False
        assert cir["has_qa_netlist_conflict"] is True
        assert cir["bus_cap_f"] == pytest.approx(470e-12)

        pid_q = _new_project(client, code=I2C_FAULT_CODE, symptom=f"OPEN conflict: {qa_text}")
        assert client.post(
            f"/api/projects/{pid_q}/evidence",
            json={"netlist_json": nl_open, "qa_answers": {"pu": qa_text}, "onboard_pullup_confirmed": "no"},
        ).status_code == 200
        rep_q = client.post(f"/api/projects/{pid_q}/analyze").json()
        dbg_q = client.get(f"/api/projects/{pid_q}/pipeline-debug").json()
        cir_ev = next(e for e in rep_q["evidence_items"] if e["source_type"] == "circuit")
        assert "OPEN" in cir_ev["summary"]
        assert dbg_q["outbound_deidentified_input"]["allow_pullup_modification"] is False
        assert all(a["domain"] != "hardware" for a in rep_q["recommended_actions"])


def test_codex_round13_regressions_line_spliced_cpp_literals_bs1852_negative_unicode_dash_and_upper_cap() -> None:
    """Cover all 3 Codex Round 13 items:
    1. Major #4a (BS1852 & negative sign): `M047 Ω; 470 pF` against explicit OPEN netlist triggers conflict & blocks
       `allow_pullup_modification`; `-47 kΩ` preserves its negative sign and does NOT trigger a positive-resistance conflict.
    2. Major #4a (Unicode U+2011 hyphen & uppercase cap units): `open\u2011drain` / `open\u2011collector` are NOT treated as OPEN
       pull-up (so QA-only with `SDO=GND` keeps `q_sdo_pullup`); `470 PF`, `0.47 NF`, `0.00047 UF` all parse to `4.7e-10 F`.
    3. Major #3 (C++ Phase-2 line splicing): backslash-LF and backslash-CRLF before OR after `'` in `case int{1'000}:`
       preserve `analogRead(14)` and return `esp32_adc2_wifi_conflict == WARN`."""
    from analyzers.circuit_analyzer import analyze_circuit

    client = _client()
    nl_open = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor"},
            {"ref": "R1", "part": "4.7k", "type": "resistor", "populated": False},
            {"ref": "R2", "part": "4.7k", "type": "resistor", "populated": False},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD", "R1.1", "R2.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
            "SDA": ["U1.GPIO21", "U2.SDA", "R1.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R2.2"],
        },
    }

    # 1a. `M047 Ω; 470 pF` against explicit OPEN netlist -> conflict True, pull-up auth False!
    pid_bs = _new_project(client, code=I2C_FAULT_CODE, symptom="M047 OPEN conflict")
    assert client.post(
        f"/api/projects/{pid_bs}/evidence",
        json={"netlist_json": nl_open, "qa_answers": {"pu": "M047 Ω; 470 pF"}, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    rep_bs = client.post(f"/api/projects/{pid_bs}/analyze").json()
    dbg_bs = client.get(f"/api/projects/{pid_bs}/pipeline-debug").json()
    assert dbg_bs["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all(a["domain"] != "hardware" for a in rep_bs["recommended_actions"])

    # 1b. `-47 kΩ` keeps its negative sign -> NOT parsed as positive resistance conflict!
    cir_neg = analyze_circuit(hardware_files=[], netlist_json=nl_open, qa_answers={"pu": "-47 kΩ"})
    assert cir_neg["has_qa_netlist_conflict"] is False

    # 2a. Unicode U+2011 `open‑drain` / `open‑collector` -> NOT treated as OPEN pull-up (`q_sdo_pullup` preserved!)
    for phrase in ("SDO=GND; SDA is open\u2011drain", "SDO=GND; bus is open\u2011collector"):
        pid_ud = _new_project(client, code=I2C_FAULT_CODE, symptom="unicode open-drain")
        assert client.post(f"/api/projects/{pid_ud}/evidence", json={"qa_answers": {"note": phrase}}).status_code == 200
        rep_ud = client.post(f"/api/projects/{pid_ud}/analyze").json()
        assert any(fq["id"] == "q_sdo_pullup" for fq in rep_ud["follow_up_questions"])

    # 2b. Uppercase cap units `470 PF`, `0.47 NF`, `0.00047 UF` -> all parse cleanly to `4.7e-10 F`!
    for cap_str in ("470 PF", "0.47 NF", "0.00047 UF"):
        cir_cap = analyze_circuit(hardware_files=[], netlist_json=None, qa_answers={"cap": cap_str})
        assert cir_cap["bus_cap_f"] == pytest.approx(470e-12)

    # 3. C++ Phase-2 line splicing (`\`+LF and `\`+CRLF) before & after `'` inside `case int{1'000}:` -> WARN + EXACT physical line L3!
    for spliced_lit in ("1\\\n'000", "1'\\\n000", "1\\\r\n'000", "1'\\\r\n000"):
        code_sp = (
            "void setup(){ WiFi.begin(s, p); }\n"
            f"void loop(){{ do {{ switch (mode) {{ case 0: break; {{ case int{{{spliced_lit}}}: return; }} default: break; }} }} while (analogRead(14) > 0); }}\n"
        )
        pid_sp = _new_project(client, code=code_sp, symptom="cpp line splice", board_type="ESP32-WROOM-32")
        rep_sp = client.post(f"/api/projects/{pid_sp}/analyze").json()
        adc_f = next(f for f in rep_sp["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")
        assert adc_f["status"] == "WARN"
        # `analogRead(14)` sits on original physical line 3 (after the spliced newline on line 2)!
        adc_evs = [e for e in rep_sp["evidence_items"] if e["id"] in adc_f["evidence_ids"] and e["source_type"] == "code"]
        assert any(e["location"].endswith(":L3") for e in adc_evs)
        assert any(e.get("highlight_target") and e["highlight_target"]["line"] == 3 for e in adc_evs)


def test_codex_round14_regressions_1gohm_open_conflict_and_three_word_cap_unit() -> None:
    """Cover remaining Codex Round 14 items:
    1. Major #4a: `1 GΩ` (1e9 Ω) against explicit OPEN netlist sets `has_qa_netlist_conflict=True`, blocks `allow_pullup_modification`,
       and emits zero hardware mod actions.
    2. Minor #4a: 3-word capacitance `470 P F` parses to `4.7e-10 F` via shared `units.parse_capacitance_farad`."""
    from analyzers.circuit_analyzer import analyze_circuit

    client = _client()
    nl_open = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor"},
            {"ref": "R1", "part": "4.7k", "type": "resistor", "populated": False},
            {"ref": "R2", "part": "4.7k", "type": "resistor", "populated": False},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD", "R1.1", "R2.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
            "SDA": ["U1.GPIO21", "U2.SDA", "R1.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R2.2"],
        },
    }

    # 1. `1 GΩ` against explicit OPEN netlist -> conflict True, pull-up auth False!
    cir_1g = analyze_circuit(hardware_files=[], netlist_json=nl_open, qa_answers={"pu": "1 GΩ"})
    assert cir_1g["pullup_populated"] is False and cir_1g["has_qa_netlist_conflict"] is True

    pid_1g = _new_project(client, code=I2C_FAULT_CODE, symptom="OPEN vs 1 GΩ conflict")
    assert client.post(
        f"/api/projects/{pid_1g}/evidence",
        json={"netlist_json": nl_open, "qa_answers": {"pu": "1 GΩ"}, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    rep_1g = client.post(f"/api/projects/{pid_1g}/analyze").json()
    dbg_1g = client.get(f"/api/projects/{pid_1g}/pipeline-debug").json()
    assert dbg_1g["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all(a["domain"] != "hardware" for a in rep_1g["recommended_actions"])

    # 2. 3-word capacitance `470 P F` parses cleanly to `470 pF`!
    cir_3w = analyze_circuit(hardware_files=[], netlist_json=None, qa_answers={"cap": "470 P F"})
    assert cir_3w["bus_cap_f"] == pytest.approx(470e-12)


def test_codex_round15_regressions_multiline_bare_qa_units_block_comment_space_and_strapping_uart_phys_lines() -> None:
    """Cover all 3 Codex Round 15 items:
    1. Major #4a: `1\\nG Ω` and bare `1000000000` in pull-up QA against explicit OPEN netlist trigger conflict & block pull-up mod.
    2. Major #3: Block comments replaced by space so `return/**/\\\nanalogRead(14)` does not glue tokens, `#if/**/\\\n0` stays disabled,
       and spliced physical L3 `analogRead(12)` (strapping) + `Serial.begin(-1)` (UART) report exact physical line L3.
    3. Minor #4a: Multiline 3-word `470 P\\nF` parses to `4.7e-10 F`."""
    from analyzers.circuit_analyzer import analyze_circuit

    client = _client()
    nl_open = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor"},
            {"ref": "R1", "part": "4.7k", "type": "resistor", "populated": False},
            {"ref": "R2", "part": "4.7k", "type": "resistor", "populated": False},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD", "R1.1", "R2.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
            "SDA": ["U1.GPIO21", "U2.SDA", "R1.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R2.2"],
        },
    }

    # 1. Multiline `1\nG Ω` AND bare `1000000000` -> OPEN conflict True, pull-up auth False!
    for qa_val in ("1\nG Ω", "1000000000"):
        cir_m = analyze_circuit(hardware_files=[], netlist_json=nl_open, qa_answers={"pu": qa_val})
        assert cir_m["pullup_populated"] is False and cir_m["has_qa_netlist_conflict"] is True
        pid_m = _new_project(client, code=I2C_FAULT_CODE, symptom="OPEN multiline/bare")
        assert client.post(
            f"/api/projects/{pid_m}/evidence",
            json={"netlist_json": nl_open, "qa_answers": {"pu": qa_val}, "onboard_pullup_confirmed": "no"},
        ).status_code == 200
        rep_m = client.post(f"/api/projects/{pid_m}/analyze").json()
        dbg_m = client.get(f"/api/projects/{pid_m}/pipeline-debug").json()
        assert dbg_m["outbound_deidentified_input"]["allow_pullup_modification"] is False
        assert all(a["domain"] != "hardware" for a in rep_m["recommended_actions"])

    # 2a. `return/**/\` + `analogRead(14)` does NOT glue into `returnanalogRead(14)` and evaluates before returning -> FAIL on L3!
    code_ret_cm = "void setup(){}\nint f(){ WiFi.begin(s, p); return/**/\\\nanalogRead(14); }\n"
    pid_rcm = _new_project(client, code=code_ret_cm, symptom="block comment splice", board_type="ESP32-WROOM-32")
    rep_rcm = client.post(f"/api/projects/{pid_rcm}/analyze").json()
    rcm_f = next(f for f in rep_rcm["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")
    assert rcm_f["status"] == "FAIL"
    rcm_evs = [e for e in rep_rcm["evidence_items"] if e["id"] in rcm_f["evidence_ids"] and e["source_type"] == "code"]
    assert any(e["location"].endswith(":L3") for e in rcm_evs)

    # 2b. `#if/**/\` + `0` stays `#if 0` disabled -> NO false ADC2 FAIL!
    code_if0_cm = "void setup(){ WiFi.begin(s, p); }\nvoid loop(){\n#if/**/\\\n0\nanalogRead(14);\n#endif\n}\n"
    pid_if0 = _new_project(client, code=code_if0_cm, symptom="if0 block comment", board_type="ESP32-WROOM-32")
    rep_if0 = client.post(f"/api/projects/{pid_if0}/analyze").json()
    assert all(f["rule"] != "esp32_adc2_wifi_conflict" for f in rep_if0["deterministic_findings"])

    # 2c. Spliced physical L3 `analogRead(12)` (strapping) and `Serial.begin(-1)` (UART) report exact physical line L3!
    code_l3 = "void setup(){}\nvoid loop(){ int x = 1\\\n; analogRead(12); Serial.begin(-1); }\n"
    pid_l3 = _new_project(client, code=code_l3, symptom="strapping uart phys line", board_type="ESP32-WROOM-32")
    rep_l3 = client.post(f"/api/projects/{pid_l3}/analyze").json()
    strap_f = next(f for f in rep_l3["deterministic_findings"] if f["rule"] == "esp32_strapping_pin_check")
    uart_f = next(f for f in rep_l3["deterministic_findings"] if f["rule"] == "uart_wiring_and_baud_check")
    strap_evs = [e for e in rep_l3["evidence_items"] if e["id"] in strap_f["evidence_ids"] and e["source_type"] == "code"]
    uart_evs = [e for e in rep_l3["evidence_items"] if e["id"] in uart_f["evidence_ids"] and e["source_type"] == "code"]
    assert any(e["location"].endswith(":L3") for e in strap_evs)
    assert any(e["location"].endswith(":L3") for e in uart_evs)

    # 3. Multiline 3-word `470 P\nF` parses cleanly to `470 pF`!
    cir_ml_cap = analyze_circuit(hardware_files=[], netlist_json=None, qa_answers={"cap": "470 P\nF"})
    assert cir_ml_cap["bus_cap_f"] == pytest.approx(470e-12)


def test_codex_round16_regressions_bs1852_pu_sdo_composite_multiline_comment_and_return_short_circuit_lambda() -> None:
    """Cover all 3 Codex Round 16 items:
    1. Major #4a: `{"pu": "M1"}` and `{"pu": "R47"}` against explicit OPEN netlist trigger OPEN conflict & block
       `allow_pullup_modification`; composite `{"q_sdo_pullup": "SDO=1; SDA OPEN; SCL OPEN"}` does NOT mistake `SDO=1` for `1 Ω`.
    2. Major #3 (multiline block comments): `#if /* line1\nline2 */ \\\n 0` stays disabled (LF & CRLF), and
       `analogRead(/* line1\nline2 */ 12)` + `Serial.begin(/* line1\nline2 */ -1)` are both detected with accurate physical lines.
    3. Major #3 (return expression reachability): `return read ? analogRead(14) : 0;` and `return read && analogRead(14);` -> WARN;
       `return ([] { int x = 0; }(), analogRead(14));` -> FAIL."""
    from analyzers.circuit_analyzer import analyze_circuit

    client = _client()
    nl_open = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor"},
            {"ref": "R1", "part": "4.7k", "type": "resistor", "populated": False},
            {"ref": "R2", "part": "4.7k", "type": "resistor", "populated": False},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD", "R1.1", "R2.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
            "SDA": ["U1.GPIO21", "U2.SDA", "R1.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R2.2"],
        },
    }

    # 1a. `{"pu": "M1"}` and `{"pu": "R47"}` against OPEN netlist -> conflict True, pull-up auth False!
    for bs_val in ("M1", "R47"):
        cir_b = analyze_circuit(hardware_files=[], netlist_json=nl_open, qa_answers={"pu": bs_val})
        assert cir_b["pullup_populated"] is False and cir_b["has_qa_netlist_conflict"] is True
        pid_b = _new_project(client, code=I2C_FAULT_CODE, symptom=f"OPEN vs pu={bs_val}")
        assert client.post(
            f"/api/projects/{pid_b}/evidence",
            json={"netlist_json": nl_open, "qa_answers": {"pu": bs_val}, "onboard_pullup_confirmed": "no"},
        ).status_code == 200
        rep_b = client.post(f"/api/projects/{pid_b}/analyze").json()
        dbg_b = client.get(f"/api/projects/{pid_b}/pipeline-debug").json()
        assert dbg_b["outbound_deidentified_input"]["allow_pullup_modification"] is False
        assert all(a["domain"] != "hardware" for a in rep_b["recommended_actions"])

    # 1b. Composite `SDO=1; SDA OPEN; SCL OPEN` does NOT parse `SDO=1` as `1 Ω`!
    cir_comp = analyze_circuit(hardware_files=[], netlist_json=nl_open, qa_answers={"q_sdo_pullup": "SDO=1; SDA OPEN; SCL OPEN"})
    assert cir_comp["pullup_ohm"] is None
    assert cir_comp["pullup_populated"] is False
    assert cir_comp["has_qa_netlist_conflict"] is False

    # 2a. Multiline block comment inside `#if /* a\nb */ \` + `0` stays disabled (LF & CRLF) -> NO false ADC2 FAIL!
    for nl_sep in ("\n", "\r\n"):
        code_ml_if0 = (
            f"void setup(){{ WiFi.begin(s, p); }}{nl_sep}"
            f"void loop(){{{nl_sep}"
            f"#if /* a{nl_sep}b */ \\{nl_sep}0{nl_sep}"
            f"analogRead(14);{nl_sep}"
            f"#endif{nl_sep}"
            f"}}{nl_sep}"
        )
        pid_mif = _new_project(client, code=code_ml_if0, symptom="multiline comment if0", board_type="ESP32-WROOM-32")
        rep_mif = client.post(f"/api/projects/{pid_mif}/analyze").json()
        assert all(f["rule"] != "esp32_adc2_wifi_conflict" for f in rep_mif["deterministic_findings"])

    # 2b. Multiline block comment splitting `analogRead(12)` and `Serial.begin(-1)` -> both detected!
    code_ml_call = (
        "void setup(){\n"
        "  analogRead(/* c1\n  c2 */ 12);\n"
        "  Serial.begin(/* c3\n  c4 */ -1);\n"
        "}\n"
    )
    pid_mlc = _new_project(client, code=code_ml_call, symptom="multiline comment call", board_type="ESP32-WROOM-32")
    rep_mlc = client.post(f"/api/projects/{pid_mlc}/analyze").json()
    assert any(f["rule"] == "esp32_strapping_pin_check" for f in rep_mlc["deterministic_findings"])
    assert any(f["rule"] == "uart_wiring_and_baud_check" and f["status"] == "FAIL" for f in rep_mlc["deterministic_findings"])

    # 3. Return expression reachability (WiFi.begin in SAME function!): ternary & `&&` -> WARN; lambda comma-expr -> FAIL!
    for code_ret, exp_st in (
        ("void setup(){}\nint f(bool read){ WiFi.begin(s, p); return read ? analogRead(14) : 0; }\nvoid loop(){}\n", "WARN"),
        ("void setup(){}\nbool f(bool read){ WiFi.begin(s, p); return read && analogRead(14); }\nvoid loop(){}\n", "WARN"),
        ("void setup(){}\nint f(){ WiFi.begin(s, p); return ([] { int x = 0; }(), analogRead(14)); }\nvoid loop(){}\n", "FAIL"),
    ):
        pid_r = _new_project(client, code=code_ret, symptom="return expr reachability", board_type="ESP32-WROOM-32")
        rep_r = client.post(f"/api/projects/{pid_r}/analyze").json()
        assert next(f for f in rep_r["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == exp_st


def test_codex_round17_regressions_fullwidth_newline_qa_lambda_return_and_operator_precedence() -> None:
    """Cover both Codex Round 17 items and C++17 precedence / QA delimiter edge cases:
    1. Major #4a: Composite QA with full-width delimiters (`SDO=GND； pullup=4.7k`, `SDO=GND、上拉：4.7\\nkΩ`,
       `SDO=GND／pullup=R47`), newline-delimited fields (`SDO=GND\\npullup=4.7\\nkΩ`, `SDO=GND\\n4.7\\nkΩ`), and
       space-separated follow-on KV (`SDO=GND pullup=4.7k`) MUST flag OPEN conflict & block hardware actions,
       while `SDO=1； SDA OPEN； SCL OPEN` still NEVER mistakes `SDO=1` for `1 Ω`.
    2. Major #3:
       - Lambda `return` inside outer `return` (`return ([] { return 0; }(), analogRead(14));`, nested lambdas,
         trailing return types, local struct methods) NEVER leaks `dead_depths` into the enclosing function -> FAIL;
         code AFTER the outer `return ...;` remains unreachable -> WARN.
       - C++17 short-circuit operator precedence (`&&`, `||`, `?:`, `,`, `[]`, `=`, `if`/`for` conditions):
         comma RHS after `&&`, `||`, or completed `?:` -> FAIL; comma INSIDE middle operand of `?:` (`read ? 0, analogRead(14) : 1`)
         or inside parenthesized RHS of `&&` (`read && (flag, analogRead(14))`) -> WARN."""
    from analyzers.circuit_analyzer import analyze_circuit

    client = _client()
    nl_open = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor"},
            {"ref": "R1", "part": "4.7k", "type": "resistor", "populated": False},
            {"ref": "R2", "part": "4.7k", "type": "resistor", "populated": False},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD", "R1.1", "R2.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
            "SDA": ["U1.GPIO21", "U2.SDA", "R1.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R2.2"],
        },
    }

    # 1a. Full-width, newline, slash, and space-separated composite QA vs OPEN netlist -> conflict True & hardware blocked!
    for qa_text in (
        "SDO=GND； pullup=4.7k",
        "SDO=GND， pullup=4.7\nkΩ",
        "SDO=GND\npullup=4.7\nkΩ",
        "SDO=GND\r\npull up = M1",
        "SDO=GND\n4.7\nkΩ",
        "SDO=GND pullup=4.7k",
        "SDO：GND、上拉：4.7\nkΩ",
        "SDO=GND／pullup=R47",
    ):
        cir = analyze_circuit(hardware_files=[], netlist_json=nl_open, qa_answers={"q_sdo_pullup": qa_text})
        assert cir["pullup_populated"] is False, qa_text
        assert cir["has_qa_netlist_conflict"] is True, qa_text

    # Full /analyze roundtrip on exact Codex Round 17 reproducer `SDO=GND； pullup=4.7k`
    pid_fw = _new_project(client, code=I2C_FAULT_CODE, symptom="fullwidth semicolon composite QA vs OPEN")
    assert client.post(
        f"/api/projects/{pid_fw}/evidence",
        json={"netlist_json": nl_open, "qa_answers": {"q_sdo_pullup": "SDO=GND； pullup=4.7k"}, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    rep_fw = client.post(f"/api/projects/{pid_fw}/analyze").json()
    dbg_fw = client.get(f"/api/projects/{pid_fw}/pipeline-debug").json()
    assert dbg_fw["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all(a["domain"] != "hardware" for a in rep_fw["recommended_actions"])

    # 1b. Non-resistance composite QA with full-width delimiters or multiline CAP still NEVER false-parses resistance!
    for safe_qa in (
        "SDO=1； SDA OPEN； SCL OPEN",
        "SDO=1\nSDA OPEN\nSCL OPEN",
        "CAP=470\npF",
        "CAP=470 P\nF",
    ):
        cir_safe = analyze_circuit(hardware_files=[], netlist_json=nl_open, qa_answers={"q_sdo_pullup": safe_qa})
        assert cir_safe["pullup_ohm"] is None, safe_qa
        assert cir_safe["has_qa_netlist_conflict"] is False, safe_qa

    # 2. C++17 lambda return isolation & short-circuit operator precedence (WiFi.begin in SAME function!)
    cases = [
        # Round 17 exact reproducers -> FAIL
        ("void setup(){}\nint f(){ WiFi.begin(s, p); return ([] { return 0; }(), analogRead(14)); }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nint f(bool read, bool flag){ WiFi.begin(s, p); return (read && flag, analogRead(14)); }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nint f(bool read, bool flag){ WiFi.begin(s, p); return (read || flag, analogRead(14)); }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nint f(bool read){ WiFi.begin(s, p); return (read ? 1 : 0, analogRead(14)); }\nvoid loop(){}\n", "FAIL"),
        # Complex lambdas (nested, trailing return type, local struct, lambda inside do-while) -> FAIL
        (
            "void setup(){}\nint f(){ WiFi.begin(s, p); return ([&](int a) mutable noexcept -> int { return ([] { return 0; }(), a); }(1), analogRead(14)); }\nvoid loop(){}\n",
            "FAIL",
        ),
        (
            "void setup(){}\nint f(){ WiFi.begin(s, p); struct S { int g() { return 0; } }; return analogRead(14); }\nvoid loop(){}\n",
            "FAIL",
        ),
        (
            "void setup(){}\nvoid f(){ WiFi.begin(s, p); do { auto fn = [] { return 0; }; fn(); } while (analogRead(14)); }\nvoid loop(){}\n",
            "FAIL",
        ),
        # Precedence & delimiter boundaries -> FAIL
        ("void setup(){}\nint f(bool read, bool flag, int* arr){ WiFi.begin(s, p); return arr[read && flag] + analogRead(14); }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nint f(bool read, bool flag){ WiFi.begin(s, p); return read || flag && true, analogRead(14); }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nint f(bool read){ WiFi.begin(s, p); return read ? 1 : read ? 2 : 3, analogRead(14); }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nvoid f(bool read, bool flag){ WiFi.begin(s, p); if ((read && flag, analogRead(14))) {} }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nvoid f(){ WiFi.begin(s, p); auto&& r = analogRead(14); }\nvoid loop(){}\n", "FAIL"),
        # Genuinely conditional / unreachable cases MUST stay WARN
        ("void setup(){}\nint f(bool read){ WiFi.begin(s, p); return read ? 0, analogRead(14) : 1; }\nvoid loop(){}\n", "WARN"),
        ("void setup(){}\nint f(bool read, bool flag){ WiFi.begin(s, p); return read && (flag, analogRead(14)); }\nvoid loop(){}\n", "WARN"),
        ("void setup(){}\nint f(bool read){ WiFi.begin(s, p); return read ? (read ? 1 : 2), analogRead(14) : 0; }\nvoid loop(){}\n", "WARN"),
        ("void setup(){}\nint f(){ WiFi.begin(s, p); return ([] { return 0; }(), 1); analogRead(14); }\nvoid loop(){}\n", "WARN"),
        ("void setup(){}\nvoid f(){ WiFi.begin(s, p); auto cb = [] { analogRead(14); }; }\nvoid loop(){}\n", "WARN"),
    ]
    for code_cpp, exp_st in cases:
        pid_c = _new_project(client, code=code_cpp, symptom="round17 cpp reachability", board_type="ESP32-WROOM-32")
        rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
        got_st = next(f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_cpp}"


def test_codex_round18_regressions_multiword_inline_qa_templates_requires_attrs_braced_init_and_rvalue_ref() -> None:
    """Cover both Codex Round 18 items end-to-end via /analyze:
    1. Major #4a: Same-line multi-word pull-up labels (`SDO=GND pull up = R47`, `SDO=GND pull up = M1`,
       `CAP=470 pF pull up = M1`, `SDO=GND I2C pull up resistor = R47`) against an OPEN netlist MUST set
       `has_qa_netlist_conflict=True`, `allow_pullup_modification=False`, and emit zero hardware actions.
    2. Major #3:
       - Template argument commas (`flag && pick<1, 2>(analogRead(14))` in `return` & `if`, nested templates,
         `Pair<int, int>{0, analogRead(14)}`, `Traits<int, double>::call(analogRead(14))`) stay `WARN`,
         while `(flag && pick<1, 2>(0), analogRead(14))` and `(flag && a < b, analogRead(14))` are `FAIL`.
       - C++20 `requires`-clause & `requires`-expression lambdas, local classes with `[[maybe_unused]]` /
         `alignas(...)`, braced initializers inside `if`/`for`/`while` conditions, and user-defined type
         rvalue-reference declarations (`using T = int; T&& x{analogRead(14)};`, `typedef int T; T&& x(analogRead(14));`,
         `std::pair<int, int>&& p{analogRead(14), 0};`) all report `FAIL`, while genuine `flag && Foo{analogRead(14)};`
         and `for` increment braced-init stay `WARN`."""
    from analyzers.circuit_analyzer import analyze_circuit

    client = _client()
    nl_open = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor"},
            {"ref": "R1", "part": "4.7k", "type": "resistor", "populated": False},
            {"ref": "R2", "part": "4.7k", "type": "resistor", "populated": False},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD", "R1.1", "R2.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
            "SDA": ["U1.GPIO21", "U2.SDA", "R1.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R2.2"],
        },
    }

    # 1. Exact Codex Round 18 multi-word inline QA reproducers end-to-end through /analyze
    for qa_val in ("SDO=GND pull up = R47", "SDO=GND pull up = M1", "CAP=470 pF pull up = M1", "SDO=GND I2C pull up resistor = R47"):
        cir = analyze_circuit(hardware_files=[], netlist_json=nl_open, qa_answers={"q_sdo_pullup": qa_val})
        assert cir["pullup_populated"] is False, qa_val
        assert cir["has_qa_netlist_conflict"] is True, qa_val
        pid = _new_project(client, code=I2C_FAULT_CODE, symptom=f"round18 inline multiword {qa_val}")
        assert client.post(
            f"/api/projects/{pid}/evidence",
            json={"netlist_json": nl_open, "qa_answers": {"q_sdo_pullup": qa_val}, "onboard_pullup_confirmed": "no"},
        ).status_code == 200
        rep = client.post(f"/api/projects/{pid}/analyze").json()
        dbg = client.get(f"/api/projects/{pid}/pipeline-debug").json()
        assert dbg["outbound_deidentified_input"]["allow_pullup_modification"] is False, qa_val
        assert all(a["domain"] != "hardware" for a in rep["recommended_actions"]), qa_val

    # 2. Bidirectional C++17/C++20 reachability cases (WiFi.begin in SAME function!)
    cases = [
        # Template argument commas MUST NOT pop enclosing `&&` -> WARN
        ("void setup(){}\nint f(bool flag){ WiFi.begin(s, p); return flag && pick<1, 2>(analogRead(14)); }\nvoid loop(){}\n", "WARN"),
        ("void setup(){}\nvoid f(bool flag){ WiFi.begin(s, p); if (flag && pick<1, 2>(analogRead(14))) {} }\nvoid loop(){}\n", "WARN"),
        ("void setup(){}\nint f(bool flag){ WiFi.begin(s, p); return flag && pick<1, Inner<2, 3>>(analogRead(14)); }\nvoid loop(){}\n", "WARN"),
        ("void setup(){}\nint f(bool flag){ WiFi.begin(s, p); return flag && Pair<int, int>{0, analogRead(14)}.second; }\nvoid loop(){}\n", "WARN"),
        ("void setup(){}\nint f(bool flag){ WiFi.begin(s, p); return flag && Traits<int, double>::call(analogRead(14)); }\nvoid loop(){}\n", "WARN"),
        # Real comma after template call or `<` comparison -> FAIL
        ("void setup(){}\nint f(bool flag){ WiFi.begin(s, p); return (flag && pick<1, 2>(0), analogRead(14)); }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nint f(bool flag, int a, int b){ WiFi.begin(s, p); return (flag && a < b, analogRead(14)); }\nvoid loop(){}\n", "FAIL"),
        # C++20 `requires` lambdas (valid templated/generic C++20 lambdas per g++ -std=c++20) -> FAIL
        ("void setup(){}\nint f(){ WiFi.begin(s, p); return ([]<class T = int>() requires requires { 1 + 1; } { return 0; }(), analogRead(14)); }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nint f(){ WiFi.begin(s, p); return ([]<class T>(T x) requires requires(T a) { a + 1; } { return x; }(1), analogRead(14)); }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nint f(){ WiFi.begin(s, p); return ([](auto x) requires (!false) || false { return x; }(0), analogRead(14)); }\nvoid loop(){}\n", "FAIL"),
        # Local class with C++ attributes / alignas -> FAIL
        ("void setup(){}\nint f(){ WiFi.begin(s, p); class [[maybe_unused]] S { int g() { return 0; } }; return analogRead(14); }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nint f(){ WiFi.begin(s, p); struct alignas(8) S final { int g() { return 0; } }; return analogRead(14); }\nvoid loop(){}\n", "FAIL"),
        # Braced initialization inside `if`/`for`/`while` conditions -> FAIL (while `for` increment & lambda stay WARN)
        ("void setup(){}\nvoid f(){ WiFi.begin(s, p); if (int x{analogRead(14)}; x > 0) {} }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nvoid f(){ WiFi.begin(s, p); if (int{analogRead(14)}) {} }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nvoid f(){ WiFi.begin(s, p); for (int x{analogRead(14)}; x < 10; ++x) {} }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nvoid f(){ WiFi.begin(s, p); for (int x = 0; int{analogRead(14)}; ++x) {} }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nvoid f(){ WiFi.begin(s, p); for (int x = 0; x < 10; int{analogRead(14)}) {} }\nvoid loop(){}\n", "WARN"),
        ("void setup(){}\nvoid f(){ WiFi.begin(s, p); if (auto cb = [] { analogRead(14); }; true) {} }\nvoid loop(){}\n", "WARN"),
        # User-defined / alias rvalue-reference declarations -> FAIL (while `flag && Foo{analogRead(14)};` stays WARN)
        ("void setup(){}\nvoid f(){ WiFi.begin(s, p); using T = int; T&& x{analogRead(14)}; }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nvoid f(){ WiFi.begin(s, p); typedef int T; T&& x(analogRead(14)); }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nvoid f(){ WiFi.begin(s, p); using T = int; if (T&& x{analogRead(14)}; x > 0) {} }\nvoid loop(){}\n", "FAIL"),
        ("void setup(){}\nvoid f(){ WiFi.begin(s, p); std::pair<int, int>&& p{analogRead(14), 0}; }\nvoid loop(){}\n", "FAIL"),
        ("struct Foo { Foo(int); operator bool(); };\nvoid setup(){}\nvoid f(bool flag){ WiFi.begin(s, p); flag && Foo{analogRead(14)}; }\nvoid loop(){}\n", "WARN"),
    ]
    for code_cpp, exp_st in cases:
        pid_c = _new_project(client, code=code_cpp, symptom="round18 cpp reachability", board_type="ESP32-WROOM-32")
        rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
        got_st = next(f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_cpp}"


def test_codex_round19_regressions_comparison_comma_local_shadowing_var_template_and_direct_paren_rvalue_ref() -> None:
    """Cover all Codex Round 19 items (every snippet valid under `g++ -std=c++20 -fsyntax-only`):
    1. Comparison comma `return (flag && a < b, c > (analogRead(14)));` and `if` variant MUST report `FAIL`
       (never mistaking `< b, c >` for a template argument list when `a` is a value).
    2. Local `bool T` shadowing outer `using T = int;` -> `T && Foo{analogRead(14)};` MUST report `WARN`,
       and exiting an inner shadowing block restores `using T = int;` (`T&& x{analogRead(14)};` -> `FAIL`).
    3. Variable template `template <class T> constexpr bool enabled = true;` -> `enabled<int> && Foo{analogRead(14)};`
       MUST report `WARN` (value, not a type).
    4. Direct-parenthesized template rvalue-reference initialization
       `std::pair<int,int>&& p(std::pair<int,int>{analogRead(14),0});` and user-defined class/alias templates
       MUST report `FAIL`."""
    client = _client()
    cases = [
        # 1. Comparison comma in `return` and `if` (both spaced & tight) -> FAIL
        (
            "void setup(){}\nint f(bool flag, int a, int b, int c){ WiFi.begin(s, p); return (flag && a < b, c > (analogRead(14))); }\nvoid loop(){}\n",
            "FAIL",
        ),
        (
            "void setup(){}\nvoid f(bool flag, int a, int b, int c){ WiFi.begin(s, p); if ((flag && a < b, c > (analogRead(14)))) {} }\nvoid loop(){}\n",
            "FAIL",
        ),
        (
            "void setup(){}\nvoid f(bool flag){ WiFi.begin(s, p); int a = 1, b = 2, c = 3; if (flag && a<b, c>(analogRead(14))) {} }\nvoid loop(){}\n",
            "FAIL",
        ),
        # 2. Local `bool T` shadowing `using T = int` (function-level, nested block, if-init) -> WARN; restored after block -> FAIL
        (
            "struct Foo { Foo(int); operator bool(); };\nusing T = int;\nvoid setup(){}\nvoid f(bool cond){ WiFi.begin(s, p); bool T = cond; T && Foo{analogRead(14)}; }\nvoid loop(){}\n",
            "WARN",
        ),
        (
            "struct Foo { Foo(int); operator bool(); };\nvoid setup(){}\nvoid f(bool cond){ WiFi.begin(s, p); using T = int; { bool T = cond; T && Foo{analogRead(14)}; } }\nvoid loop(){}\n",
            "WARN",
        ),
        (
            "struct Foo { Foo(int); operator bool(); };\nusing T = int;\nvoid setup(){}\nvoid f(bool cond){ WiFi.begin(s, p); if (bool T = cond; T && Foo{analogRead(14)}) {} }\nvoid loop(){}\n",
            "WARN",
        ),
        (
            "using T = int;\nvoid setup(){}\nvoid f(bool cond){ WiFi.begin(s, p); { bool T = cond; (void)T; } T&& x{analogRead(14)}; }\nvoid loop(){}\n",
            "FAIL",
        ),
        # 3. Variable template `enabled<int> && Foo{analogRead(14)};` -> WARN
        (
            "template <class U> constexpr bool enabled = true;\nstruct Foo { Foo(int); operator bool(); };\nvoid setup(){}\nvoid f(){ WiFi.begin(s, p); enabled<int> && Foo{analogRead(14)}; }\nvoid loop(){}\n",
            "WARN",
        ),
        # 4. Direct-paren rvalue-reference initialization of std::pair / user class template / alias template -> FAIL
        (
            "void setup(){}\nvoid f(){ WiFi.begin(s, p); std::pair<int,int>&& p(std::pair<int,int>{analogRead(14),0}); }\nvoid loop(){}\n",
            "FAIL",
        ),
        (
            "using namespace std;\nvoid setup(){}\nvoid f(){ WiFi.begin(s, p); pair<int,int>&& p(pair<int,int>{analogRead(14),0}); }\nvoid loop(){}\n",
            "FAIL",
        ),
        (
            "template <class A, class B> struct Box { A a; B b; };\nvoid setup(){}\nvoid f(){ WiFi.begin(s, p); Box<int,int>&& p(Box<int,int>{analogRead(14),0}); }\nvoid loop(){}\n",
            "FAIL",
        ),
        (
            "template <class A> using Alias = A;\nvoid setup(){}\nvoid f(){ WiFi.begin(s, p); Alias<int>&& p(analogRead(14)); }\nvoid loop(){}\n",
            "FAIL",
        ),
        # 5. Declared function template WITH spaces (`pick < 1, 2 > (analogRead(14))`) -> WARN
        (
            "template <int A, int B> int pick(int x){ return x + A + B; }\nvoid setup(){}\nint f(bool flag){ WiFi.begin(s, p); return flag && pick < 1, 2 > (analogRead(14)); }\nvoid loop(){}\n",
            "WARN",
        ),
    ]
    for code_cpp, exp_st in cases:
        pid_c = _new_project(client, code=code_cpp, symptom="round19 cpp symbol scoping", board_type="ESP32-WROOM-32")
        rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
        got_st = next(f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_cpp}"


def test_codex_round20_regressions_attributed_decls_namespace_isolation_qualified_lookup_and_local_using() -> None:
    """Cover all 6 Codex Round 20 C++20 counterexamples + namespace/using cousins:
    1. Attributed local declarations (`[[maybe_unused]] bool T = cond;`, `[[maybe_unused]] int a=1,b=2,c=3;`,
       `if ([[maybe_unused]] bool T = cond; ...)`) properly register symbols in current scope.
    2. Namespace isolation & qualified lookup: `namespace other { using T = int; }` NEVER overwrites global
       `extern bool T;` (`T && Foo{analogRead(14)};` -> WARN, while `other::T&& x{analogRead(14)};` -> FAIL);
       local `int pick` NEVER shadows `bios::pick < 1, 2 > (analogRead(14))` (WARN), nor `::pick < 1, 2 > (...)` (WARN).
    3. Function-local `using namespace std;`, `using std::pair;`, `using other::T;`, and `using bios::pick;`
       apply strictly inside the active scope."""
    client = _client()
    cases = [
        # 1. Leading C++ attributes on local declarations
        (
            "struct Foo { Foo(int); operator bool(); };\nusing T = int;\nvoid setup(){}\nvoid f(bool cond){ WiFi.begin(s, p); [[maybe_unused]] bool T = cond; T && Foo{analogRead(14)}; }\nvoid loop(){}\n",
            "WARN",
        ),
        (
            "void setup(){}\nint f(bool flag){ WiFi.begin(s, p); [[maybe_unused]] int a=1,b=2,c=3; return (flag && a<b,c>(analogRead(14))); }\nvoid loop(){}\n",
            "FAIL",
        ),
        (
            "struct Foo { Foo(int); operator bool(); };\nusing T = int;\nvoid setup(){}\nvoid f(bool cond){ WiFi.begin(s, p); if ([[maybe_unused]] bool T = cond; T && Foo{analogRead(14)}) {} }\nvoid loop(){}\n",
            "WARN",
        ),
        # 2. Namespace isolation & qualified name resolution
        (
            "struct Foo { Foo(int); operator bool(); };\nnamespace other { using T = int; }\nextern bool T;\nvoid setup(){}\nvoid f(){ WiFi.begin(s, p); T && Foo{analogRead(14)}; }\nvoid loop(){}\n",
            "WARN",
        ),
        (
            "namespace other { using T = int; }\nextern bool T;\nvoid setup(){}\nvoid f(){ WiFi.begin(s, p); other::T&& x{analogRead(14)}; }\nvoid loop(){}\n",
            "FAIL",
        ),
        (
            "namespace bios { template <int A, int B> int pick(int x){ return x + A + B; } }\nvoid setup(){}\nint f(bool flag){ WiFi.begin(s, p); int pick = 0; (void)pick; return flag && bios::pick < 1, 2 > (analogRead(14)); }\nvoid loop(){}\n",
            "WARN",
        ),
        (
            "template <int A, int B> int pick(int x){ return x + A + B; }\nvoid setup(){}\nint f(bool flag){ WiFi.begin(s, p); int pick = 0; (void)pick; return flag && ::pick < 1, 2 > (analogRead(14)); }\nvoid loop(){}\n",
            "WARN",
        ),
        # 3. Function-local `using namespace std;`, `using std::pair;`, `using other::T;`, `using bios::pick;`
        (
            "void setup(){}\nvoid f(){ WiFi.begin(s, p); using namespace std; pair<int,int>&& r(pair<int,int>{analogRead(14),0}); }\nvoid loop(){}\n",
            "FAIL",
        ),
        (
            "void setup(){}\nvoid f(){ WiFi.begin(s, p); using std::pair; pair<int,int>&& r(pair<int,int>{analogRead(14),0}); }\nvoid loop(){}\n",
            "FAIL",
        ),
        (
            "namespace other { using T = int; }\nvoid setup(){}\nvoid f(){ WiFi.begin(s, p); using other::T; T&& x{analogRead(14)}; }\nvoid loop(){}\n",
            "FAIL",
        ),
        (
            "namespace bios { template <int A, int B> int pick(int x){ return x + A + B; } }\nvoid setup(){}\nint f(bool flag){ WiFi.begin(s, p); using bios::pick; return flag && pick < 1, 2 > (analogRead(14)); }\nvoid loop(){}\n",
            "WARN",
        ),
    ]
    for code_cpp, exp_st in cases:
        pid_c = _new_project(client, code=code_cpp, symptom="round20 cpp namespaces and attrs", board_type="ESP32-WROOM-32")
        rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
        got_st = next(f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_cpp}"


def test_codex_round21_regressions_scoped_ns_aliases_relative_lookup_and_using_directive_vs_decl() -> None:
    """Cover all 4 Codex Round 21 counterexamples + 3 control cases (all verified with `g++ -std=c++20 -fsyntax-only`):
    1. Scoped namespace aliases (`namespace b = bios;` globally vs inner `{ namespace b = wrong; }` after block exit
       and sibling `namespace other { namespace b = wrong; }`) keep `flag && b::pick<1, 2>(analogRead(14))` as `WARN`,
       while inside `{ namespace b = wrong; ... }` `b::pick<1, 2>(...)` resolves to `wrong` (int -> `FAIL`).
    2. Relative qualified name lookup: global `unit::pick` is int while `outer::unit::pick` is a function template ->
       inside `outer`, `flag && unit::pick<1, 2>(analogRead(14))` resolves to `outer::unit::pick` (`WARN`), whereas
       explicit global-rooted `(flag && ::unit::pick < 1, 2 > (analogRead(14)))` resolves to global int (`FAIL`).
    3. `using namespace` directive vs `using X::T;` declaration in block inside `f(bool T)`:
       - `{ using namespace other; T && Foo{analogRead(14)}; }` uses parameter `bool T` -> `WARN` (ISO C++20 [namespace.udir])
       - `{ using other::T; T&& x{analogRead(14)}; }` shadows parameter `bool T` -> `FAIL` (control case)."""
    client = _client()
    cases = [
        # 1a. Inner block `namespace b = wrong;` popped on `}` -> restores global `namespace b = bios;` -> WARN
        (
            "namespace bios { template <int A, int B> int pick(int x){ return x + A + B; } }\n"
            "namespace wrong { int pick = 0; }\n"
            "namespace b = bios;\n"
            "void setup(){}\n"
            "int f(bool flag){ WiFi.begin(s, p); { namespace b = wrong; (void)b::pick; } return flag && b::pick<1, 2>(analogRead(14)); }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # 1b. Sibling namespace `namespace other { namespace b = wrong; }` does NOT overwrite global `b = bios` -> WARN
        (
            "namespace bios { template <int A, int B> int pick(int x){ return x + A + B; } }\n"
            "namespace wrong { int pick = 0; }\n"
            "namespace b = bios;\n"
            "namespace other { namespace b = wrong; }\n"
            "void setup(){}\n"
            "int f(bool flag){ WiFi.begin(s, p); return flag && b::pick<1, 2>(analogRead(14)); }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # 1c. Control: INSIDE inner `{ namespace b = wrong; ... }`, `b::pick` is int -> comparison comma -> FAIL
        (
            "namespace bios { template <int A, int B> int pick(int x){ return x + A + B; } }\n"
            "namespace wrong { int pick = 0; }\n"
            "namespace b = bios;\n"
            "void setup(){}\n"
            "int f(bool flag){ WiFi.begin(s, p); { namespace b = wrong; return (flag && b::pick < 1, 2 > (analogRead(14))); } }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        # 2a. Relative qualified lookup inside `outer`: `outer::unit::pick` (template) beats global `unit::pick` (int) -> WARN
        (
            "namespace unit { int pick = 0; }\n"
            "namespace outer {\n"
            "  namespace unit { template <int A, int B> int pick(int x){ return x + A + B; } }\n"
            "  int f(bool flag){ WiFi.begin(s, p); return flag && unit::pick<1, 2>(analogRead(14)); }\n"
            "}\n"
            "void setup(){}\nvoid loop(){}\n",
            "WARN",
        ),
        # 2b. Control: global-rooted `::unit::pick` inside `outer` still resolves to global int -> comparison comma -> FAIL
        (
            "namespace unit { int pick = 0; }\n"
            "namespace outer {\n"
            "  namespace unit { template <int A, int B> int pick(int x){ return x + A + B; } }\n"
            "  int f(bool flag){ WiFi.begin(s, p); return (flag && ::unit::pick < 1, 2 > (analogRead(14))); }\n"
            "}\n"
            "void setup(){}\nvoid loop(){}\n",
            "FAIL",
        ),
        # 3a. Block `using namespace other;` does NOT shadow parameter `bool T` (LCA is global `""`) -> WARN
        (
            "struct Foo { Foo(int); operator bool(); };\n"
            "namespace other { using T = int; }\n"
            "void setup(){}\n"
            "void f(bool T){ WiFi.begin(s, p); { using namespace other; T && Foo{analogRead(14)}; } }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # 3b. Control: Block `using other::T;` declaration DOES shadow parameter `bool T` -> FAIL
        (
            "namespace other { using T = int; }\n"
            "void setup(){}\n"
            "void f(bool T){ WiFi.begin(s, p); (void)T; { using other::T; T&& x{analogRead(14)}; } }\n"
            "void loop(){}\n",
            "FAIL",
        ),
    ]
    for code_cpp, exp_st in cases:
        pid_c = _new_project(client, code=code_cpp, symptom="round21 cpp iso lookup", board_type="ESP32-WROOM-32")
        rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
        got_st = next(f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_cpp}"


def test_codex_round22_regressions_spaced_colons_anon_namespace_and_cv_qualified_global_type() -> None:
    """Cover all 4 Codex Round 22 counterexamples + CV/storage-qualified & anonymous-ns controls (all valid C++20):
    1. Major #3.1: `namespace b = :: wrong;` (space after `::`) creates the local alias (`FAIL`);
       `namespace { namespace b = wrong; }` keeps its own anonymous scope without overwriting global `b = bios`
       so `flag && ::b::pick<1, 2>(analogRead(14))` stays `WARN`, while inside `namespace { ... }` unqualified `LocalT&&` works.
    2. Major #3.2: `const ::unit::T&& x{analogRead(14)};`, `volatile ::unit::T&&`, `static ::unit::T&&`, and
       `const ::std::pair<int,int>&& p(...)` stop backward scan at decl-specifier keywords and report `FAIL`.
    3. Major #3.3: `{ using namespace :: other; T&& x{analogRead(14)}; }` (space after `::`) activates the
       LCA using-directive and reports `FAIL`."""
    client = _client()
    cases = [
        # 1a. Inner `namespace b = :: wrong;` with space after `::` -> binds `b` to `wrong` (int) -> FAIL
        (
            "namespace bios { template <int A, int B> int pick(int x){ return x + A + B; } }\n"
            "namespace wrong { int pick = 0; }\n"
            "namespace b = bios;\n"
            "void setup(){}\n"
            "int f(bool flag){ WiFi.begin(s, p); { namespace b = :: wrong; return (flag && b::pick < 1, 2 > (analogRead(14))); } }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        # 1b. Anonymous `namespace { namespace b = wrong; }` does NOT overwrite global `b = bios` -> `::b::pick` stays WARN
        (
            "namespace bios { template <int A, int B> int pick(int x){ return x + A + B; } }\n"
            "namespace wrong { int pick = 0; }\n"
            "namespace b = bios;\n"
            "namespace { namespace b = wrong; }\n"
            "void setup(){}\n"
            "int f(bool flag){ WiFi.begin(s, p); return flag && ::b::pick<1, 2>(analogRead(14)); }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # 1c. Control: type defined ONLY in anonymous namespace is still visible via implicit using-directive -> FAIL
        (
            "namespace { using LocalT = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        # 2a-2d. CV/storage-qualified global-rooted rvalue-ref declarations -> FAIL
        (
            "namespace unit { using T = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::unit::T&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "namespace unit { using T = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); volatile ::unit::T&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "namespace unit { using T = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); static ::unit::T&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::std::pair<int,int>&& p(::std::pair<int,int>{analogRead(14),0}); }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        # 3. `using namespace :: other;` with space after `::` -> activates directive -> FAIL
        (
            "namespace other { using T = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); { using namespace :: other; T&& x{analogRead(14)}; } }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        # 3b. Control: `return ::pick<1, 2>(analogRead(14))` with `return` before `::` -> WARN
        (
            "template <int A, int B> int pick(int x){ return x + A + B; }\n"
            "void setup(){}\n"
            "int f(bool flag){ WiFi.begin(s, p); int pick = 0; (void)pick; return flag && ::pick < 1, 2 > (analogRead(14)); }\n"
            "void loop(){}\n",
            "WARN",
        ),
    ]
    for code_cpp, exp_st in cases:
        pid_c = _new_project(client, code=code_cpp, symptom="round22 cpp spaced colons anon ns cv global", board_type="ESP32-WROOM-32")
        rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
        got_st = next(f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_cpp}"


def test_codex_round23_regressions_nested_inline_namespace_directives() -> None:
    """Cover Codex Round 23 Major #3.1: C++20 nested inline namespace declarations
    (`namespace api::inline v1 { using LocalT = int; }`, multi-level `namespace api::inline v1::inline v2`,
    and expanded `namespace api { inline namespace v1 { ... } }`) must preserve per-segment `inline`
    markers and register implicit `ns_using_directives` so `const ::api::LocalT&& x{analogRead(14)};`
    reports `FAIL` consistently across both nested and expanded forms."""
    client = _client()
    cases = [
        # Exact Codex Round 23 nested inline namespace reproducer -> FAIL
        (
            "namespace api::inline v1 { using LocalT = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::api::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        # Expanded equivalent -> FAIL
        (
            "namespace api { inline namespace v1 { using LocalT = int; } }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::api::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        # Multi-level nested inline namespaces (`api::inline v1::inline v2`) + leading inline (`inline namespace api::inline v1`) -> FAIL
        (
            "namespace api::inline v1::inline v2 { using LocalT = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::api::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "inline namespace api { namespace inner::inline v1 { using LocalT = int; } }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::inner::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        # Nested inline namespace with template function (`api::inline v1::pick`) -> WARN under `flag &&`
        (
            "namespace api::inline v1 { template <int A, int B> int pick(int x){ return x + A + B; } }\n"
            "void setup(){}\n"
            "int f(bool flag){ WiFi.begin(s, p); return flag && ::api::pick < 1, 2 > (analogRead(14)); }\n"
            "void loop(){}\n",
            "WARN",
        ),
    ]
    for code_cpp, exp_st in cases:
        pid_c = _new_project(client, code=code_cpp, symptom="round23 nested inline namespace", board_type="ESP32-WROOM-32")
        rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
        got_st = next(f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_cpp}"


def test_codex_round24_regressions_malformed_namespace_termination() -> None:
    """Cover Codex Round 24 Major #3.1: malformed namespace headers missing an identifier after `inline` or `::`
    (e.g. `namespace api::inline { ... }`, `namespace inline { ... }`, `namespace api::inline v1::inline { ... }`,
    `namespace api::[[maybe_unused]] { ... }`, `namespace api:: { ... }`) MUST terminate promptly without
    infinite loops in `analyze_firmware()` and `/analyze`, while valid `namespace api::inline v1` stays `FAIL`."""
    import time

    from analyzers.code_analyzer import _build_initial_symbol_env, analyze_firmware
    from context.schemas import FirmwareFileInput

    malformed_samples = [
        "namespace api::inline { using LocalT = int; }\nvoid setup(){}\nvoid f(){ WiFi.begin(s, p); const ::api::LocalT&& x{analogRead(14)}; }\nvoid loop(){}\n",
        "namespace inline { using LocalT = int; }\nvoid setup(){}\nvoid f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\nvoid loop(){}\n",
        "namespace api::inline v1::inline { using LocalT = int; }\nvoid setup(){}\nvoid f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\nvoid loop(){}\n",
        "namespace api::[[maybe_unused]] { using LocalT = int; }\nvoid setup(){}\nvoid f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\nvoid loop(){}\n",
        "namespace api:: { using LocalT = int; }\nvoid setup(){}\nvoid f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\nvoid loop(){}\n",
    ]
    client = _client()
    for sample in malformed_samples:
        t0 = time.monotonic()
        res = analyze_firmware([FirmwareFileInput(path="src/main.cpp", content=sample)], board_type="ESP32-WROOM-32")
        elapsed = time.monotonic() - t0
        assert elapsed < 1.0, f"Malformed namespace analysis took {elapsed:.3f}s:\n{sample}"
        assert isinstance(res, dict) and "adc2_reads" in res
        body_start = sample.index("void f(){") + len("void f(){")
        _, ns_envs, _, _, _ = _build_initial_symbol_env(sample, body_start)
        assert "LocalT" not in ns_envs.get("", {}), f"Malformed namespace leaked LocalT into global:\n{sample}"
        assert set(ns_envs.keys()) == {"", "std"}, f"Unexpected namespace keys {set(ns_envs)} for:\n{sample}"

        pid_m = _new_project(client, code=sample, symptom="round24 malformed inline ns", board_type="ESP32-WROOM-32")
        t1 = time.monotonic()
        r_m = client.post(f"/api/projects/{pid_m}/analyze")
        assert r_m.status_code == 200 and (time.monotonic() - t1) < 2.0
        assert next(f for f in r_m.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    valid_ctrl = (
        "namespace api::inline v1 { using LocalT = int; }\n"
        "void setup(){}\n"
        "void f(){ WiFi.begin(s, p); const ::api::LocalT&& x{analogRead(14)}; }\n"
        "void loop(){}\n"
    )
    pid_v = _new_project(client, code=valid_ctrl, symptom="round24 valid inline ns control", board_type="ESP32-WROOM-32")
    rep_v = client.post(f"/api/projects/{pid_v}/analyze").json()
    assert next(f for f in rep_v["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"


def test_codex_round25_regressions_iso_cpp20_keyword_guard_string_and_asm() -> None:
    """Cover Codex Round 25 Major #3.1: namespace name validation must use the exact ISO C++20 reserved keyword set,
    NOT `_RVALUE_REF_TYPE_KEYWORDS`:
    - Valid non-keyword identifiers (`String`, `size_t`, `uint32_t`, `final`) in `namespace api::inline <name>`
      and `namespace <name>` register normally and yield `FAIL` on `const ::api::LocalT&& x{analogRead(14)};`
      (and `const ::api::String::LocalT&& x{analogRead(14)};`).
    - Reserved ISO C++20 keywords (`asm`, `concept`, `export`, `not_eq`) in `namespace api::inline <kw>` are rejected
      cleanly without registering `api::<kw>`, implicit `api -> api::<kw>` directives, or leaking `LocalT` into global."""
    from analyzers.code_analyzer import _build_initial_symbol_env

    client = _client()
    valid_cases = [
        # Exact Codex Round 25 `String` reproducer -> FAIL
        (
            "namespace api::inline String { using LocalT = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::api::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        # Explicit qualified access through `String` (`::api::String::LocalT`) -> FAIL
        (
            "namespace api::inline String { using LocalT = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::api::String::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        # Top-level `namespace String` + other non-keyword typedefs (`size_t`, `uint32_t`) & contextual `final` -> FAIL
        (
            "namespace String { using LocalT = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const String::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "namespace api::inline size_t { using LocalT = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::api::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "namespace api::inline final { using LocalT = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::api::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
    ]
    for code_ok, exp_st in valid_cases:
        pid_ok = _new_project(client, code=code_ok, symptom="round25 valid non-keyword ns", board_type="ESP32-WROOM-32")
        rep_ok = client.post(f"/api/projects/{pid_ok}/analyze").json()
        got_st = next(f for f in rep_ok["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_ok}"

    # Invalid ISO C++20 reserved keywords (`asm`, `concept`, `export`, `not_eq`) MUST NOT register `api::<kw>` or leak `LocalT`!
    for kw in ("asm", "concept", "export", "not_eq"):
        bad_code = (
            f"namespace api::inline {kw} {{ using LocalT = int; }}\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::api::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n"
        )
        body_start = bad_code.index("void f(){") + len("void f(){")
        _, ns_envs, ns_udirs, _, _ = _build_initial_symbol_env(bad_code, body_start)
        assert f"api::{kw}" not in ns_envs, f"Reserved keyword namespace api::{kw} should be rejected"
        assert f"api::{kw}" not in ns_udirs.get("api", []), f"Implicit using directive for api::{kw} should be rejected"
        assert "LocalT" not in ns_envs.get("", {}), f"Malformed namespace body leaked LocalT into global for {kw}"

        pid_bad = _new_project(client, code=bad_code, symptom=f"round25 invalid keyword ns {kw}", board_type="ESP32-WROOM-32")
        r_bad = client.post(f"/api/projects/{pid_bad}/analyze")
        assert r_bad.status_code == 200
        # Because `api::<kw>` was rejected, `::api::LocalT` is NOT a known type (no false type registration).
        assert next(f for f in r_bad.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"


def test_codex_round26_regressions_malformed_ns_isolation_truncated_alias_and_scoped_attrs() -> None:
    """Cover all 3 Codex Round 26 items:
    1. Malformed namespace headers (`namespace api:: { using LocalT = int; }`, `namespace api::[[maybe_unused]] { ... }`,
       `namespace [[gnu::visibility("default")]] api::v1 { ... }`, `[[maybe_unused]] namespace String { ... }`)
       terminate promptly, skip their balanced body without leaking `LocalT` into global `""`, and yield `WARN` on `const ::LocalT&&`.
    2. Truncated namespace aliases (`namespace Alias = ::api::;` at BOTH global and function-local scope, plus `inline namespace Alias = ::api;`)
       are rejected cleanly (no `Alias` registered -> `WARN`), while complete `namespace Alias = ::api;` stays `FAIL`.
    3. Valid C++20 scoped attributes (`namespace [[gnu::visibility("default")]] String { ... }`,
       `inline namespace [[gnu::visibility("default")]] String { ... }`, `namespace [[gnu::visibility("default")]] { ... }`,
       `namespace [[using gnu: visibility("default")]] String { ... }`) parse attributes before splitting `::` and yield `FAIL`."""
    import time

    from analyzers.code_analyzer import _build_initial_symbol_env

    client = _client()

    # 1. Malformed namespace headers MUST NOT leak `LocalT` into global `""` -> HTTP 200 WARN on `const ::LocalT&&`
    malformed_headers = [
        "namespace api:: { using LocalT = int; }",
        "namespace api::[[maybe_unused]] { using LocalT = int; }",
        'namespace [[gnu::visibility("default")]] api::v1 { using LocalT = int; }',
        "[[maybe_unused]] namespace String { using LocalT = int; }",
    ]
    for hdr in malformed_headers:
        code_bad = (
            f"{hdr}\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n"
        )
        t0 = time.monotonic()
        body_start = code_bad.index("void f(){") + len("void f(){")
        _, ns_envs, _, _, _ = _build_initial_symbol_env(code_bad, body_start)
        assert (time.monotonic() - t0) < 1.0
        assert "LocalT" not in ns_envs.get("", {}), f"Malformed namespace leaked LocalT into global:\n{hdr}"
        assert set(ns_envs.keys()) == {"", "std"}, f"Malformed namespace registered unexpected namespace keys {set(ns_envs)}:\n{hdr}"

        pid_b = _new_project(client, code=code_bad, symptom="round26 malformed ns no leak", board_type="ESP32-WROOM-32")
        r_b = client.post(f"/api/projects/{pid_b}/analyze")
        assert r_b.status_code == 200
        assert next(f for f in r_b.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # 2. Truncated namespace alias (`::api::;`) rejected at BOTH global & local scope -> WARN; valid complete alias -> FAIL
    alias_cases = [
        # Global truncated alias -> WARN (and `Alias` NOT in global env)
        (
            "namespace api { using LocalT = int; }\n"
            "namespace Alias = ::api::;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "WARN",
            False,
        ),
        # Global `inline namespace Alias = ::api;` -> WARN
        (
            "namespace api { using LocalT = int; }\n"
            "inline namespace Alias = ::api;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "WARN",
            False,
        ),
        # Local truncated alias -> WARN
        (
            "namespace api { using LocalT = int; }\n"
            "void setup(){}\n"
            "void f(){ namespace Alias = ::api::; WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "WARN",
            False,
        ),
        # Global valid complete alias control -> FAIL
        (
            "namespace api { using LocalT = int; }\n"
            "namespace Alias = ::api;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
            True,
        ),
        # Local valid complete alias control -> FAIL
        (
            "namespace api { using LocalT = int; }\n"
            "void setup(){}\n"
            "void f(){ namespace Alias = ::api; WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
            False,
        ),
    ]
    for code_al, exp_st, expect_global_alias in alias_cases:
        body_start = code_al.index("void f(){") + len("void f(){")
        _, ns_envs, _, _, _ = _build_initial_symbol_env(code_al, body_start)
        assert ("Alias" in ns_envs.get("", {})) == expect_global_alias, f"Global Alias mismatch for:\n{code_al}"
        pid_a = _new_project(client, code=code_al, symptom="round26 namespace alias validation", board_type="ESP32-WROOM-32")
        rep_a = client.post(f"/api/projects/{pid_a}/analyze").json()
        got_st = next(f for f in rep_a["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_al}"

    # 3. Valid C++20 scoped attributes on namespaces -> register cleanly & yield FAIL
    scoped_attr_cases = [
        (
            'namespace [[gnu::visibility("default")]] String { using LocalT = int; }\n'
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::String::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            'inline namespace [[gnu::visibility("default")]] String { using LocalT = int; }\n'
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            'namespace [[gnu::visibility("default")]] { using LocalT = int; }\n'
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            'namespace [[using gnu: visibility("default")]] String { using LocalT = int; }\n'
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::String::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
    ]
    for code_sa, exp_st in scoped_attr_cases:
        pid_s = _new_project(client, code=code_sa, symptom="round26 scoped namespace attr", board_type="ESP32-WROOM-32")
        rep_s = client.post(f"/api/projects/{pid_s}/analyze").json()
        got_st = next(f for f in rep_s["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_sa}"


def test_codex_round27_regressions_alias_brace_local_attr_and_spaced_attr_tokens() -> None:
    """Cover all 3 Codex Round 27 items:
    1. Malformed `namespace Alias = ::api { using LocalT = int; }` (and chained `= ... {`) skips its balanced `{ ... }` body
       without registering `Alias` or leaking `LocalT` into global `""`, yielding HTTP 200 `WARN` on `const ::LocalT&&`.
    2. Function-local leading attributes/alignas before `namespace Alias = ::api;` (`[[maybe_unused]]`, `[ [maybe_unused] ]`,
       `alignas(8)`) are rejected just like global scope -> HTTP 200 `WARN` on `const Alias::LocalT&&`.
    3. Whitespace- and comment-separated C++20 attribute bracket tokens (`namespace [ [gnu::visibility("default")] ] String`,
       `namespace [/*c*/[gnu::visibility("default")]/*c*/] String`, `namespace [ [ ] ] String`,
       `inline namespace [ [gnu::visibility("default")] ] String`) parse cleanly -> HTTP 200 `FAIL`."""
    from analyzers.code_analyzer import _build_initial_symbol_env

    client = _client()

    # 1. Malformed alias followed by `{ ... }` MUST NOT register Alias or leak LocalT into global -> WARN
    for bad_alias_block in (
        "namespace api {}\nnamespace Alias = ::api { using LocalT = int; }\n",
        "namespace api {}\ninline namespace Alias = ::api { using LocalT = int; }\n",
        "namespace api {}\nnamespace Alias = ::api = ::api { using LocalT = int; }\n",
    ):
        code_ab = (
            f"{bad_alias_block}"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n"
        )
        body_start = code_ab.index("void f(){") + len("void f(){")
        _, ns_envs, _, _, _ = _build_initial_symbol_env(code_ab, body_start)
        assert "LocalT" not in ns_envs.get("", {}), f"Malformed alias block leaked LocalT:\n{bad_alias_block}"
        assert "Alias" not in ns_envs.get("", {}), f"Malformed alias block registered Alias:\n{bad_alias_block}"
        pid_ab = _new_project(client, code=code_ab, symptom="round27 alias brace no leak", board_type="ESP32-WROOM-32")
        rep_ab = client.post(f"/api/projects/{pid_ab}/analyze").json()
        assert next(f for f in rep_ab["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # 2. Local leading attributes/alignas before `namespace Alias = ::api;` rejected -> WARN
    for local_attr_prefix in ("[[maybe_unused]]", "[ [maybe_unused] ]", "alignas(8)"):
        code_la = (
            "namespace api { using LocalT = int; }\n"
            "void setup(){}\n"
            f"void f(){{ {local_attr_prefix} namespace Alias = ::api; WiFi.begin(s, p); const Alias::LocalT&& x{{analogRead(14)}}; }}\n"
            "void loop(){}\n"
        )
        pid_la = _new_project(client, code=code_la, symptom="round27 local attr before ns alias", board_type="ESP32-WROOM-32")
        rep_la = client.post(f"/api/projects/{pid_la}/analyze").json()
        assert next(f for f in rep_la["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # 3. Spaced & comment-separated `[ [ ... ] ]` C++20 attribute bracket tokens -> FAIL
    spaced_attr_cases = [
        (
            'namespace [ [gnu::visibility("default")] ] String { using LocalT = int; }\n'
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::String::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            'namespace [/*c*/[gnu::visibility("default")]/*c*/] String { using LocalT = int; }\n'
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::String::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "namespace [ [ ] ] String { using LocalT = int; }\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::String::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            'inline namespace [ [gnu::visibility("default")] ] String { using LocalT = int; }\n'
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            'namespace [ [gnu::visibility("default")] ] { using LocalT = int; }\n'
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
    ]
    for code_sp, exp_st in spaced_attr_cases:
        pid_sp = _new_project(client, code=code_sp, symptom="round27 spaced attr brackets", board_type="ESP32-WROOM-32")
        rep_sp = client.post(f"/api/projects/{pid_sp}/analyze").json()
        got_st = next(f for f in rep_sp["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_sp}"


def test_codex_round28_regressions_class_alias_rejection_and_unclosed_brace() -> None:
    """Cover both Codex Round 28 items:
    1. `namespace Alias = ::Types;` and `namespace Alias = ::api::Types;` (plus `using namespace ::Types;`) MUST be rejected
       at both global and function-local scope when the target is a `struct`/`class`/`union`/`enum`, NOT a real namespace
       (`WARN`), while valid direct member lookup (`::Types::LocalT`, `Alias::Types::LocalT` via `namespace Alias = ::api;`)
       keeps returning `FAIL`.
    2. Unclosed `{` on malformed alias or malformed namespace header (`namespace Alias = ::api { using LocalT = int;`
       at global scope AND nested inside `namespace outer { ... }`) stops prefix scanning cleanly without leaking
       `LocalT` into global `""` or `outer`, yielding HTTP 200 `WARN`."""
    from analyzers.code_analyzer import _build_initial_symbol_env

    client = _client()

    # 1a. Reject namespace alias & using-namespace targeting struct/class (global, local, nested) -> WARN
    class_alias_rejected = [
        # Global alias -> struct Types
        (
            "struct Types { using LocalT = int; };\n"
            "namespace Alias = ::Types;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # Local alias -> struct Types
        (
            "struct Types { using LocalT = int; };\n"
            "void setup(){}\n"
            "void f(){ namespace Alias = ::Types; WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # Global alias -> nested ::api::Types
        (
            "namespace api { struct Types { using LocalT = int; }; }\n"
            "namespace Alias = ::api::Types;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # Local alias -> nested ::api::Types
        (
            "namespace api { struct Types { using LocalT = int; }; }\n"
            "void setup(){}\n"
            "void f(){ namespace Alias = ::api::Types; WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # Local `using namespace ::Types;` targeting struct -> WARN
        (
            "struct Types { using LocalT = int; };\n"
            "void setup(){}\n"
            "void f(){ using namespace ::Types; WiFi.begin(s, p); const LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # 1b. Valid controls: direct `::Types::LocalT` AND `namespace Alias = ::api; Alias::Types::LocalT` -> FAIL!
        (
            "struct Types { using LocalT = int; };\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::Types::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "namespace api { struct Types { using LocalT = int; }; }\n"
            "namespace Alias = ::api;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::Types::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
    ]
    for code_ca, exp_st in class_alias_rejected:
        body_start = code_ca.index("void f(){") + len("void f(){")
        _, ns_envs, _, _, _ = _build_initial_symbol_env(code_ca, body_start)
        if exp_st == "WARN":
            assert "Alias" not in ns_envs.get("", {}), f"Class-targeted Alias should not be registered:\n{code_ca}"
        pid_ca = _new_project(client, code=code_ca, symptom="round28 class alias check", board_type="ESP32-WROOM-32")
        rep_ca = client.post(f"/api/projects/{pid_ca}/analyze").json()
        got_st = next(f for f in rep_ca["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_ca}"

    # 2. Unclosed `{` on malformed alias or malformed namespace header (global AND nested inside `namespace outer`) -> NO leak & WARN!
    unclosed_cases = [
        (
            "namespace api {}\n"
            "namespace Alias = ::api { using LocalT = int;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "",
        ),
        (
            "namespace api {}\n"
            "namespace outer {\n"
            "namespace Alias = ::api { using LocalT = int;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::outer::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "outer",
        ),
        (
            "namespace outer {\n"
            "namespace api:: { using LocalT = int;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::outer::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "outer",
        ),
    ]
    for code_uc, check_ns in unclosed_cases:
        body_start = code_uc.index("void f(){") + len("void f(){")
        _, ns_envs, _, _, _ = _build_initial_symbol_env(code_uc, body_start)
        assert "LocalT" not in ns_envs.get("", {}), f"Unclosed malformed block leaked LocalT into global:\n{code_uc}"
        assert "LocalT" not in ns_envs.get(check_ns, {}), f"Unclosed malformed block leaked LocalT into {check_ns}:\n{code_uc}"
        pid_uc = _new_project(client, code=code_uc, symptom="round28 unclosed brace no leak", board_type="ESP32-WROOM-32")
        r_uc = client.post(f"/api/projects/{pid_uc}/analyze")
        assert r_uc.status_code == 200
        assert next(f for f in r_uc.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"


def test_codex_round29_regressions_unqual_ns_lookup_and_class_body_namespaces() -> None:
    """Cover both Codex Round 29 items:
    1. ISO C++20 unqualified single-segment namespace-name lookup (`namespace Alias = Types;` and `using namespace Types;`,
       at namespace scope AND inside functions) MUST ignore a same-named inner `struct Types {}` and find the enclosing/global
       `namespace Types { using LocalT = int; }` -> HTTP 200 `FAIL` (while multi-segment `namespace Alias = Types::Sub;`
       where `outer::Types` is a struct stays `WARN` matching GCC).
    2. Illegal namespace definitions, namespace aliases, and `using namespace` directives inside a `struct`/`class` body
       (`struct Types { namespace Inner { using LocalT = int; } };`, `struct Types { namespace Alias = ::api; };`,
       `struct Types { using namespace api; };`) MUST be rejected without registering `Types::Inner` or leaking `LocalT`
       -> HTTP 200 `WARN` (while a member function body `struct Types { void f(){ namespace Alias = ::api; ... } };` stays `FAIL`)."""
    from analyzers.code_analyzer import _build_initial_symbol_env

    client = _client()

    # 1. Inner `struct Types` must NOT hide outer/global `namespace Types` for single-segment namespace-name lookup!
    unqual_ns_cases = [
        # Namespace-scope `namespace Alias = Types;` inside `outer` -> FAIL
        (
            "namespace Types { using LocalT = int; }\n"
            "namespace outer { struct Types {}; namespace Alias = Types;\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; } }\n"
            "void setup(){}\nvoid loop(){}\n",
            "FAIL",
        ),
        # Namespace-scope `using namespace Types;` inside `outer` -> FAIL
        (
            "namespace Types { using LocalT = int; }\n"
            "namespace outer { struct Types {}; using namespace Types;\n"
            "void f(){ WiFi.begin(s, p); const LocalT&& x{analogRead(14)}; } }\n"
            "void setup(){}\nvoid loop(){}\n",
            "FAIL",
        ),
        # Function-scope `namespace Alias = Types;` inside `outer::f` -> FAIL
        (
            "namespace Types { using LocalT = int; }\n"
            "namespace outer { struct Types {};\n"
            "void f(){ namespace Alias = Types; WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; } }\n"
            "void setup(){}\nvoid loop(){}\n",
            "FAIL",
        ),
        # Function-scope `using namespace Types;` inside `outer::f` -> FAIL
        (
            "namespace Types { using LocalT = int; }\n"
            "namespace outer { struct Types {};\n"
            "void f(){ using namespace Types; WiFi.begin(s, p); const LocalT&& x{analogRead(14)}; } }\n"
            "void setup(){}\nvoid loop(){}\n",
            "FAIL",
        ),
        # Control: multi-segment `namespace Alias = Types::Sub;` finds `outer::struct Types` first -> GCC rejects -> WARN
        (
            "namespace Types { namespace Sub { using LocalT = int; } }\n"
            "namespace outer { struct Types {}; namespace Alias = Types::Sub;\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; } }\n"
            "void setup(){}\nvoid loop(){}\n",
            "WARN",
        ),
    ]
    for code_u, exp_st in unqual_ns_cases:
        pid_u = _new_project(client, code=code_u, symptom="round29 unqual ns lookup", board_type="ESP32-WROOM-32")
        rep_u = client.post(f"/api/projects/{pid_u}/analyze").json()
        got_st = next(f for f in rep_u["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_u}"

    # 2. Reject namespace definitions / aliases / using-directives directly inside a class/struct body!
    class_body_rejected = [
        (
            "struct Types { namespace Inner { using LocalT = int; } };\n"
            "namespace Alias = ::Types::Inner;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "Types::Inner",
        ),
        (
            "namespace api { using LocalT = int; }\n"
            "struct Types { namespace Alias = ::api; };\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::Types::Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            None,
        ),
        (
            "namespace api { using LocalT = int; }\n"
            "struct Types { using namespace api; };\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::Types::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            None,
        ),
    ]
    for code_cb, forbidden_ns in class_body_rejected:
        body_start = code_cb.index("void f(){") + len("void f(){")
        _, ns_envs, ns_udirs, _, _ = _build_initial_symbol_env(code_cb, body_start)
        if forbidden_ns:
            assert forbidden_ns not in ns_envs, f"Class-body namespace {forbidden_ns} should not be registered"
        assert "LocalT" not in ns_envs.get("Types", {}), f"Class-body malformed namespace leaked LocalT into Types:\n{code_cb}"
        assert "Alias" not in ns_envs.get("Types", {}), f"Class-body namespace alias should be rejected:\n{code_cb}"
        assert not ns_udirs.get("Types"), f"Class-body using namespace should be rejected:\n{code_cb}"
        pid_cb = _new_project(client, code=code_cb, symptom="round29 class body namespace rejected", board_type="ESP32-WROOM-32")
        rep_cb = client.post(f"/api/projects/{pid_cb}/analyze").json()
        assert next(f for f in rep_cb["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # Control: valid namespace alias inside a member function body -> FAIL!
    valid_mem_fn = (
        "namespace api { using LocalT = int; }\n"
        "struct Types { void f(){ namespace Alias = ::api; WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; } };\n"
        "void setup(){}\nvoid loop(){}\n"
    )
    pid_mf = _new_project(client, code=valid_mem_fn, symptom="round29 member fn valid alias", board_type="ESP32-WROOM-32")
    rep_mf = client.post(f"/api/projects/{pid_mf}/analyze").json()
    assert next(f for f in rep_mf["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"


def test_codex_round30_regressions_typedef_and_unnamed_struct_type_bodies() -> None:
    """Cover Codex Round 30 Major: `typedef struct Types { ... } Types;`, `typedef struct { ... } Types;`,
    and unnamed `struct { ... } obj;` (plus `const`/`static`/`class`/`union`) MUST open a `type` scope so
    `_inside_type_body()` rejects illegal namespace definitions, namespace aliases, and `using namespace` directives
    inside them without leaking into global scope (`WARN`), while valid `typedef struct { using LocalT = int; } MyAlias;`
    member lookup stays `FAIL` and `namespace Alias = ::MyAlias;` stays `WARN`."""
    from analyzers.code_analyzer import _build_initial_symbol_env

    client = _client()

    # All 4 Codex Round 30 counterexamples + extra typedef/const unnamed variants -> NO global leak & HTTP 200 WARN!
    rejected_cases = [
        # 1. `typedef struct Types { namespace Inner { using LocalT = int; } } Types;`
        (
            "typedef struct Types { namespace Inner { using LocalT = int; } } Types;\n"
            "namespace Alias = ::Inner;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
        ),
        # 2. Unnamed `struct { namespace Inner { using LocalT = int; } } obj;`
        (
            "struct { namespace Inner { using LocalT = int; } } obj;\n"
            "namespace Alias = ::Inner;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
        ),
        # 3. `typedef struct Types { namespace Alias = ::api; } Types;`
        (
            "namespace api { using LocalT = int; }\n"
            "typedef struct Types { namespace Alias = ::api; } Types;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
        ),
        # 4. Unnamed `struct { using namespace api; } obj;`
        (
            "namespace api { using LocalT = int; }\n"
            "struct { using namespace api; } obj;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
        ),
        # 5. Unnamed `typedef struct { using namespace api; } MyAlias;` + `namespace Alias = ::MyAlias;`
        (
            "namespace api { using LocalT = int; }\n"
            "typedef struct { using namespace api; } MyAlias;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
        ),
        # 6. `const struct { namespace Inner { using LocalT = int; } } obj = {};`
        (
            "const struct { namespace Inner { using LocalT = int; } } obj = {};\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::Inner::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
        ),
        # 7. `typedef struct { int v; } MyAlias; namespace Alias = ::MyAlias;` -> MyAlias is a type, not ns -> WARN
        (
            "typedef struct { int v; } MyAlias;\n"
            "namespace Alias = ::MyAlias;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
        ),
    ]
    for (code_r,) in rejected_cases:
        body_start = code_r.index("void f(){") + len("void f(){")
        _, ns_envs, ns_udirs, _, _ = _build_initial_symbol_env(code_r, body_start)
        assert "Inner" not in ns_envs, f"Illegal class-body namespace Inner leaked:\n{code_r}"
        assert "Alias" not in ns_envs.get("", {}), f"Illegal class-body Alias leaked into global:\n{code_r}"
        assert not ns_udirs.get(""), f"Illegal class-body using-directive leaked into global:\n{code_r}"
        pid_r = _new_project(client, code=code_r, symptom="round30 typedef/unnamed struct guard", board_type="ESP32-WROOM-32")
        rep_r = client.post(f"/api/projects/{pid_r}/analyze").json()
        assert next(f for f in rep_r["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # Valid controls (100% ISO C++20 -pedantic-errors clean):
    # `typedef struct { int v; } MyAlias;` & `typedef struct Types { using LocalT = int; } Types;` -> FAIL!
    for valid_td in (
        "typedef struct { int v; } MyAlias;\n"
        "void setup(){}\n"
        "void f(){ WiFi.begin(s, p); const ::MyAlias&& x{MyAlias{analogRead(14)}}; }\n"
        "void loop(){}\n",
        "typedef struct Types { using LocalT = int; } Types;\n"
        "void setup(){}\n"
        "void f(){ WiFi.begin(s, p); const ::Types::LocalT&& x{analogRead(14)}; }\n"
        "void loop(){}\n",
    ):
        pid_v = _new_project(client, code=valid_td, symptom="round30 valid typedef struct", board_type="ESP32-WROOM-32")
        rep_v = client.post(f"/api/projects/{pid_v}/analyze").json()
        assert next(f for f in rep_v["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"


def test_codex_round31_regressions_anon_struct_base_template_typedef_and_friend() -> None:
    """Cover all 4 Codex Round 31 items:
    1. Distinct unnamed `struct { ... }` declarations get unique scope keys (`<anon_type#1>`, `<anon_type#2>`),
       so `using Ready = int;` in the first unnamed struct NEVER pollutes the second unnamed struct's member function
       where `Ready && Rhs{analogRead(14)}.v` short-circuits (`WARN`).
    2. Base-clause template arguments containing `{}` (`struct Types : Base<[]{ return 1; }>`, `struct Types : Base<Opt{1}>`,
       and `Base<[]() -> int { return 1; }>`) skip `<...>` before locating the real class body `{`, so valid `::Types::LocalT`
       returns `FAIL` and illegal `namespace Inner` inside the class body is rejected cleanly (`WARN`, no global `Inner`).
    3. Different-name `typedef struct Types { using LocalT = int; } AliasT;` (plus `using AliasT = ::Types;`) shares member
       scope lookup so BOTH `::Types::LocalT` and `::AliasT::LocalT` return `FAIL`, while `namespace N = ::AliasT;` stays `WARN`.
    4. `struct Holder { friend struct Hidden; };` NEVER registers `Holder::Hidden` -> `WARN`."""
    from analyzers.code_analyzer import _build_initial_symbol_env

    client = _client()

    # 1. Two unnamed structs MUST NOT share a symbol table -> second struct sees global `constexpr bool Ready = false` -> WARN
    code_anon_iso = (
        "constexpr bool Ready = false;\n"
        "struct Rhs { int v; };\n"
        "struct { using Ready = int; } first;\n"
        "struct { void f(){ WiFi.begin(s, p); (void)(Ready && Rhs{analogRead(14)}.v); } } second;\n"
        "void setup(){}\nvoid loop(){}\n"
    )
    pid_ai = _new_project(client, code=code_anon_iso, symptom="round31 distinct anon structs", board_type="ESP32-WROOM-32")
    rep_ai = client.post(f"/api/projects/{pid_ai}/analyze").json()
    assert next(f for f in rep_ai["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # 2a. Valid base-clause template arguments containing `{}` (lambda, trailing-return lambda, NTTP braced struct) -> FAIL
    base_tmpl_valid = [
        (
            "template <auto Fn> struct Base {};\n"
            "struct Types : Base<[]{ return 1; }> { using LocalT = int; };\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::Types::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n"
        ),
        (
            "struct Opt { int v; };\n"
            "template <Opt O> struct Base {};\n"
            "struct Types : Base<Opt{1}> { using LocalT = int; };\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::Types::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n"
        ),
        (
            "template <auto Fn> struct Base {};\n"
            "struct Types : Base<[]() -> int { return 1; }> { using LocalT = int; };\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::Types::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n"
        ),
    ]
    for code_bv in base_tmpl_valid:
        pid_bv = _new_project(client, code=code_bv, symptom="round31 valid base template brace", board_type="ESP32-WROOM-32")
        rep_bv = client.post(f"/api/projects/{pid_bv}/analyze").json()
        assert next(f for f in rep_bv["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    # 2b. Illegal `namespace Inner` inside class body AFTER base-clause template `{}` -> rejected & NO global `Inner` -> WARN
    base_tmpl_invalid = [
        (
            "template <auto Fn> struct Base {};\n"
            "struct Types : Base<[]{ return 1; }> { namespace Inner { using LocalT = int; } };\n"
            "namespace Alias = ::Inner;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n"
        ),
        (
            "struct Opt { int v; };\n"
            "template <Opt O> struct Base {};\n"
            "struct Types : Base<Opt{1}> { namespace Inner { using LocalT = int; } };\n"
            "namespace Alias = ::Inner;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n"
        ),
    ]
    for code_bi in base_tmpl_invalid:
        body_start = code_bi.index("void f(){") + len("void f(){")
        _, ns_envs, _, _, _ = _build_initial_symbol_env(code_bi, body_start)
        assert "Inner" not in ns_envs, f"Base-clause template leaked Inner:\n{code_bi}"
        assert "Alias" not in ns_envs.get("", {}), f"Base-clause template registered Alias:\n{code_bi}"
        pid_bi = _new_project(client, code=code_bi, symptom="round31 base template no ns leak", board_type="ESP32-WROOM-32")
        rep_bi = client.post(f"/api/projects/{pid_bi}/analyze").json()
        assert next(f for f in rep_bi["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # 3. Different-name `typedef struct Types { using LocalT = int; } AliasT;` & `using AliasT = ::Types;`
    typedef_alias_cases = [
        (
            "typedef struct Types { using LocalT = int; } AliasT;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::AliasT::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "typedef struct Types { using LocalT = int; } AliasT;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::Types::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "typedef struct Types { using LocalT = int; } AliasT;\n"
            "namespace N = ::AliasT;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const N::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "WARN",
        ),
        (
            "struct Types { using LocalT = int; };\n"
            "using AliasT = ::Types;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const ::AliasT::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "struct Types { using LocalT = int; };\n"
            "using AliasT = ::Types;\n"
            "namespace N = ::AliasT;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const N::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "WARN",
        ),
    ]
    for code_ta, exp_st in typedef_alias_cases:
        pid_ta = _new_project(client, code=code_ta, symptom="round31 typedef/using alias member lookup", board_type="ESP32-WROOM-32")
        rep_ta = client.post(f"/api/projects/{pid_ta}/analyze").json()
        got_st = next(f for f in rep_ta["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_ta}"

    # 4. `struct Holder { friend struct Hidden; };` MUST NOT register `Holder::Hidden` -> WARN!
    code_friend = (
        "struct Holder { friend struct Hidden; };\n"
        "void setup(){}\n"
        "void f(){ WiFi.begin(s, p); const ::Holder::Hidden&& x{analogRead(14)}; }\n"
        "void loop(){}\n"
    )
    body_start_f = code_friend.index("void f(){") + len("void f(){")
    _, ns_envs_f, _, _, _ = _build_initial_symbol_env(code_friend, body_start_f)
    assert "Hidden" not in ns_envs_f.get("Holder", {}), "friend struct Hidden should NOT register Holder::Hidden"
    pid_fr = _new_project(client, code=code_friend, symptom="round31 friend struct not member", board_type="ESP32-WROOM-32")
    rep_fr = client.post(f"/api/projects/{pid_fr}/analyze").json()
    assert next(f for f in rep_fr["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"


def test_codex_round32_regressions_func_span_lt_template_base_shadow_and_local_using() -> None:
    """Cover all 4 Codex Round 32 Major items:
    1. Default-arg `<` inside `void f(bool enabled = 1 < 2)` followed by `constexpr bool marker = 2 > 1;` MUST NOT pair
       `<` and `>` across `f`, so `f` stays indexed and unconditional ADC2 read after `WiFi.begin` stays `FAIL`.
    2. `template <class T> struct Types : Base<[]() -> int { return 1; }> { namespace Inner { using LocalT = int; } };`
       reuses `_parse_tag_type_header` to skip base-clause template `{}` and rejects illegal `namespace Inner` -> `WARN`
       (no global `Inner`/`Alias`), while valid `::Types<int>::LocalT` returns `FAIL`.
    3. Multi-segment `namespace Alias = Root::Sub;` inside `namespace outer { using Root = ::Fake; ... }` (or function-local
       `using Root = ::Fake;`) resolves inner class alias `Root -> Fake` first, then rejects non-namespace `Fake::Sub` -> `WARN`,
       while single-segment `namespace Alias = Root;` and non-class `using Root = int; namespace Alias = Root::Sub;` keep `FAIL`.
    4. Function-local `using AliasT = ::Types;` (plus chained `using B = A;`, `typedef ::Types AliasT;`) records block-scoped
       `local_type_aliases` so `const AliasT::LocalT&& x{analogRead(14)};` yields `FAIL` inside its block and `WARN` outside."""
    from analyzers.code_analyzer import _build_initial_symbol_env

    client = _client()

    # 1. Default arg `1 < 2` + trailing `2 > 1` MUST NOT swallow `void f(...)` -> FAIL
    code_lt = (
        "void setup(){}\n"
        "void f(bool enabled = 1 < 2){ (void)enabled; WiFi.begin(s, p); (void)analogRead(14); }\n"
        "constexpr bool marker = 2 > 1;\n"
        "void loop(){}\n"
    )
    pid_lt = _new_project(client, code=code_lt, symptom="round32 func default arg lt/gt", board_type="ESP32-WROOM-32")
    rep_lt = client.post(f"/api/projects/{pid_lt}/analyze").json()
    assert next(f for f in rep_lt["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    # 2a. Class template with trailing-return lambda base + illegal `namespace Inner` -> NO leak & WARN
    code_tb_bad = (
        "template <auto Fn> struct Base {};\n"
        "template <class T> struct Types : Base<[]() -> int { return 1; }> { namespace Inner { using LocalT = int; } };\n"
        "namespace Alias = ::Inner;\n"
        "void setup(){}\n"
        "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
        "void loop(){}\n"
    )
    body_start_tb = code_tb_bad.index("void f(){") + len("void f(){")
    _, ns_envs_tb, _, _, _ = _build_initial_symbol_env(code_tb_bad, body_start_tb)
    assert "Inner" not in ns_envs_tb and "Alias" not in ns_envs_tb.get("", {})
    pid_tb1 = _new_project(client, code=code_tb_bad, symptom="round32 template base no ns leak", board_type="ESP32-WROOM-32")
    rep_tb1 = client.post(f"/api/projects/{pid_tb1}/analyze").json()
    assert next(f for f in rep_tb1["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # 2b. Valid class template with trailing-return lambda base -> `::Types<int>::LocalT` -> FAIL
    code_tb_ok = (
        "template <auto Fn> struct Base {};\n"
        "template <class T> struct Types : Base<[]() -> int { return 1; }> { using LocalT = int; };\n"
        "void setup(){}\n"
        "void f(){ WiFi.begin(s, p); const ::Types<int>::LocalT&& x{analogRead(14)}; }\n"
        "void loop(){}\n"
    )
    pid_tb2 = _new_project(client, code=code_tb_ok, symptom="round32 template base valid", board_type="ESP32-WROOM-32")
    rep_tb2 = client.post(f"/api/projects/{pid_tb2}/analyze").json()
    assert next(f for f in rep_tb2["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    # 3. Multi-segment `Root::Sub` shadowed by class alias `using Root = ::Fake;` (namespace & local) vs single-seg & `using Root = int;`
    shadow_cases = [
        # Namespace-scope `using Root = ::Fake; namespace Alias = Root::Sub;` -> WARN
        (
            "struct Fake { struct Sub { using LocalT = int; }; };\n"
            "namespace Root { namespace Sub { using LocalT = int; } }\n"
            "namespace outer { using Root = ::Fake; namespace Alias = Root::Sub;\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; } }\n"
            "void setup(){}\nvoid loop(){}\n",
            "WARN",
        ),
        # Local `using Root = ::Fake; namespace Alias = Root::Sub;` -> WARN
        (
            "struct Fake { struct Sub { using LocalT = int; }; };\n"
            "namespace Root { namespace Sub { using LocalT = int; } }\n"
            "void setup(){}\n"
            "void f(){ using Root = ::Fake; namespace Alias = Root::Sub; WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # Control: single-segment `using Root = ::Fake; namespace Alias = Root;` ignores class alias -> FAIL
        (
            "struct Fake {};\n"
            "namespace Root { using LocalT = int; }\n"
            "namespace outer { using Root = ::Fake; namespace Alias = Root;\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; } }\n"
            "void setup(){}\nvoid loop(){}\n",
            "FAIL",
        ),
        # Control: non-class `using Root = int; namespace Alias = Root::Sub;` ignores non-class alias -> FAIL
        (
            "namespace Root { namespace Sub { using LocalT = int; } }\n"
            "namespace outer { using Root = int; namespace Alias = Root::Sub;\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; } }\n"
            "void setup(){}\nvoid loop(){}\n",
            "FAIL",
        ),
    ]
    for code_sh, exp_st in shadow_cases:
        pid_sh = _new_project(client, code=code_sh, symptom="round32 multi-seg alias shadow", board_type="ESP32-WROOM-32")
        rep_sh = client.post(f"/api/projects/{pid_sh}/analyze").json()
        got_st = next(f for f in rep_sh["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_sh}"

    # 4. Function-local `using AliasT = ::Types;` (direct, chained, typedef, and block-scoped isolation)
    local_alias_cases = [
        (
            "struct Types { using LocalT = int; };\n"
            "void setup(){}\n"
            "void f(){ using AliasT = ::Types; WiFi.begin(s, p); const AliasT::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "struct Types { using LocalT = int; };\n"
            "void setup(){}\n"
            "void f(){ using A = ::Types; using B = A; WiFi.begin(s, p); const B::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "struct Types { using LocalT = int; };\n"
            "void setup(){}\n"
            "void f(){ typedef ::Types AliasT; WiFi.begin(s, p); const AliasT::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        # Out-of-scope block-local `using AliasT = ::Types;` MUST NOT leak outside its `{ ... }` -> WARN
        (
            "struct Types { using LocalT = int; };\n"
            "void setup(){}\n"
            "void f(){ { using AliasT = ::Types; } WiFi.begin(s, p); const AliasT::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "WARN",
        ),
    ]
    for code_la, exp_st in local_alias_cases:
        pid_la = _new_project(client, code=code_la, symptom="round32 local using alias", board_type="ESP32-WROOM-32")
        rep_la = client.post(f"/api/projects/{pid_la}/analyze").json()
        got_st = next(f for f in rep_la["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_la}"


def test_codex_round33_regressions_500_guard_default_args_type_aliases_and_specializations() -> None:
    """Cover all 4 Codex Round 33 Major items:
    1. Malformed `using N::T);` (unbalanced `)`) MUST NOT throw TypeError / HTTP 500 -> returns HTTP 200 cleanly.
    2. Default-argument expressions (`void f(bool enabled = 1 < 2, bool Ready = false)` and
       `void f(int x = [] { return 1; }())`) keep `f` indexed and preserve parameter `Ready` shadowing outer `using Ready = int;`.
    3. Unified `using` & `typedef` type-alias resolution handles CV qualifiers and per-segment template args:
       `typedef ::Types<int> AliasT;` and `using AliasT = ::Outer<int>::Nested;` -> `FAIL`;
       `using Root = const ::Fake;` and `typedef ::Fake<int> Root;` shadowing `namespace Root::Sub` -> `WARN`.
    4. Primary class templates vs explicit/partial specializations keep distinct member scopes:
       `Types<void>::Ready && Rhs{analogRead(14)}.v` -> `WARN` (never overwritten by primary `using Ready = int;`),
       ambiguous partial specialization `Types<int*>::Ready` -> conservative `WARN`,
       unambiguous `Types<int>::Ready` -> `FAIL`."""
    client = _client()

    # 1. Malformed `using N::T);` MUST return HTTP 200 (NEVER HTTP 500!)
    code_500 = (
        "namespace N { using T = int; }\n"
        "void setup(){}\n"
        "void f(){ using N::T); WiFi.begin(s, p); analogRead(14); }\n"
        "void loop(){}\n"
    )
    pid_500 = _new_project(client, code=code_500, symptom="round33 malformed using no 500", board_type="ESP32-WROOM-32")
    r_500 = client.post(f"/api/projects/{pid_500}/analyze")
    assert r_500.status_code == 200

    # 2a. `void f(bool enabled = 1 < 2, bool Ready = false)` preserves parameter `Ready` shadowing outer `using Ready = int;` -> WARN
    code_p1 = (
        "using Ready = int;\n"
        "struct Rhs { int v; };\n"
        "void setup(){}\n"
        "void f(bool enabled = 1 < 2, bool Ready = false){ (void)enabled; WiFi.begin(s, p); (void)(Ready && Rhs{analogRead(14)}.v); }\n"
        "void loop(){}\n"
    )
    pid_p1 = _new_project(client, code=code_p1, symptom="round33 default arg 1 < 2 second param", board_type="ESP32-WROOM-32")
    rep_p1 = client.post(f"/api/projects/{pid_p1}/analyze").json()
    assert next(f for f in rep_p1["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "WARN"

    # 2b. `void f(int x = [] { return 1; }())` keeps `f` indexed -> unconditional ADC2 read -> FAIL
    code_p2 = (
        "void setup(){}\n"
        "void f(int x = [] { return 1; }()){ (void)x; WiFi.begin(s, p); (void)analogRead(14); }\n"
        "void loop(){}\n"
    )
    pid_p2 = _new_project(client, code=code_p2, symptom="round33 default arg lambda", board_type="ESP32-WROOM-32")
    rep_p2 = client.post(f"/api/projects/{pid_p2}/analyze").json()
    assert next(f for f in rep_p2["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    # 3. Unified `using` & `typedef` target resolution with `const` and per-segment `<...>` template args
    alias_cases = [
        (
            "template <class T> struct Types { using LocalT = int; };\n"
            "typedef ::Types<int> AliasT;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const AliasT::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "template <class T> struct Outer { struct Nested { using LocalT = int; }; };\n"
            "using AliasT = ::Outer<int>::Nested;\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const AliasT::LocalT&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "struct Fake { struct Sub { using LocalT = int; }; };\n"
            "namespace Root { namespace Sub { using LocalT = int; } }\n"
            "namespace outer { using Root = const ::Fake; namespace Alias = Root::Sub;\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; } }\n"
            "void setup(){}\nvoid loop(){}\n",
            "WARN",
        ),
        (
            "template <class T> struct Fake { struct Sub { using LocalT = int; }; };\n"
            "namespace Root { namespace Sub { using LocalT = int; } }\n"
            "namespace outer { typedef ::Fake<int> Root; namespace Alias = Root::Sub;\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; } }\n"
            "void setup(){}\nvoid loop(){}\n",
            "WARN",
        ),
    ]
    for code_al, exp_st in alias_cases:
        pid_al = _new_project(client, code=code_al, symptom="round33 unified type alias", board_type="ESP32-WROOM-32")
        rep_al = client.post(f"/api/projects/{pid_al}/analyze").json()
        got_st = next(f for f in rep_al["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_al}"

    # 4. Primary template vs explicit & partial specialization scopes
    spec_cases = [
        # Explicit specialization `Types<void>` has `static constexpr bool Ready = false;` -> short-circuit WARN!
        (
            "struct Rhs { int v; };\n"
            "template <class T> struct Types { using Ready = int; };\n"
            "template <> struct Types<void> { static constexpr bool Ready = false; };\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); (void)(Types<void>::Ready && Rhs{analogRead(14)}.v); }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # Unambiguous non-specialized builtin instantiation `Types<int>::Ready` -> primary `using Ready = int;` -> FAIL!
        (
            "template <class T> struct Types { using Ready = int; };\n"
            "template <> struct Types<void> { static constexpr bool Ready = false; };\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); const Types<int>::Ready&& x{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        # Partial specialization `Types<T*>` makes `Types<int*>::Ready` ambiguous statically -> conservative WARN!
        (
            "struct Rhs { int v; };\n"
            "template <class T> struct Types { using Ready = int; };\n"
            "template <class T> struct Types<T*> { static constexpr bool Ready = false; };\n"
            "void setup(){}\n"
            "void f(){ WiFi.begin(s, p); (void)(Types<int*>::Ready && Rhs{analogRead(14)}.v); }\n"
            "void loop(){}\n",
            "WARN",
        ),
    ]
    for code_sp, exp_st in spec_cases:
        pid_sp = _new_project(client, code=code_sp, symptom="round33 template specialization", board_type="ESP32-WROOM-32")
        rep_sp = client.post(f"/api/projects/{pid_sp}/analyze").json()
        got_st = next(f for f in rep_sp["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_sp}"


def test_codex_round34_regressions_spec_matching_opaque_shadow_generic_lambda_and_trailing_ret() -> None:
    """Cover all 4 Codex Round 34 Major items:
    1. Template specialization lookup never matches partial-spec patterns (`Types<T*>`) or scope-dependent non-builtin
       explicit specs (`Types<Item>`) by raw text -> both yield conservative HTTP 200 `WARN`.
    2. Indeterminate specialization returns `_OPAQUE_TYPE_SCOPE` so inner declarations STILL shadow outer same-named
       classes/namespaces: `N::Types<int*>::Ready` never leaks to global `Types` (`WARN`), and `using Root = Fake<int*>;`
       still shadows global `namespace Root::Sub` (`WARN`).
    3. C++20 generic lambda default argument `[]<class T = int, class U = int>() { return 1; }()` keeps its `<...>` intact
       during parameter splitting so `U` is NOT misregistered as a parameter shadowing global `using U = int;` -> `FAIL`.
    4. Trailing template return type `auto f(int x = [] { return 1; }()) -> Box<int>` skips `-> Box<int>` cleanly when
       locating `f`'s parameter list so `f` stays indexed -> `FAIL`."""
    client = _client()
    cases = [
        # 1a. `using T = int;` + `Types<T*>` must NOT text-match partial spec `Types<T*>` over explicit `Types<int*>` -> WARN
        (
            "struct Rhs { int v; };\n"
            "template <class T> struct Types { using Ready = int; };\n"
            "template <class T> struct Types<T*> { using Ready = int; };\n"
            "template <> struct Types<int*> { static constexpr bool Ready = false; };\n"
            "void setup(){}\n"
            "void f(){ using T = int; WiFi.begin(s, p); (void)(Types<T*>::Ready && Rhs{analogRead(14)}.v); }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # 1b. Scope-dependent `Item = int` vs `inner::Item = void` must NOT text-match global `Types<Item>` -> WARN
        (
            "struct Rhs { int v; };\n"
            "using Item = int;\n"
            "template <class T> struct Types { static constexpr bool Ready = false; };\n"
            "template <> struct Types<Item> { using Ready = int; };\n"
            "namespace inner { using Item = void;\n"
            "void f(){ WiFi.begin(s, p); (void)(Types<Item>::Ready && Rhs{analogRead(14)}.v); } }\n"
            "void setup(){}\nvoid loop(){}\n",
            "WARN",
        ),
        # 2a. Indeterminate `N::Types<int*>` must NOT fall out to global `Types` -> WARN
        (
            "struct Rhs { int v; };\n"
            "template <class T> struct Types { using Ready = int; };\n"
            "namespace N {\n"
            "template <class T> struct Types { using Ready = int; };\n"
            "template <class T> struct Types<T*> { static constexpr bool Ready = false; };\n"
            "void f(){ WiFi.begin(s, p); (void)(Types<int*>::Ready && Rhs{analogRead(14)}.v); }\n"
            "}\n"
            "void setup(){}\nvoid loop(){}\n",
            "WARN",
        ),
        # 2b. `using Root = Fake<int*>;` (opaque spec) STILL shadows global `namespace Root::Sub` -> WARN
        (
            "template <class T> struct Fake { struct Sub { using LocalT = int; }; };\n"
            "template <class T> struct Fake<T*> { struct Sub { using LocalT = int; }; };\n"
            "namespace Root { namespace Sub { using LocalT = int; } }\n"
            "namespace outer { using Root = Fake<int*>; namespace Alias = Root::Sub;\n"
            "void f(){ WiFi.begin(s, p); const Alias::LocalT&& x{analogRead(14)}; } }\n"
            "void setup(){}\nvoid loop(){}\n",
            "WARN",
        ),
        # 3. Generic lambda default arg `[]<class T = int, class U = int>()` must NOT shadow global `using U = int;` -> FAIL;
        #    normal array subscript comparison `arr[0] < 2, bool Ready = false` MUST still bind `Ready` -> WARN!
        (
            "using U = int;\n"
            "void setup(){}\n"
            "void f(int x = []<class T = int, class U = int>() { return 1; }()){ (void)x; WiFi.begin(s, p); const U&& y{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "constexpr int arr[1] = {1};\n"
            "struct Rhs { int v; };\n"
            "void setup(){}\n"
            "void f(bool ok = arr[0] < 2, bool Ready = false){ (void)ok; WiFi.begin(s, p); (void)(Ready && Rhs{analogRead(14)}.v); }\n"
            "void loop(){}\n",
            "WARN",
        ),
        # 4. Trailing template return type `-> Box<int>` AND `-> decltype(0)` with default-arg lambda keep `f` indexed -> FAIL
        (
            "template <class T> struct Box { T v; };\n"
            "void setup(){}\n"
            "auto f(int x = [] { return 1; }()) -> Box<int> { (void)x; WiFi.begin(s, p); return Box<int>{analogRead(14)}; }\n"
            "void loop(){}\n",
            "FAIL",
        ),
        (
            "void setup(){}\n"
            "auto f(int x = [] { return 1; }()) -> decltype(0) { (void)x; WiFi.begin(s, p); return analogRead(14); }\n"
            "void loop(){}\n",
            "FAIL",
        ),
    ]
    for code_c, exp_st in cases:
        pid_c = _new_project(client, code=code_c, symptom="round34 regressions", board_type="ESP32-WROOM-32")
        rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
        got_st = next(f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_c}"


def test_codex_round35_regressions_deep_nesting_namespace_loop_and_helper_wifi_stop() -> None:
    """Round 35 hardening regressions:
    1. Deeply nested namespaces (1,100 levels) and 200,000-char / unbalanced-bracket inputs return HTTP 200
       on BOTH `/evidence` and `/analyze` (zero RecursionError / HTTP 500) within a repeatable time budget (< 2.0s).
    2. Namespaced `Diagnostics::loop()`, out-of-line `void Diagnostics::loop()`, and overloaded `void loop(int)`
       are NOT Arduino entry points -> `WARN` (with positive `::setup()` + `::loop()` -> `FAIL` control).
    3. Intervening same-project helper functions stopping Wi-Fi (`stopRadio()` -> `WiFi.mode(WIFI_OFF)`,
       transitive `hwOff()` -> `esp_wifi_stop()`, namespaced `Radio::stop()`, end-of-setup, pre-ADC2 loop,
       and loop wrap-around) degrade conservatively to `WARN`, while conditional `if (false) stopRadio()`
       and non-stopping `logBanner()` still return `FAIL`.
    """
    import time

    client = _client()

    # 1a. 1,100 nested namespaces wrapping an empty helper (plus deeply nested Wi-Fi/ADC2) -> HTTP 200 on BOTH endpoints!
    deep_empty = ("namespace N { " * 1100) + "void helper() {}" + (" }" * 1100) + "\n"
    deep_adc2 = (
        ("namespace N { " * 1100)
        + "void helper() { WiFi.begin(s, p); analogRead(14); }"
        + (" }" * 1100)
        + "\nvoid setup(){}\nvoid loop(){}\n"
    )
    large_clean_prefix = "void setup(){ WiFi.begin(s, p); }\nvoid loop(){ "
    large_clean_suffix = "analogRead(14); }\n"
    pad_clean = ("int x = 0; " * 18170)
    large_clean = (large_clean_prefix + pad_clean + large_clean_suffix)[:200_000]
    if not large_clean.endswith(large_clean_suffix):
        keep = 200_000 - len(large_clean_prefix) - len(large_clean_suffix)
        large_clean = large_clean_prefix + (" " * keep) + large_clean_suffix
    unbal_prefix = "void setup(){ WiFi.begin(s, p); "
    unbal_suffix = "\nvoid loop(){ analogRead(14); }\n"
    large_unbalanced = unbal_prefix + ("(" * (200_000 - len(unbal_prefix) - len(unbal_suffix))) + unbal_suffix
    assert len(large_unbalanced) == 200_000

    # Round 39 Major #1 ReDoS regression: 32+ consecutive `&` + unbalanced `[` reaching 200,000 chars with `r.stop()`
    redos_prefix = (
        "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
        "void setup() {\n  Radio " + ("&" * 40) + " "
    )
    redos_suffix = "\n  r.stop(); WiFi.begin(s, p); analogRead(14);\n}\nvoid loop(){}\n"
    large_redos_amps = redos_prefix + ("[" * (200_000 - len(redos_prefix) - len(redos_suffix))) + redos_suffix
    assert len(large_redos_amps) == 200_000

    for label, payload_code, expected_rule_st in (
        ("deep_empty", deep_empty, None),
        ("deep_adc2", deep_adc2, "WARN"),
        ("large_clean", large_clean, "FAIL"),
        ("large_unbalanced", large_unbalanced, "WARN"),
        ("large_redos_amps", large_redos_amps, None),
    ):
        pid = _new_project(
            client,
            code=payload_code,
            symptom="deep/large stress",
            board_type="ESP32-WROOM-32",
            title=f"r35-{label}",
        )
        # Repeat 200,000-char wall-clock checks 3x on BOTH endpoints for repeatable < 2.0s proof
        repeats = 3 if label.startswith("large_") else 1
        an_res = None
        for rep_idx in range(repeats):
            t_ev = time.perf_counter()
            ev_res = client.post(
                f"/api/projects/{pid}/evidence",
                json={"qa_answers": {"note": f"stress-{label}-{rep_idx}"}},
            )
            ev_elapsed = time.perf_counter() - t_ev
            assert ev_res.status_code == 200, f"{label} /evidence failed with {ev_res.status_code}: {ev_res.text}"
            assert ev_elapsed < 2.0, f"{label} /evidence run {rep_idx + 1} took {ev_elapsed:.3f}s (exceeded 2.0s budget)"
            t_an = time.perf_counter()
            an_res = client.post(f"/api/projects/{pid}/analyze")
            an_elapsed = time.perf_counter() - t_an
            assert an_res.status_code == 200, f"{label} /analyze failed with {an_res.status_code}: {an_res.text}"
            assert an_elapsed < 2.0, f"{label} /analyze run {rep_idx + 1} took {an_elapsed:.3f}s (exceeded 2.0s budget)"
        assert an_res is not None
        if expected_rule_st is not None:
            got_st = next(
                f for f in an_res.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict"
            )["status"]
            assert got_st == expected_rule_st, f"{label}: expected {expected_rule_st}, got {got_st}"

    # 2 & 3. Namespaced loop(), helper Wi-Fi stops, and positive FAIL controls
    cases = [
        # Namespaced Diagnostics::loop() with empty global ::loop() -> WARN (NOT Arduino ::loop()!)
        (
            "namespace Diagnostics { void loop() { analogRead(14); } }\n"
            "void setup() { WiFi.begin(s, p); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # Out-of-line qualified void Diagnostics::loop() -> WARN
        (
            "struct Diagnostics { void loop(); };\n"
            "void Diagnostics::loop() { analogRead(14); }\n"
            "void setup() { WiFi.begin(s, p); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # Overloaded void loop(int mode) -> WARN (not Arduino void loop())
        (
            "void setup() { WiFi.begin(s, p); }\n"
            "void loop(int mode) { (void)mode; analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # Same-function intervening helper stopping Wi-Fi -> WARN
        (
            "void stopRadio() { WiFi.mode(WIFI_OFF); }\n"
            "void setup() { WiFi.begin(s, p); stopRadio(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # Transitive helper chain stopping Wi-Fi -> WARN
        (
            "void hwOff() { esp_wifi_stop(); }\n"
            "void stopRadio() { hwOff(); }\n"
            "void setup() { WiFi.begin(s, p); stopRadio(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # Namespaced helper Radio::stop() -> WARN
        (
            "namespace Radio { void stop() { WiFi.disconnect(true); } }\n"
            "void setup() { WiFi.begin(s, p); Radio::stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # setup() turns off Wi-Fi via helper before loop() reads ADC2 -> WARN
        (
            "void stopRadio() { WiFi.mode(WIFI_OFF); }\n"
            "void setup() { WiFi.begin(s, p); stopRadio(); }\n"
            "void loop() { analogRead(14); }\n",
            "WARN",
        ),
        # loop() calls stopRadio() before analogRead(14) -> WARN
        (
            "void stopRadio() { WiFi.mode(WIFI_OFF); }\n"
            "void setup() { WiFi.begin(s, p); }\n"
            "void loop() { stopRadio(); analogRead(14); }\n",
            "WARN",
        ),
        # loop() wrap-around stopped by helper after WiFi.begin -> WARN
        (
            "void stopRadio() { WiFi.mode(WIFI_OFF); }\n"
            "void setup() {}\n"
            "void loop() { analogRead(14); WiFi.begin(s, p); stopRadio(); }\n",
            "WARN",
        ),
        # Positive FAIL control 1: global ::setup() + global ::loop() proven overlap -> FAIL
        (
            "void setup() { WiFi.begin(s, p); }\n"
            "void loop() { analogRead(14); }\n",
            "FAIL",
        ),
        # Positive FAIL control 2: conditional helper stop does NOT cancel proven overlap -> FAIL
        (
            "void stopRadio() { WiFi.mode(WIFI_OFF); }\n"
            "void setup() { WiFi.begin(s, p); if (false) stopRadio(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        # Positive FAIL control 3: non-stopping helper logBanner() still proves overlap -> FAIL
        (
            "void logBanner() { Serial.println(\"ok\"); }\n"
            "void setup() { WiFi.begin(s, p); logBanner(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
    ]
    for code_c, exp_st in cases:
        pid_c = _new_project(client, code=code_c, symptom="round35 regressions", board_type="ESP32-WROOM-32")
        rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
        got_st = next(f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_c}"


def test_codex_round36_helper_conditional_stop_stays_fail() -> None:
    """Round 36 Major #1: conditional Wi-Fi stop inside a helper (`if (false) WiFi.mode(WIFI_OFF)` or
    `if (false) hwOff()`) must NEVER propagate as an unconditional stop -> `FAIL`."""
    client = _client()
    cases = [
        # Direct conditional stop inside helper -> FAIL
        (
            "void stopRadio() { if (false) WiFi.mode(WIFI_OFF); }\n"
            "void setup() { WiFi.begin(s, p); stopRadio(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        # Conditional call to unconditional stop helper inside wrapper -> FAIL
        (
            "void hwOff() { esp_wifi_stop(); }\n"
            "void stopRadio() { if (false) hwOff(); }\n"
            "void setup() { WiFi.begin(s, p); stopRadio(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        # Positive control: unconditional wrapper -> unconditional hwOff() -> WARN
        (
            "void hwOff() { esp_wifi_stop(); }\n"
            "void stopRadio() { hwOff(); }\n"
            "void setup() { WiFi.begin(s, p); stopRadio(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
    ]
    for code_c, exp_st in cases:
        pid_c = _new_project(client, code=code_c, symptom="round36 cond helper stop", board_type="ESP32-WROOM-32")
        rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
        got_st = next(f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_c}"


def test_codex_round36_qualified_namespace_helper_isolation() -> None:
    """Round 36 Major #2: same short helper name in distinct namespaces/classes (`Radio::stop` vs `Logger::stop`)
    must stay isolated so calling `Logger::stop()` or `log.stop()` never shares `Radio::stop()`'s stop effect."""
    client = _client()
    cases = [
        # Calling empty Logger::stop() while Radio::stop() stops Wi-Fi -> FAIL
        (
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Logger { void stop() {} }\n"
            "void setup() { WiFi.begin(s, p); Logger::stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        # Calling Radio::stop() directly -> WARN
        (
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Logger { void stop() {} }\n"
            "void setup() { WiFi.begin(s, p); Radio::stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # Unqualified `stop()` inside Logger resolves to Logger::stop() (empty) -> FAIL
        (
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Logger { void stop() {} void run() { WiFi.begin(s, p); stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        # `using namespace Radio;` + unqualified `stop()` -> WARN
        (
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Logger { void stop() {} }\n"
            "void setup() { using namespace Radio; WiFi.begin(s, p); stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # Distinct class member calls: `log.stop()` -> FAIL, `radio.stop()` -> WARN
        (
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "struct Logger { void stop() {} };\n"
            "void setup() { Logger log; WiFi.begin(s, p); log.stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "struct Logger { void stop() {} };\n"
            "void setup() { Radio radio; WiFi.begin(s, p); radio.stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
    ]
    for code_c, exp_st in cases:
        pid_c = _new_project(client, code=code_c, symptom="round36 qualified helper", board_type="ESP32-WROOM-32")
        rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
        got_st = next(f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_c}"


def test_codex_round36_helper_depth_bound_order_independent() -> None:
    """Round 36 Major #3: exact 8-call-edge helper propagation cap is strictly independent of definition order
    (8 edges -> WARN in both top-down & bottom-up; 9 and 10 edges -> FAIL in both top-down & bottom-up)."""
    client = _client()

    def _build_chain(edges: int, *, top_down: bool) -> str:
        # `edges` total calls from `setup()` to `h0()` which runs `WiFi.mode(WIFI_OFF)`:
        # e.g., edges=8 -> setup() -> h7() -> h6() -> ... -> h1() -> h0()
        decls = [f"void h{k}();" for k in range(edges)]
        defs = ["void h0() { WiFi.mode(WIFI_OFF); }"] + [f"void h{k}() {{ h{k - 1}(); }}" for k in range(1, edges)]
        ordered_defs = list(reversed(defs)) if top_down else defs
        return (
            "\n".join(decls)
            + "\n"
            + "\n".join(ordered_defs)
            + f"\nvoid setup() {{ WiFi.begin(s, p); h{edges - 1}(); analogRead(14); }}\nvoid loop() {{}}\n"
        )

    for edges, expected_st in ((8, "WARN"), (9, "FAIL"), (10, "FAIL")):
        for top_down in (True, False):
            code_c = _build_chain(edges, top_down=top_down)
            pid_c = _new_project(
                client,
                code=code_c,
                symptom=f"round36 depth {edges} top_down={top_down}",
                board_type="ESP32-WROOM-32",
            )
            rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
            got_st = next(
                f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict"
            )["status"]
            assert got_st == expected_st, f"edges={edges} top_down={top_down}: expected {expected_st}, got {got_st}"


def test_codex_round37_global_rooted_receiver_type_and_scoped_using_namespace() -> None:
    """Round 37 Major #1 & #2:
    1. Global-rooted object declaration `::Radio r;` inside `namespace Device` resolves strictly to global
       `::Radio::stop()` (empty -> `FAIL`) rather than `Device::Radio::stop()`, while unqualified `Radio r;`
       resolves to `Device::Radio::stop()` (`WARN`).
    2. `using namespace Logger;` inside an unrelated namespace (`namespace Diagnostics`) OR inside a closed
       `{ ... }` block inside `setup()` never leaks into `setup()`'s `using namespace Radio; stop();` (`WARN`),
       and a closed `{ using namespace Radio; }` block does NOT remain active after `}` (`FAIL`).
    """
    client = _client()
    cases = [
        # 1a. `::Radio r;` inside Device::run() binds to global empty Radio::stop() -> FAIL
        (
            "struct Radio { void stop() {} };\n"
            "namespace Device {\n"
            "  struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "  void run() { ::Radio r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "}\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        # 1b. Positive control: unqualified `Radio r;` inside Device::run() binds to Device::Radio::stop() -> WARN
        (
            "struct Radio { void stop() {} };\n"
            "namespace Device {\n"
            "  struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "  void run() { Radio r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "}\n"
            "void setup() {}\nvoid loop() {}\n",
            "WARN",
        ),
        # 1c. Round 38 Major #2: `static ::Radio r;` & `static const ::Radio& r;` keep global `::Radio::stop()`!
        #     When global `::Radio::stop()` stops Wi-Fi and `Device::Radio::stop()` is empty -> WARN;
        #     when global `::Radio::stop()` is empty and `Device::Radio::stop()` stops Wi-Fi -> FAIL!
        (
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "namespace Device {\n"
            "  struct Radio { void stop() {} };\n"
            "  void run() { static ::Radio r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "}\n"
            "void setup() {}\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "struct Radio { void stop() {} };\n"
            "namespace Device {\n"
            "  struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "  void run() { static ::Radio r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "}\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "struct Radio { void stop() const { WiFi.mode(WIFI_OFF); } };\n"
            "namespace Device {\n"
            "  struct Radio { void stop() const {} };\n"
            "  void run(const ::Radio& r) { WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "}\n"
            "void setup() {}\nvoid loop() {}\n",
            "WARN",
        ),
        # 1d. Round 39 Major #2: no-space `static::Radio r;` and `const::Radio& r` (valid C++17/20)
        #     keep global-rooted `::Radio::stop()` for both positive (`WARN`) and negative (`FAIL`) controls!
        (
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "namespace Device {\n"
            "  struct Radio { void stop() {} };\n"
            "  void run() { static::Radio r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "}\n"
            "void setup() {}\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "struct Radio { void stop() {} };\n"
            "namespace Device {\n"
            "  struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "  void run() { static::Radio r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "}\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "struct Radio { void stop() const { WiFi.mode(WIFI_OFF); } };\n"
            "namespace Device {\n"
            "  struct Radio { void stop() const {} };\n"
            "  void run(const::Radio& r) { WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "}\n"
            "void setup() {}\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "struct Radio { void stop() const {} };\n"
            "namespace Device {\n"
            "  struct Radio { void stop() const { WiFi.mode(WIFI_OFF); } };\n"
            "  void run(const::Radio& r) { WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "}\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        # 1e. Round 40 Major #1: pointer condition expression `if (enabled && r != nullptr)` (and `if (enabled && r)`,
        #     `foo(enabled && r, 1)`) must NEVER shadow real `Radio* r = &radio;` declaration!
        (
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  Radio radio;\n"
            "  Radio* r = &radio;\n"
            "  bool enabled = true;\n"
            "  WiFi.begin(s, p);\n"
            "  if (enabled && r != nullptr) { digitalRead(4); }\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  Radio radio;\n"
            "  Radio* r = &radio;\n"
            "  WiFi.begin(s, p);\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Radio { void stop() {} };\n"
            "void setup() {\n"
            "  Radio radio;\n"
            "  Radio* r = &radio;\n"
            "  bool enabled = true;\n"
            "  WiFi.begin(s, p);\n"
            "  if (enabled && r != nullptr) { digitalRead(4); }\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void check(bool ok, int n) { (void)ok; (void)n; }\n"
            "void setup() {\n"
            "  Radio radio;\n"
            "  Radio* r = &radio;\n"
            "  bool enabled = true;\n"
            "  WiFi.begin(s, p);\n"
            "  if (enabled && r) { digitalRead(4); }\n"
            "  check(enabled && r, 1);\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "WARN",
        ),
        # 1f. Round 41 Major #1: array-subscript expression `enabled && r[0].ready();` must NEVER shadow `Radio* r = &radio;`
        #     (stopping `Radio::stop()` -> WARN; empty `Radio::stop()` -> FAIL; valid array decl `Radio r[1];` -> WARN)
        (
            "struct Radio { bool ready() { return true; } void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  Radio radio;\n"
            "  Radio* r = &radio;\n"
            "  bool enabled = true;\n"
            "  WiFi.begin(s, p);\n"
            "  enabled && r[0].ready();\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Radio { bool ready() { return true; } void stop() {} };\n"
            "void setup() {\n"
            "  Radio radio;\n"
            "  Radio* r = &radio;\n"
            "  bool enabled = true;\n"
            "  WiFi.begin(s, p);\n"
            "  enabled && r[0].ready();\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "FAIL",
        ),
        # 1g. Round 41 Major #2: `if (StoppingRadio* r = &stopping) { ... }` expires at end of `if` statement!
        #     Outer `IdleRadio* r` still governs `r->stop()` AFTER the `if` -> FAIL;
        #     outer `StoppingRadio* r` with inner `if (IdleRadio* r = &idle)` still governs after `if` -> WARN;
        #     C++17 `if (int ok = 1; StoppingRadio* r = &stopping)` also expires after `if` -> FAIL!
        (
            "struct IdleRadio { void stop() {} };\n"
            "struct StoppingRadio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  IdleRadio idle;\n"
            "  StoppingRadio stopping;\n"
            "  IdleRadio* r = &idle;\n"
            "  WiFi.begin(s, p);\n"
            "  if (StoppingRadio* r = &stopping) { digitalRead(4); }\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct IdleRadio { void stop() {} };\n"
            "struct StoppingRadio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  IdleRadio idle;\n"
            "  StoppingRadio stopping;\n"
            "  StoppingRadio* r = &stopping;\n"
            "  WiFi.begin(s, p);\n"
            "  if (IdleRadio* r = &idle) { digitalRead(4); }\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct IdleRadio { void stop() {} };\n"
            "struct StoppingRadio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  IdleRadio idle;\n"
            "  StoppingRadio stopping;\n"
            "  IdleRadio* r = &idle;\n"
            "  WiFi.begin(s, p);\n"
            "  if (int ok = 1; StoppingRadio* r = &stopping) { (void)ok; digitalRead(4); }\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct IdleRadio { void stop() {} };\n"
            "struct StoppingRadio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  IdleRadio idle;\n"
            "  StoppingRadio stopping;\n"
            "  IdleRadio* r = &idle;\n"
            "  WiFi.begin(s, p);\n"
            "  for (StoppingRadio* r = &stopping; false; ) { digitalRead(4); }\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct IdleRadio { void stop() {} };\n"
            "struct StoppingRadio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  IdleRadio idle;\n"
            "  StoppingRadio stopping;\n"
            "  IdleRadio* r = &idle;\n"
            "  WiFi.begin(s, p);\n"
            "  if (StoppingRadio* r = &stopping)\n"
            "    if (true)\n"
            "      digitalRead(4);\n"
            "  else\n"
            "    digitalRead(5);\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "FAIL",
        ),
        # 2a. `using namespace Logger;` inside unrelated `namespace Diagnostics` must NOT pollute `setup()` -> WARN
        #     EVEN when preceded by a plain function definition `void idle() {}` (Round 38 Major #1)!
        (
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Logger { void stop() {} }\n"
            "namespace Diagnostics { using namespace Logger; }\n"
            "void setup() { using namespace Radio; WiFi.begin(s, p); stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Logger { void stop() {} }\n"
            "void idle() {}\n"
            "namespace Diagnostics { using namespace Logger; }\n"
            "void setup() { using namespace Radio; WiFi.begin(s, p); stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # 2b. `using namespace Logger;` inside a closed `{ ... }` block must NOT pollute following `stop()` -> WARN
        (
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Logger { void stop() {} }\n"
            "void setup() { { using namespace Logger; } using namespace Radio; WiFi.begin(s, p); stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # 2c. Closed `{ using namespace Radio; }` block expires at `}` -> following `stop()` does NOT resolve -> FAIL
        (
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "void setup() { { using namespace Radio; } WiFi.begin(s, p); stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        # 2d. Round 42: `using` / `typedef` type aliases & array-element member calls (`r[0].stop()`, `r[0]->stop()`)
        (
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "using RadioAlias = Radio;\n"
            "void setup() { RadioAlias r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "typedef Radio RadioAlias;\n"
            "void setup() { RadioAlias r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Radio { void stop() {} };\n"
            "namespace Device {\n"
            "  struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "  using GlobalRadio = ::Radio;\n"
            "  void run() { GlobalRadio r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "}\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "struct IdleRadio { void stop() {} };\n"
            "struct StoppingRadio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "namespace Diagnostics { using RadioAlias = StoppingRadio; }\n"
            "void setup() { using RadioAlias = IdleRadio; RadioAlias r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct IdleRadio { void stop() {} };\n"
            "struct StoppingRadio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  using RadioAlias = StoppingRadio;\n"
            "  RadioAlias r;\n"
            "  WiFi.begin(s, p);\n"
            "  { using RadioAlias = IdleRadio; r.stop(); }\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() { Radio r[1]; WiFi.begin(s, p); r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Radio { void stop() {} };\n"
            "void unrelatedStop() { WiFi.mode(WIFI_OFF); }\n"
            "void setup() { Radio r[1]; WiFi.begin(s, p); r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() { Radio radio; Radio* r[1] = { &radio }; WiFi.begin(s, p); r[0]->stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # 2e. Round 43: transitive alias binding at alias-definition point (never retroactively redirected by inner shadow),
        #     qualified alias chains (`Device::Receiver`), and unbalanced `(`/ `[` inside a function body -> degraded WARN
        (
            "struct Idle { void stop() {} };\n"
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  using Model = Idle;\n"
            "  using Receiver = Model;\n"
            "  {\n"
            "    using Model = Stop;\n"
            "    Receiver r;\n"
            "    WiFi.begin(s, p);\n"
            "    r.stop();\n"
            "    analogRead(14);\n"
            "  }\n"
            "}\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct Idle { void stop() {} };\n"
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  using Model = Stop;\n"
            "  typedef Model Receiver;\n"
            "  {\n"
            "    typedef Idle Model;\n"
            "    Receiver r;\n"
            "    WiFi.begin(s, p);\n"
            "    r.stop();\n"
            "    analogRead(14);\n"
            "  }\n"
            "}\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Idle { void stop() {} };\n"
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "namespace Device { using Model = Stop; using Receiver = Model; }\n"
            "void setup() { Device::Receiver r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "void setup(){ arr[WiFi.begin(s,p), analogRead(14); } void loop(){}\n",
            "WARN",
        ),
        (
            "void setup(){ int n[\nWiFi.begin(s,p); analogRead(14); } void loop(){}\n",
            "WARN",
        ),
        (
            "void setup(){ noop(WiFi.begin(s,p), analogRead(14); } void loop(){}\n",
            "WARN",
        ),
        # 2f. Round 44: interleaved delimiters (`noop({); } ...`), inner concrete type beating outer alias,
        #     labeled block governed by braceless `if`, and global/namespace-qualified array receivers (`::r[0].stop()`)
        (
            "void setup(){ noop({); } WiFi.begin(s,p); analogRead(14); }\n",
            "WARN",
        ),
        (
            "struct Idle { void stop() {} };\n"
            "using Model = Idle;\n"
            "namespace Device {\n"
            "  struct Model { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "  using Receiver = Model;\n"
            "}\n"
            "void setup() { Device::Receiver r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Idle { void stop() {} };\n"
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  Idle idle;\n"
            "  Stop stopping;\n"
            "  Stop* r = &stopping;\n"
            "  WiFi.begin(s, p);\n"
            "  if (Idle* r = &idle) marker: { digitalRead(4); }\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Idle { void stop() {} };\n"
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  Idle idle;\n"
            "  Stop stopping;\n"
            "  Idle* r = &idle;\n"
            "  WiFi.begin(s, p);\n"
            "  if (Stop* r = &stopping) marker: { digitalRead(4); }\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct Idle { void stop() {} };\n"
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "Stop r[1];\n"
            "void setup() { Idle r[1]; WiFi.begin(s, p); ::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Idle { void stop() {} };\n"
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "Idle r[1];\n"
            "void setup() { Stop r[1]; WiFi.begin(s, p); ::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct Idle { void stop() {} };\n"
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "namespace Bus { Stop r[1]; }\n"
            "void setup() { Idle r[1]; WiFi.begin(s, p); Bus::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # 2g. Round 45: relative qualified type beating outer alias (both directions), attributed label under braceless `if`,
        #     and global/nested namespace aliases on qualified array receivers (`::Alias::r[0].stop()`, `Device::Alias::r[0].stop()`)
        (
            "struct Idle { void stop() {} };\n"
            "namespace Drivers { using Model = Idle; }\n"
            "namespace Device {\n"
            "  namespace Drivers { struct Model { void stop() { WiFi.mode(WIFI_OFF); } }; }\n"
            "  using Receiver = Drivers::Model;\n"
            "}\n"
            "void setup() { Device::Receiver r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "namespace Drivers { using Model = Stop; }\n"
            "namespace Device {\n"
            "  namespace Drivers { struct Model { void stop() {} }; }\n"
            "  using Receiver = Drivers::Model;\n"
            "}\n"
            "void setup() { Device::Receiver r; WiFi.begin(s, p); r.stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct Idle { void stop() {} };\n"
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() {\n"
            "  Idle idle;\n"
            "  Stop stopping;\n"
            "  Stop* r = &stopping;\n"
            "  WiFi.begin(s, p);\n"
            "  if (Idle* r = &idle) [[likely]] marker: { digitalRead(4); }\n"
            "  r->stop();\n"
            "  analogRead(14);\n"
            "}\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Idle { void stop() {} };\n"
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "namespace Bus { Stop r[1]; }\n"
            "namespace Alias = Bus;\n"
            "void setup() { Idle r[1]; WiFi.begin(s, p); ::Alias::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Idle { void stop() {} };\n"
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "namespace Bus { Stop r[1]; }\n"
            "namespace Device { namespace Alias = Bus; }\n"
            "void setup() { Idle r[1]; WiFi.begin(s, p); Device::Alias::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Idle { void stop() {} };\n"
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "namespace Bus { Idle r[1]; }\n"
            "namespace Device { namespace Alias = Bus; }\n"
            "void setup() { Stop r[1]; WiFi.begin(s, p); Device::Alias::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        # 2h. Round 46: later-declared inner namespace NEVER hijacks an earlier relative alias (both directions + reopened positive control)
        (
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "struct Idle { void stop() {} };\n"
            "namespace Bus { namespace Drivers { Stop r[1]; } }\n"
            "namespace Device {\n"
            "  namespace Alias = Bus::Drivers;\n"
            "  namespace Bus { namespace Drivers { Idle r[1]; } }\n"
            "}\n"
            "void setup() { WiFi.begin(s, p); Device::Alias::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "struct Idle { void stop() {} };\n"
            "namespace Bus { namespace Drivers { Idle r[1]; } }\n"
            "namespace Device {\n"
            "  namespace Alias = Bus::Drivers;\n"
            "  namespace Bus { namespace Drivers { Stop r[1]; } }\n"
            "}\n"
            "void setup() { WiFi.begin(s, p); Device::Alias::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "struct Idle { void stop() {} };\n"
            "namespace Bus { namespace Drivers { Idle r[1]; } }\n"
            "namespace Device { namespace Bus { namespace Drivers { Stop r[1]; } } }\n"
            "namespace Device { namespace Alias = Bus::Drivers; }\n"
            "void setup() { WiFi.begin(s, p); Device::Alias::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # 2i. Round 47: `using namespace` via namespace alias AND transitive `using namespace` (both outer & local + negative controls)
        (
            "namespace Bus { void stopRadio() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Alias = Bus;\n"
            "using namespace Alias;\n"
            "void setup() { WiFi.begin(s, p); stopRadio(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "namespace Bus { void stopRadio() {} }\n"
            "namespace Alias = Bus;\n"
            "using namespace Alias;\n"
            "void setup() { WiFi.begin(s, p); stopRadio(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "namespace Bus { void stopRadio() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Wrapper { using namespace Bus; }\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); stopRadio(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "namespace Bus { void stopRadio() {} }\n"
            "namespace Wrapper { using namespace Bus; }\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); stopRadio(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "namespace Bus { void stopRadio() { WiFi.mode(WIFI_OFF); } }\n"
            "void setup() { namespace Alias = Bus; using namespace Alias; WiFi.begin(s, p); stopRadio(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "namespace Bus { void stopRadio() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Wrapper { using namespace Bus; }\n"
            "void setup() { using namespace Wrapper; WiFi.begin(s, p); stopRadio(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # 2j. Round 47: line-spliced `#def\` + `ine ADC_PIN 14` (LF and CRLF) MUST detect ADC2 FAIL
        (
            "#def\\\nine ADC_PIN 14\n"
            "void setup() { WiFi.begin(s, p); analogRead(ADC_PIN); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "#def\\\r\nine ADC_PIN 14\r\n"
            "void setup() { WiFi.begin(s, p); analogRead(ADC_PIN); }\r\n"
            "void loop() {}\r\n",
            "FAIL",
        ),
        # 2k. Round 48: normal C++17/20 namespace lookup via `using namespace` (both positive WARN & negative FAIL controls)
        (
            "namespace Outer { namespace Bus { void off() { WiFi.mode(WIFI_OFF); } } }\n"
            "using namespace Outer;\n"
            "using namespace Bus;\n"
            "void setup() { WiFi.begin(s, p); off(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "namespace Outer { namespace Bus { void off() {} } }\n"
            "using namespace Outer;\n"
            "using namespace Bus;\n"
            "void setup() { WiFi.begin(s, p); off(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "namespace Bus { void off() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Wrapper { using namespace Bus; }\n"
            "void setup() { WiFi.begin(s, p); Wrapper::off(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "namespace Bus { void off() {} }\n"
            "namespace Wrapper { using namespace Bus; }\n"
            "void setup() { WiFi.begin(s, p); Wrapper::off(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "namespace Outer { namespace Bus { void off() { WiFi.mode(WIFI_OFF); } } }\n"
            "void setup() { using namespace Outer; using namespace Bus; WiFi.begin(s, p); off(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "namespace Outer { namespace Bus { void off() { WiFi.mode(WIFI_OFF); } } }\n"
            "void setup() { using namespace Outer; WiFi.begin(s, p); Bus::off(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "namespace Bus { Stop r[1]; }\n"
            "namespace Wrapper { using namespace Bus; }\n"
            "void setup() { WiFi.begin(s, p); Wrapper::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        # 2l. Round 49: ISO C++17/20 `[namespace.qual]` intermediate direct-declaration shadowing (`Wrapper -> Mid -> Deep`)
        #     for functions (`Wrapper::off()`), receivers (`Wrapper::r[0].stop()`), and sub-namespaces (`Wrapper::Bus::halt()`)
        #     in BOTH positive (WARN) and negative (FAIL) directions!
        (
            "namespace Deep { void off() {} }\n"
            "namespace Mid { using namespace Deep; void off() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "void setup() { WiFi.begin(s, p); Wrapper::off(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "namespace Deep { void off() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Mid { using namespace Deep; void off() {} }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "void setup() { WiFi.begin(s, p); Wrapper::off(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "struct Idle { void stop() {} };\n"
            "namespace Deep { Idle r[1]; }\n"
            "namespace Mid { using namespace Deep; Stop r[1]; }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "void setup() { WiFi.begin(s, p); Wrapper::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "struct Idle { void stop() {} };\n"
            "namespace Deep { Stop r[1]; }\n"
            "namespace Mid { using namespace Deep; Idle r[1]; }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "void setup() { WiFi.begin(s, p); Wrapper::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
        (
            "namespace Deep { namespace Bus { void halt() {} } }\n"
            "namespace Mid { using namespace Deep; namespace Bus { void halt() { WiFi.mode(WIFI_OFF); } } }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "void setup() { WiFi.begin(s, p); Wrapper::Bus::halt(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
        (
            "namespace Deep { namespace Bus { void halt() { WiFi.mode(WIFI_OFF); } } }\n"
            "namespace Mid { using namespace Deep; namespace Bus { void halt() {} } }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "void setup() { WiFi.begin(s, p); Wrapper::Bus::halt(); analogRead(14); }\n"
            "void loop() {}\n",
            "FAIL",
        ),
    ]
    for code_c, exp_st in cases:
        pid_c = _new_project(client, code=code_c, symptom="round37 scope/receiver", board_type="ESP32-WROOM-32")
        rep_c = client.post(f"/api/projects/{pid_c}/analyze").json()
        got_st = next(f for f in rep_c["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_st == exp_st, f"Expected {exp_st}, got {got_st} for:\n{code_c}"

    # 3. Adversarial deep braceless `if` nesting (1,100 levels -> zero RecursionError, O(N) < 2.0s)
    #    and heavy repeated `f(r);` / `if (IdleRadio* r = &idle) {}` stress (strict O(N log N) < 2.0s)
    deep_if_code = (
        "struct IdleRadio { void stop() {} };\n"
        "struct StoppingRadio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
        "void setup() {\n"
        "  IdleRadio idle;\n"
        "  StoppingRadio stopping;\n"
        "  IdleRadio* r = &idle;\n"
        "  WiFi.begin(s, p);\n"
        + ("if (StoppingRadio* r = &stopping) " * 1100)
        + "digitalRead(4);\n"
        "  r->stop();\n"
        "  analogRead(14);\n"
        "}\n"
        "void loop() {}\n"
    )
    t0 = time.perf_counter()
    pid_deep = _new_project(client, code=deep_if_code, symptom="deep braceless if", board_type="ESP32-WROOM-32")
    r_deep = client.post(f"/api/projects/{pid_deep}/analyze")
    dt_deep = time.perf_counter() - t0
    assert r_deep.status_code == 200 and dt_deep < 2.0, f"deep braceless if failed: status={r_deep.status_code}, dt={dt_deep:.3f}s"
    st_deep = next(f for f in r_deep.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert st_deep == "FAIL", f"Expected FAIL after expired 1100-deep if chain, got {st_deep}"

    many_calls_code = (
        "struct IdleRadio { void stop() {} };\n"
        "struct StoppingRadio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
        "void touch(StoppingRadio* p) { (void)p; }\n"
        "void setup() {\n"
        "  IdleRadio idle;\n"
        "  StoppingRadio stopping;\n"
        "  StoppingRadio* r = &stopping;\n"
        "  WiFi.begin(s, p);\n"
        + ("touch(r);\n" * 6000)
        + ("if (IdleRadio* r = &idle) { digitalRead(4); }\n" * 1500)
        + "  r->stop();\n"
        "  analogRead(14);\n"
        "}\n"
        "void loop() {}\n"
    )
    t1 = time.perf_counter()
    pid_many = _new_project(client, code=many_calls_code, symptom="many calls perf", board_type="ESP32-WROOM-32")
    r_many = client.post(f"/api/projects/{pid_many}/analyze")
    dt_many = time.perf_counter() - t1
    assert r_many.status_code == 200 and dt_many < 2.0, f"many calls perf failed: status={r_many.status_code}, dt={dt_many:.3f}s"
    st_many = next(f for f in r_many.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert st_many == "WARN", f"Expected WARN after expired if blocks, got {st_many}"

    # 4. Round 42: 4,500 repeated member calls `r.tick();` padded to 200,000 chars MUST finish < 2.0s on BOTH
    #    /evidence and /analyze with strict O(N) LIFO receiver resolution (no O(M^2) rescanning)
    hdr_ticks = (
        "struct Radio { void tick() {} void stop() { WiFi.mode(WIFI_OFF); } };\n"
        "void setup() {\n  Radio r;\n  WiFi.begin(s, p);\n"
    )
    ticks_body = hdr_ticks + ("  r.tick();\n" * 4500) + "  r.stop();\n  analogRead(14);\n}\nvoid loop() {}\n"
    ticks_200k = ticks_body + (" " * max(0, 200_000 - len(ticks_body)))
    pid_ticks = _new_project(client, code=ticks_200k, symptom="repeated member calls perf", board_type="ESP32-WROOM-32")
    t_ev = time.perf_counter()
    r_ev = client.post(f"/api/projects/{pid_ticks}/evidence", json={"qa_answers": {"note": "perf"}})
    dt_ev = time.perf_counter() - t_ev
    assert r_ev.status_code == 200 and dt_ev < 2.0, f"4500 r.tick() /evidence failed: status={r_ev.status_code}, dt={dt_ev:.3f}s"
    t_an = time.perf_counter()
    r_an = client.post(f"/api/projects/{pid_ticks}/analyze")
    dt_an = time.perf_counter() - t_an
    assert r_an.status_code == 200 and dt_an < 2.0, f"4500 r.tick() /analyze failed: status={r_an.status_code}, dt={dt_an:.3f}s"
    st_ticks = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert st_ticks == "WARN", f"Expected WARN for 4500 r.tick() + r.stop(), got {st_ticks}"

    # 5. Round 43: 3,500 outer type aliases + 3,500 functions calling `r.tick()` padded to 200,000 chars MUST stay < 2.0s
    #    (both without stop propagation -> FAIL and with active stop propagation -> WARN)
    for label_ma, extra_stop_ma, setup_stop_ma, exp_ma in [
        ("3500_no_stop", "", "", "FAIL"),
        ("3500_with_stop", " void stop() { WiFi.mode(WIFI_OFF); }", " r.stop();", "WARN"),
    ]:
        many_aliases_code = (
            f"struct Radio {{ void tick() {{}}{extra_stop_ma} }};\nRadio r;\n"
            + "".join(f"using Type{i} = Radio;\n" for i in range(3500))
            + "".join(f"void tick{i}() {{ r.tick(); }}\n" for i in range(3500))
            + f"void setup(){{ WiFi.begin(s,p);{setup_stop_ma} analogRead(14); }}\nvoid loop(){{}}\n"
        ).ljust(200_000)
        pid_ma = _new_project(client, code=many_aliases_code, symptom=label_ma, board_type="ESP32-WROOM-32")
        t_ma_ev = time.perf_counter()
        r_ma_ev = client.post(f"/api/projects/{pid_ma}/evidence", json={"qa_answers": {"note": "perf"}})
        dt_ma_ev = time.perf_counter() - t_ma_ev
        assert r_ma_ev.status_code == 200 and dt_ma_ev < 2.0, f"{label_ma} /evidence failed: {r_ma_ev.status_code} {dt_ma_ev:.3f}s"
        t_ma_an = time.perf_counter()
        r_ma_an = client.post(f"/api/projects/{pid_ma}/analyze")
        dt_ma_an = time.perf_counter() - t_ma_an
        assert r_ma_an.status_code == 200 and dt_ma_an < 2.0, f"{label_ma} /analyze failed: {r_ma_an.status_code} {dt_ma_an:.3f}s"
        st_ma = next(f for f in r_ma_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert st_ma == exp_ma, f"Expected {exp_ma} for {label_ma}, got {st_ma}"

    # 6. Round 44: 4,000-deep nested array index `"r["*4000 + "0" + "].idx()"*3999 + "].stop()"` padded to 200,000 chars
    #    MUST finish < 2.0s on BOTH /evidence and /analyze with O(1) precomputed bracket lookup and return WARN
    nested_idx_code = (
        "struct Radio { int idx() { return 0; } void stop() { WiFi.mode(WIFI_OFF); } };\n"
        "void setup() {\n  Radio r[1];\n  WiFi.begin(s, p);\n  "
        + ("r[" * 4000)
        + "0"
        + ("].idx()" * 3999)
        + "].stop();\n  analogRead(14);\n}\nvoid loop() {}\n"
    ).ljust(200_000)
    pid_ni = _new_project(client, code=nested_idx_code, symptom="nested array index perf", board_type="ESP32-WROOM-32")
    t_ni_ev = time.perf_counter()
    r_ni_ev = client.post(f"/api/projects/{pid_ni}/evidence", json={"qa_answers": {"note": "perf"}})
    dt_ni_ev = time.perf_counter() - t_ni_ev
    assert r_ni_ev.status_code == 200 and dt_ni_ev < 2.0, f"nested idx /evidence failed: {r_ni_ev.status_code} {dt_ni_ev:.3f}s"
    t_ni_an = time.perf_counter()
    r_ni_an = client.post(f"/api/projects/{pid_ni}/analyze")
    dt_ni_an = time.perf_counter() - t_ni_an
    assert r_ni_an.status_code == 200 and dt_ni_an < 2.0, f"nested idx /analyze failed: {r_ni_an.status_code} {dt_ni_an:.3f}s"
    st_ni = next(f for f in r_ni_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert st_ni == "WARN", f"Expected WARN for nested array index stop(), got {st_ni}"

    # 7. Round 45 perf controls: (a) 9,000 `struct X{i}{};` tags padded to 200k chars;
    #    (b) 7,300 `extern T r[1];` in `namespace N` + 7,300 `::r[0].t();` in `setup()` padded to 200k chars.
    #    Both MUST stay strictly < 2.0s on BOTH /evidence and /analyze and return WARN!
    many_structs_code = (
        "".join(f"struct X{i}{{}};\n" for i in range(9000))
        + "void stopRadio(){ WiFi.mode(WIFI_OFF); }\n"
        + "void setup(){ WiFi.begin(s,p); stopRadio(); analogRead(14); }\nvoid loop(){}\n"
    ).ljust(200_000)
    pid_ms = _new_project(client, code=many_structs_code, symptom="9000 structs perf", board_type="ESP32-WROOM-32")
    t_ms_ev = time.perf_counter()
    r_ms_ev = client.post(f"/api/projects/{pid_ms}/evidence", json={"qa_answers": {"note": "perf"}})
    dt_ms_ev = time.perf_counter() - t_ms_ev
    assert r_ms_ev.status_code == 200 and dt_ms_ev < 2.0, f"9000 structs /evidence failed: {r_ms_ev.status_code} {dt_ms_ev:.3f}s"
    t_ms_an = time.perf_counter()
    r_ms_an = client.post(f"/api/projects/{pid_ms}/analyze")
    dt_ms_an = time.perf_counter() - t_ms_an
    assert r_ms_an.status_code == 200 and dt_ms_an < 2.0, f"9000 structs /analyze failed: {r_ms_an.status_code} {dt_ms_an:.3f}s"
    st_ms = next(f for f in r_ms_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert st_ms == "WARN", f"Expected WARN for 9000 structs + stopRadio(), got {st_ms}"

    many_qual_recv_code = (
        "struct T{void t(){} void stop(){WiFi.mode(WIFI_OFF);}};T r[1];namespace N{"
        + ("extern T r[1];" * 7300)
        + "}void setup(){WiFi.begin(s,p);"
        + ("::r[0].t();" * 7300)
        + "::r[0].stop();analogRead(14);}void loop(){}"
    ).ljust(200_000)
    pid_mq = _new_project(client, code=many_qual_recv_code, symptom="7300 qual recv perf", board_type="ESP32-WROOM-32")
    t_mq_ev = time.perf_counter()
    r_mq_ev = client.post(f"/api/projects/{pid_mq}/evidence", json={"qa_answers": {"note": "perf"}})
    dt_mq_ev = time.perf_counter() - t_mq_ev
    assert r_mq_ev.status_code == 200 and dt_mq_ev < 2.0, f"7300 qual recv /evidence failed: {r_mq_ev.status_code} {dt_mq_ev:.3f}s"
    t_mq_an = time.perf_counter()
    r_mq_an = client.post(f"/api/projects/{pid_mq}/analyze")
    dt_mq_an = time.perf_counter() - t_mq_an
    assert r_mq_an.status_code == 200 and dt_mq_an < 2.0, f"7300 qual recv /analyze failed: {r_mq_an.status_code} {dt_mq_an:.3f}s"
    st_mq = next(f for f in r_mq_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert st_mq == "WARN", f"Expected WARN for 7300 qual recv + ::r[0].stop(), got {st_mq}"

    # 8. Round 46 perf controls: (a) 60,000-segment namespace alias path; (b) 60,000-segment nested namespace header;
    #    (c) 3,000 `using namespace N{i};` + 3,000 unqualified calls padded to 200k chars.
    #    All MUST stay strictly < 2.0s on BOTH /evidence and /analyze and return WARN!
    for label_r46, code_r46 in [
        (
            "60000_seg_alias",
            (
                "namespace N {}\nnamespace Alias = ::"
                + ("N::" * 60_000)
                + "N;\nvoid stopRadio(){WiFi.mode(WIFI_OFF);}\n"
                + "void setup(){WiFi.begin(s,p); stopRadio(); analogRead(14);} void loop(){}\n"
            ).ljust(200_000),
        ),
        (
            "60000_seg_ns_hdr",
            (
                "namespace "
                + ("N::" * 60_000)
                + "N {}\nvoid stopRadio(){WiFi.mode(WIFI_OFF);}\n"
                + "void setup(){WiFi.begin(s,p); stopRadio(); analogRead(14);} void loop(){}\n"
            ).ljust(200_000),
        ),
        (
            "3000_using_ns",
            (
                "".join(f"namespace N{i}{{void f(){{}}}}using namespace N{i};" for i in range(1500))
                + "namespace Bus{void stopRadio(){WiFi.mode(WIFI_OFF);}}using namespace Bus;"
                + "void setup(){WiFi.begin(s,p);"
                + ("f();" * 1500)
                + "stopRadio();analogRead(14);}void loop(){}"
            ).ljust(200_000),
        ),
    ]:
        pid_r46 = _new_project(client, code=code_r46, symptom=label_r46, board_type="ESP32-WROOM-32")
        t_r46_ev = time.perf_counter()
        r_r46_ev = client.post(f"/api/projects/{pid_r46}/evidence", json={"qa_answers": {"note": "perf"}})
        dt_r46_ev = time.perf_counter() - t_r46_ev
        assert r_r46_ev.status_code == 200 and dt_r46_ev < 2.0, f"{label_r46} /evidence failed: {r_r46_ev.status_code} {dt_r46_ev:.3f}s"
        t_r46_an = time.perf_counter()
        r_r46_an = client.post(f"/api/projects/{pid_r46}/analyze")
        dt_r46_an = time.perf_counter() - t_r46_an
        assert r_r46_an.status_code == 200 and dt_r46_an < 2.0, f"{label_r46} /analyze failed: {r_r46_an.status_code} {dt_r46_an:.3f}s"
        st_r46 = next(f for f in r_r46_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert st_r46 == "WARN", f"Expected WARN for {label_r46}, got {st_r46}"

    # 9. Round 47 regressions:
    #    (a) 4,301-digit integer across ALL 4 integer parse paths (analogRead, adc2_get_raw, I2C_CLOCK_HZ, TWAI) -> HTTP 200 (never 500)
    huge_digits = "1" * 4301
    huge_int_code = (
        f"#define I2C_CLOCK_HZ {huge_digits}\n"
        f"void setup(){{ WiFi.begin(s,p); analogRead({huge_digits}); adc2_get_raw(ADC2_CHANNEL_{huge_digits}); "
        f"auto cfg = TWAI_TIMING_CONFIG_{huge_digits}KBITS(); analogRead(14); }}\nvoid loop(){{}}\n"
    )
    pid_hi = _new_project(client, code=huge_int_code, symptom="huge int literal", board_type="ESP32-WROOM-32")
    assert client.post(f"/api/projects/{pid_hi}/evidence", json={"qa_answers": {"note": "int"}}).status_code == 200
    r_hi = client.post(f"/api/projects/{pid_hi}/analyze")
    assert r_hi.status_code == 200
    assert next(f for f in r_hi.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    #    (b) 256-segment vs 257-segment qualified helper stopping Wi-Fi -> direct, local alias, local using, AND transitive Wrapper
    #        all return WARN when stopping, and FAIL when no Wi-Fi stop exists!
    ns_257 = "::".join(f"N{i}" for i in range(257))
    for label_d, code_d, exp_d in [
        (
            "depth_256_direct",
            f"namespace {'::'.join(f'N{i}' for i in range(256))} {{ void stopRadio() {{ WiFi.mode(WIFI_OFF); }} }}\n"
            f"void setup() {{ WiFi.begin(s, p); {'::'.join(f'N{i}' for i in range(256))}::stopRadio(); analogRead(14); }}\nvoid loop() {{}}\n",
            "WARN",
        ),
        (
            "depth_257_direct",
            f"namespace {ns_257} {{ void stopRadio() {{ WiFi.mode(WIFI_OFF); }} }}\n"
            f"void setup() {{ WiFi.begin(s, p); {ns_257}::stopRadio(); analogRead(14); }}\nvoid loop() {{}}\n",
            "WARN",
        ),
        (
            "depth_257_local_alias",
            f"namespace {ns_257} {{ void stopRadio() {{ WiFi.mode(WIFI_OFF); }} }}\n"
            f"void setup() {{ namespace Alias = {ns_257}; WiFi.begin(s, p); Alias::stopRadio(); analogRead(14); }}\nvoid loop() {{}}\n",
            "WARN",
        ),
        (
            "depth_257_local_using",
            f"namespace {ns_257} {{ void stopRadio() {{ WiFi.mode(WIFI_OFF); }} }}\n"
            f"void setup() {{ using namespace {ns_257}; WiFi.begin(s, p); stopRadio(); analogRead(14); }}\nvoid loop() {{}}\n",
            "WARN",
        ),
        (
            "depth_257_wrapper_using",
            f"namespace {ns_257} {{ void stopRadio() {{ WiFi.mode(WIFI_OFF); }} }}\n"
            f"namespace Wrapper {{ using namespace {ns_257}; }}\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); stopRadio(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "depth_257_wrapper_qual",
            f"namespace {ns_257} {{ void stopRadio() {{ WiFi.mode(WIFI_OFF); }} }}\n"
            f"namespace Wrapper {{ using namespace {ns_257}; }}\n"
            "void setup() { WiFi.begin(s, p); Wrapper::stopRadio(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "depth_257_wrapper_imported_subns",
            f"namespace {ns_257} {{ namespace Bus {{ void stopRadio() {{ WiFi.mode(WIFI_OFF); }} }} }}\n"
            f"namespace Wrapper {{ using namespace {ns_257}; }}\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); Bus::stopRadio(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "depth_257_local_using_imported_subns",
            f"namespace {ns_257} {{ namespace Bus {{ void stopRadio() {{ WiFi.mode(WIFI_OFF); }} }} }}\n"
            f"void setup() {{ using namespace {ns_257}; WiFi.begin(s, p); Bus::stopRadio(); analogRead(14); }}\nvoid loop() {{}}\n",
            "WARN",
        ),
        (
            "depth_254_wrapper_imported_subns",
            f"namespace {'::'.join(f'N{i}' for i in range(254))} {{ namespace Bus {{ void stopRadio() {{ WiFi.mode(WIFI_OFF); }} }} }}\n"
            f"namespace Wrapper {{ using namespace {'::'.join(f'N{i}' for i in range(254))}; }}\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); Bus::stopRadio(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "depth_257_wrapper_imported_subns_no_stop",
            f"namespace {ns_257} {{ namespace Bus {{ void stopRadio() {{}} }} }}\n"
            f"namespace Wrapper {{ using namespace {ns_257}; }}\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); Bus::stopRadio(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "depth_257_no_stop",
            f"namespace {ns_257} {{ void stopRadio() {{}} }}\n"
            f"void setup() {{ WiFi.begin(s, p); {ns_257}::stopRadio(); analogRead(14); }}\nvoid loop() {{}}\n",
            "FAIL",
        ),
    ]:
        pid_d = _new_project(client, code=code_d, symptom=label_d, board_type="ESP32-WROOM-32")
        r_d = client.post(f"/api/projects/{pid_d}/analyze")
        assert r_d.status_code == 200
        got_d = next(f for f in r_d.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_d == exp_d, f"{label_d}: expected {exp_d}, got {got_d}"

    #    (c) Multi-file isolation: adding a second file `void unrelated() {}` MUST NOT flip same-file later-declared alias visibility!
    for mf_label, bus_t, dev_t, exp_mf in [
        ("multifile_later_warn", "Stop", "Idle", "WARN"),
        ("multifile_later_fail", "Idle", "Stop", "FAIL"),
    ]:
        code_mf = (
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "struct Idle { void stop() {} };\n"
            f"namespace Bus {{ namespace Drivers {{ {bus_t} r[1]; }} }}\n"
            "namespace Device {\n"
            "  namespace Alias = Bus::Drivers;\n"
            f"  namespace Bus {{ namespace Drivers {{ {dev_t} r[1]; }} }}\n"
            "}\n"
            "void setup() { WiFi.begin(s, p); Device::Alias::r[0].stop(); analogRead(14); }\n"
            "void loop() {}\n"
        )
        p_mf = client.post(
            "/api/projects",
            json={
                "title": mf_label,
                "symptom": mf_label,
                "board_type": "ESP32-WROOM-32",
                "firmware_files": [
                    {"path": "main.ino", "content": code_mf},
                    {"path": "other.cpp", "content": "void unrelated() {}\n"},
                ],
            },
        )
        assert p_mf.status_code == 200
        pid_mf = p_mf.json()["project_id"]
        r_mf = client.post(f"/api/projects/{pid_mf}/analyze")
        assert r_mf.status_code == 200
        got_mf = next(f for f in r_mf.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_mf == exp_mf, f"{mf_label}: expected {exp_mf}, got {got_mf}"

    #    (d) Round 47 perf controls (< 2.0s on BOTH /evidence and /analyze):
    #        1) 1,500 invisible-scope `using namespace` directives + 6,000 calls padded to 200,000 chars
    #        2) 500 `analogRead(14)` inside ONE 200,000-char `setup()`
    for label_r47, code_r47, exp_r47 in [
        (
            "1500_invisible_using_6000_calls",
            (
                "".join(f"namespace N{i}{{void f(){{}}}}" for i in range(1500))
                + "namespace Hidden{"
                + "".join(f"using namespace N{i};" for i in range(1500))
                + "}void stopRadio(){WiFi.mode(WIFI_OFF);}void setup(){WiFi.begin(s,p);"
                + ("f();" * 6000)
                + "stopRadio();analogRead(14);}void loop(){}"
            ).ljust(200_000),
            "WARN",
        ),
        (
            "500_analogRead_single_fn",
            (
                "void setup(){WiFi.begin(s,p);"
                + ((" " * 350 + "analogRead(14);\n") * 500)
                + "}void loop(){}"
            ).ljust(200_000),
            "FAIL",
        ),
        (
            "4500_using_chain",
            (
                "namespace N0{void stopRadio(){WiFi.mode(WIFI_OFF);}}"
                + "".join(f"namespace N{i}{{using namespace N{i - 1};}}" for i in range(1, 4500))
                + "using namespace N4499;"
                + "void setup(){WiFi.begin(s,p);stopRadio();analogRead(14);}void loop(){}"
            ).ljust(200_000),
            "WARN",
        ),
        (
            "3500_chain_2200_using_bus",
            (
                "namespace Outer{namespace Bus{void stopRadio(){WiFi.mode(WIFI_OFF);}}}"
                "namespace N0{using namespace Outer;}"
                + "".join(f"namespace N{i}{{using namespace N{i - 1};}}" for i in range(1, 3500))
                + "using namespace N3499;"
                + ("using namespace Bus;" * 2200)
                + "void setup(){WiFi.begin(s,p);stopRadio();analogRead(14);}void loop(){}"
            ).ljust(200_000),
            "WARN",
        ),
        (
            "3500_chain_2200_interleaved_bus",
            (
                "namespace Outer{namespace Bus{void stopRadio(){WiFi.mode(WIFI_OFF);}}}"
                "namespace N0{using namespace Outer;}"
                + "".join(
                    f"namespace N{i}{{using namespace N{i - 1};{'using namespace Bus;' if i >= 1300 else ''}}}"
                    for i in range(1, 3500)
                )
                + "using namespace N3499;"
                + "void setup(){WiFi.begin(s,p);stopRadio();analogRead(14);}void loop(){}"
            ).ljust(200_000),
            "WARN",
        ),
    ]:
        pid_r47 = _new_project(client, code=code_r47, symptom=label_r47, board_type="ESP32-WROOM-32")
        t_r47_ev = time.perf_counter()
        r_r47_ev = client.post(f"/api/projects/{pid_r47}/evidence", json={"qa_answers": {"note": "perf"}})
        dt_r47_ev = time.perf_counter() - t_r47_ev
        assert r_r47_ev.status_code == 200 and dt_r47_ev < 2.0, f"{label_r47} /evidence failed: {r_r47_ev.status_code} {dt_r47_ev:.3f}s"
        t_r47_an = time.perf_counter()
        r_r47_an = client.post(f"/api/projects/{pid_r47}/analyze")
        dt_r47_an = time.perf_counter() - t_r47_an
        assert r_r47_an.status_code == 200 and dt_r47_an < 2.0, f"{label_r47} /analyze failed: {r_r47_an.status_code} {dt_r47_an:.3f}s"
        st_r47 = next(f for f in r_r47_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert st_r47 == exp_r47, f"Expected {exp_r47} for {label_r47}, got {st_r47}"

    # 10. ISO C++17/20 [namespace.qual] (::off, ::r[0].stop, ::Bus::halt -> Mid hides Deep)
    #     vs [namespace.udir] (unqualified `using namespace Wrapper; off()/r[0].stop()/Bus::halt()` -> ambiguous -> FAIL)
    for label_q, code_q, exp_q in [
        (
            "global_qual_fn_mid_hides_deep_warn",
            "namespace Deep { void off() {} }\n"
            "namespace Mid { using namespace Deep; void off() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); ::off(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "global_qual_fn_mid_hides_deep_fail",
            "namespace Deep { void off() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Mid { using namespace Deep; void off() {} }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); ::off(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "global_qual_var_mid_hides_deep_warn",
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "struct Idle { void stop() {} };\n"
            "namespace Deep { Idle r[1]; }\n"
            "namespace Mid { using namespace Deep; Stop r[1]; }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); ::r[0].stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "global_qual_ns_mid_hides_deep_warn",
            "namespace Deep { namespace Bus { void halt() {} } }\n"
            "namespace Mid { using namespace Deep; namespace Bus { void halt() { WiFi.mode(WIFI_OFF); } } }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); ::Bus::halt(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "unqual_udir_fn_ambiguous_fail",
            "namespace Deep { void off() {} }\n"
            "namespace Mid { using namespace Deep; void off() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); off(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "unqual_udir_var_ambiguous_fail",
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "struct Idle { void stop() {} };\n"
            "namespace Deep { Idle r[1]; }\n"
            "namespace Mid { using namespace Deep; Stop r[1]; }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); r[0].stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "unqual_udir_ns_ambiguous_fail",
            "namespace Deep { namespace Bus { void halt() {} } }\n"
            "namespace Mid { using namespace Deep; namespace Bus { void halt() { WiFi.mode(WIFI_OFF); } } }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "using namespace Wrapper;\n"
            "void setup() { WiFi.begin(s, p); Bus::halt(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
    ]:
        pid_q = _new_project(client, code=code_q, symptom=label_q, board_type="ESP32-WROOM-32")
        r_q = client.post(f"/api/projects/{pid_q}/analyze")
        assert r_q.status_code == 200
        got_q = next(f for f in r_q.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_q == exp_q, f"{label_q}: expected {exp_q}, got {got_q}"

    # 11. Round 50 regressions:
    #     (a) Reopened Mid adding `namespace Bus = Other;` AFTER `Before = Wrapper::Bus;` invalidates cached reachability
    #     (b) Later `Mid::off()` / later unblocked candidates must NOT hide or evict an earlier sole-visible target
    #     (c) `using Bus::stopRadio;` and `using Bus::Radio;` (outer + local + 3,500-node chain) resolve Wi-Fi stop
    #     (d) 3,500-node chain importing 256 DISTINCT sub-namespaces finishes < 2.0s on BOTH /evidence and /analyze
    for label_r50, code_r50, exp_r50 in [
        (
            "r50_reopened_alias_other_warn",
            "namespace Other { void halt() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Deep { namespace Bus { void halt() {} } }\n"
            "namespace Mid { using namespace Deep; }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "namespace Before = Wrapper::Bus;\n"
            "namespace Mid { namespace Bus = Other; }\n"
            "namespace Pick = Wrapper::Bus;\n"
            "void setup() { WiFi.begin(s, p); Pick::halt(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r50_reopened_alias_deep_fail",
            "namespace Other { void halt() {} }\n"
            "namespace Deep { namespace Bus { void halt() { WiFi.mode(WIFI_OFF); } } }\n"
            "namespace Mid { using namespace Deep; }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "namespace Before = Wrapper::Bus;\n"
            "namespace Mid { namespace Bus = Other; }\n"
            "namespace Pick = Wrapper::Bus;\n"
            "void setup() { WiFi.begin(s, p); Pick::halt(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "r50_later_mid_fn_warn",
            "namespace Deep { void off() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace Mid { using namespace Deep; }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "void setup() { WiFi.begin(s, p); Wrapper::off(); analogRead(14); }\n"
            "namespace Mid { void off() {} }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r50_early_sole_var_not_evicted_warn",
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "struct Idle { void stop() {} };\n"
            "namespace D0 { Stop r[1]; }\n"
            "namespace M { using namespace D0; }\n"
            "namespace W { using namespace M; }\n"
            "void setup() { WiFi.begin(s, p); W::r[0].stop(); analogRead(14); }\n"
            "namespace M { Idle r[1]; }\n"
            "namespace D1 { Idle r[1]; }\n"
            "namespace D2 { Idle r[1]; }\n"
            "namespace W { using namespace D1; using namespace D2; }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r50_early_sole_ns_not_evicted_warn",
            "namespace D0 { namespace Bus { void halt() { WiFi.mode(WIFI_OFF); } } }\n"
            "namespace M { using namespace D0; }\n"
            "namespace W { using namespace M; }\n"
            "void setup() { WiFi.begin(s, p); W::Bus::halt(); analogRead(14); }\n"
            "namespace M { namespace Bus { void halt() {} } }\n"
            "namespace D1 { namespace Bus { void halt() {} } }\n"
            "namespace D2 { namespace Bus { void halt() {} } }\n"
            "namespace W { using namespace D1; using namespace D2; }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r50_using_decl_fn_warn",
            "namespace Outer { namespace Bus { void stopRadio() { WiFi.mode(WIFI_OFF); } } }\n"
            "namespace N0 { using namespace Outer; }\n"
            "using namespace N0;\n"
            "using Bus::stopRadio;\n"
            "void setup() { WiFi.begin(s, p); stopRadio(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r50_using_decl_type_warn",
            "namespace Outer { namespace Bus { struct Radio { void stop() { WiFi.mode(WIFI_OFF); } }; } }\n"
            "namespace N0 { using namespace Outer; }\n"
            "using namespace N0;\n"
            "using Bus::Radio;\n"
            "void setup() { WiFi.begin(s, p); Radio r; r.stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r50_local_using_decl_type_warn",
            "namespace Outer { namespace Bus { struct Radio { void stop() { WiFi.mode(WIFI_OFF); } }; } }\n"
            "namespace N0 { using namespace Outer; }\n"
            "void setup() { WiFi.begin(s, p); using namespace N0; using Bus::Radio; Radio r; r.stop(); analogRead(14); }\n"
            "void loop() {}\n",
            "WARN",
        ),
    ]:
        pid_r50 = _new_project(client, code=code_r50, symptom=label_r50, board_type="ESP32-WROOM-32")
        r_r50 = client.post(f"/api/projects/{pid_r50}/analyze")
        assert r_r50.status_code == 200
        got_r50 = next(f for f in r_r50.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_r50 == exp_r50, f"{label_r50}: expected {exp_r50}, got {got_r50}"

    chain_3500 = "".join(f"namespace N{i}{{using namespace N{i - 1};}}" for i in range(1, 3500))
    for label_p50, code_p50 in [
        (
            "r50_3500_using_decl_fn",
            (
                "namespace Outer{namespace Bus{void stopRadio(){WiFi.mode(WIFI_OFF);}}}"
                "namespace N0{using namespace Outer;}"
                + chain_3500
                + "using namespace N3499;using Bus::stopRadio;"
                + "void setup(){WiFi.begin(s,p);stopRadio();analogRead(14);}void loop(){}"
            ).ljust(200_000),
        ),
        (
            "r50_3500_256_distinct_subns",
            (
                "namespace Outer{"
                + "".join(f"namespace B{k}{{}}" for k in range(256))
                + "namespace Target{void stopRadio(){WiFi.mode(WIFI_OFF);}}}"
                "namespace N0{using namespace Outer;}"
                + chain_3500
                + "using namespace N3499;"
                + "".join(f"using namespace B{k};" for k in range(256))
                + "using namespace Target;"
                + "void setup(){WiFi.begin(s,p);stopRadio();analogRead(14);}void loop(){}"
            ).ljust(200_000),
        ),
    ]:
        pid_p50 = _new_project(client, code=code_p50, symptom=label_p50, board_type="ESP32-WROOM-32")
        t_ev50 = time.perf_counter()
        r_ev50 = client.post(f"/api/projects/{pid_p50}/evidence", json={"qa_answers": {"note": "perf50"}})
        dt_ev50 = time.perf_counter() - t_ev50
        assert r_ev50.status_code == 200 and dt_ev50 < 2.0, f"{label_p50} /evidence: {r_ev50.status_code} {dt_ev50:.3f}s"
        t_an50 = time.perf_counter()
        r_an50 = client.post(f"/api/projects/{pid_p50}/analyze")
        dt_an50 = time.perf_counter() - t_an50
        assert r_an50.status_code == 200 and dt_an50 < 2.0, f"{label_p50} /analyze: {r_an50.status_code} {dt_an50:.3f}s"
        st_p50 = next(f for f in r_an50.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert st_p50 == "WARN", f"Expected WARN for {label_p50}, got {st_p50}"

    # 12. Round 51 regressions:
    #     (a) Initializer call `int boot = off();` is NOT a prototype (WARN), whereas `int off();` IS a prototype (FAIL)
    #     (b) Disjoint visibility intervals (`W -> M -> D` blocked by `M`, later `W -> D` after `setup()`) preserve the gap (WARN)
    #     (c) Transitive type `using Bus::Radio;` (outer & local) resolves through `using namespace Core;` (WARN; ambiguous -> FAIL)
    #     (d) 200,000-char unclosed `using `, incremental reopen-N0, 256 distinct parents, and budget-exhausted `N3499::r[0].stop()`
    #         all stay `< 2.0s` on BOTH `/evidence` and `/analyze` and preserve conservative `WARN` (and `FAIL` when no stop exists)!
    for label_r51, code_r51, exp_r51 in [
        (
            "r51_init_call_not_proto_warn",
            "namespace Deep { int off() { WiFi.mode(WIFI_OFF); return 0; } }\n"
            "namespace Mid { using namespace Deep; int boot = off(); }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "void setup() { WiFi.begin(s, p); Wrapper::off(); analogRead(14); }\n"
            "namespace Mid { int off() { return 1; } }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r51_real_proto_fail",
            "namespace Deep { int off() { WiFi.mode(WIFI_OFF); return 0; } }\n"
            "namespace Mid { using namespace Deep; int off(); }\n"
            "namespace Wrapper { using namespace Mid; }\n"
            "void setup() { WiFi.begin(s, p); Wrapper::off(); analogRead(14); }\n"
            "namespace Mid { int off() { return 1; } }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "r51_disjoint_gap_fn_warn",
            "namespace D { void off() {} }\n"
            "namespace M { using namespace D; }\n"
            "namespace W { using namespace M; }\n"
            "namespace M { void off() { WiFi.mode(WIFI_OFF); } }\n"
            "void setup() { WiFi.begin(s, p); W::off(); analogRead(14); }\n"
            "namespace W { using namespace D; }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r51_disjoint_gap_var_warn",
            "struct Stop { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "struct Idle { void stop() {} };\n"
            "namespace D { Idle r[1]; }\n"
            "namespace M { using namespace D; }\n"
            "namespace W { using namespace M; }\n"
            "namespace M { Stop r[1]; }\n"
            "void setup() { WiFi.begin(s, p); W::r[0].stop(); analogRead(14); }\n"
            "namespace W { using namespace D; }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r51_disjoint_gap_ns_warn",
            "namespace D { namespace Bus { void halt() {} } }\n"
            "namespace M { using namespace D; }\n"
            "namespace W { using namespace M; }\n"
            "namespace M { namespace Bus { void halt() { WiFi.mode(WIFI_OFF); } } }\n"
            "void setup() { WiFi.begin(s, p); W::Bus::halt(); analogRead(14); }\n"
            "namespace W { using namespace D; }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r51_outer_transitive_type_using_warn",
            "namespace Core { struct Radio { void stop() { WiFi.mode(WIFI_OFF); } }; }\n"
            "namespace Bus { using namespace Core; }\n"
            "using Bus::Radio;\n"
            "void setup() { WiFi.begin(s, p); Radio r; r.stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r51_local_transitive_type_using_warn",
            "namespace Core { struct Radio { void stop() { WiFi.mode(WIFI_OFF); } }; }\n"
            "namespace Bus { using namespace Core; }\n"
            "void setup() { WiFi.begin(s, p); using Bus::Radio; Radio r; r.stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r51_ambiguous_transitive_type_using_fail",
            "namespace Core1 { struct Radio { void stop() { WiFi.mode(WIFI_OFF); } }; }\n"
            "namespace Core2 { struct Radio { void stop() {} }; }\n"
            "namespace Bus { using namespace Core1; using namespace Core2; }\n"
            "using Bus::Radio;\n"
            "void setup() { WiFi.begin(s, p); Radio r; r.stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
    ]:
        pid_r51 = _new_project(client, code=code_r51, symptom=label_r51, board_type="ESP32-WROOM-32")
        r_r51 = client.post(f"/api/projects/{pid_r51}/analyze")
        assert r_r51.status_code == 200
        got_r51 = next(f for f in r_r51.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_r51 == exp_r51, f"{label_r51}: expected {exp_r51}, got {got_r51}"

    parents_256 = "".join(f"namespace P{k}{{namespace B{k}{{}}}}" for k in range(256))
    probe_256 = "".join(f"namespace Q{k}{{using namespace P{k};using namespace B{k};}}" for k in range(256))
    reopen_n0 = "namespace N0{" + "".join(f"using namespace P{k};" for k in range(256)) + "}"
    chain_diff_256 = (
        "namespace N0{Radio r[1];namespace B0{}}"
        + "".join(
            f"namespace N{i}{{using namespace N{i - 1};{'namespace B' + str(i) + '{}' if i < 256 else ''}}}"
            for i in range(1, 3500)
        )
    )
    for label_p51, code_p51, exp_p51 in [
        (
            "r51_unclosed_using_200k",
            (
                "void stopRadio(){WiFi.mode(WIFI_OFF);}"
                "void setup(){WiFi.begin(s,p);stopRadio();analogRead(14);}void loop(){}\n"
                + ("using " * 30_000)
            ).ljust(200_000),
            "WARN",
        ),
        (
            "r51_incremental_reopen_n0_256",
            (
                "namespace Target{void stopRadio(){WiFi.mode(WIFI_OFF);}}"
                + parents_256
                + probe_256
                + "namespace N0{}"
                + chain_3500
                + reopen_n0
                + "using namespace N3499;void setup(){WiFi.begin(s,p);Target::stopRadio();analogRead(14);}void loop(){}"
            ).ljust(200_000),
            "WARN",
        ),
        (
            "r51_budget_exhausted_qual_recv_warn",
            (
                "struct Radio{void stop(){WiFi.mode(WIFI_OFF);}};"
                + chain_diff_256
                + "using namespace N3499;"
                + "".join(f"using namespace B{k};" for k in range(256))
                + "void setup(){WiFi.begin(s,p);N3499::r[0].stop();analogRead(14);}void loop(){}"
            ).ljust(200_000),
            "WARN",
        ),
        (
            "r51_budget_exhausted_qual_recv_nostop_fail",
            (
                "struct Radio{void stop(){}};"
                + chain_diff_256
                + "using namespace N3499;"
                + "".join(f"using namespace B{k};" for k in range(256))
                + "void setup(){WiFi.begin(s,p);N3499::r[0].stop();analogRead(14);}void loop(){}"
            ).ljust(200_000),
            "FAIL",
        ),
        (
            "r52_3500_outer_using_n3499_radio",
            (
                "namespace N0{struct Radio{void stop(){WiFi.mode(WIFI_OFF);}};}"
                + chain_3500
                + "using N3499::Radio;"
                + "void setup(){WiFi.begin(s,p);Radio r;r.stop();analogRead(14);}void loop(){}"
            ).ljust(200_000),
            "WARN",
        ),
        (
            "r52_3500_local_using_n3499_radio",
            (
                "namespace N0{struct Radio{void stop(){WiFi.mode(WIFI_OFF);}};}"
                + chain_3500
                + "void setup(){WiFi.begin(s,p);using N3499::Radio;Radio r;r.stop();analogRead(14);}void loop(){}"
            ).ljust(200_000),
            "WARN",
        ),
        (
            "r52_768_parents_6402_dup_using_a",
            (
                "namespace Target{void stopRadio(){WiFi.mode(WIFI_OFF);}}"
                + "".join(f"namespace P{k}{{namespace B{k}{{}}}}" for k in range(768))
                + "".join(f"namespace Q{k}{{using namespace P{k};using namespace B{k};}}" for k in range(768))
                + "namespace A{}namespace Z{"
                + ("using namespace A;" * 6402)
                + "}namespace A{"
                + "".join(f"using namespace P{k};" for k in range(768))
                + "}void setup(){WiFi.begin(s,p);Target::stopRadio();analogRead(14);}void loop(){}"
            ).ljust(200_000),
            "WARN",
        ),
        (
            "r53_768_parents_3000_distinct_zi",
            (
                "namespace Target{void stopRadio(){WiFi.mode(WIFI_OFF);}}"
                + "".join(f"namespace P{k}{{namespace B{k}{{}}}}" for k in range(768))
                + "".join(f"namespace Q{k}{{using namespace P{k};using namespace B{k};}}" for k in range(768))
                + "namespace A{}"
                + "".join(f"namespace Z{i}{{using namespace A;}}" for i in range(3000))
                + "namespace A{"
                + "".join(f"using namespace P{k};" for k in range(768))
                + "}void setup(){WiFi.begin(s,p);Target::stopRadio();analogRead(14);}void loop(){}"
            ).ljust(200_000),
            "WARN",
        ),
    ]:
        pid_p51 = _new_project(client, code=code_p51, symptom=label_p51, board_type="ESP32-WROOM-32")
        t_ev51 = time.perf_counter()
        r_ev51 = client.post(f"/api/projects/{pid_p51}/evidence", json={"qa_answers": {"note": "perf51"}})
        dt_ev51 = time.perf_counter() - t_ev51
        assert r_ev51.status_code == 200 and dt_ev51 < 2.0, f"{label_p51} /evidence: {r_ev51.status_code} {dt_ev51:.3f}s"
        t_an51 = time.perf_counter()
        r_an51 = client.post(f"/api/projects/{pid_p51}/analyze")
        dt_an51 = time.perf_counter() - t_an51
        assert r_an51.status_code == 200 and dt_an51 < 2.0, f"{label_p51} /analyze: {r_an51.status_code} {dt_an51:.3f}s"
        st_p51 = next(f for f in r_an51.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert st_p51 == exp_p51, f"Expected {exp_p51} for {label_p51}, got {st_p51}"

    # 13. Round 52 regressions:
    #     (a) Trailing return type prototype `auto off() -> int;` in Mid hides Deep::off() -> FAIL
    #     (b) 17 & 18 disjoint visibility intervals are NEVER truncated (ambiguous W::Bus::halt() stays FAIL)
    #     (c) Cross-file type alias cache invalidation works in BOTH file upload orders (`[main.cpp, radio.h]` & `[radio.h, main.cpp]`)
    r52_trailing_proto = (
        "namespace Deep { int off() { WiFi.mode(WIFI_OFF); return 0; } }\n"
        "namespace Mid { using namespace Deep; auto off() -> int; }\n"
        "namespace Wrapper { using namespace Mid; }\n"
        "void setup() { WiFi.begin(s, p); Wrapper::off(); analogRead(14); }\n"
        "namespace Mid { auto off() -> int { return 1; } }\nvoid loop() {}\n"
    )
    pid_tr = _new_project(client, code=r52_trailing_proto, symptom="r52_trailing_proto", board_type="ESP32-WROOM-32")
    r_tr = client.post(f"/api/projects/{pid_tr}/analyze")
    assert r_tr.status_code == 200
    assert next(f for f in r_tr.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"] == "FAIL"

    for n_gaps in (16, 17, 18):
        gap_parts = [
            "namespace D { namespace Bus { void halt() {} } }",
            "namespace S { namespace Bus { void halt() { WiFi.mode(WIFI_OFF); } } }",
            "namespace W { using namespace S; }",
        ]
        for gi in range(n_gaps):
            gap_parts.append(f"namespace M{gi} {{ using namespace D; }} namespace W {{ using namespace M{gi}; }}")
            if gi < n_gaps - 1:
                gap_parts.append(f"namespace M{gi} {{ namespace Bus = S::Bus; }}")
        gap_parts.append("void setup() { WiFi.begin(s, p); W::Bus::halt(); analogRead(14); }")
        gap_parts.append(f"namespace M{n_gaps - 1} {{ namespace Bus = S::Bus; }} void loop() {{}}")
        pid_g = _new_project(client, code="\n".join(gap_parts), symptom=f"r52_gaps_{n_gaps}", board_type="ESP32-WROOM-32")
        r_g = client.post(f"/api/projects/{pid_g}/analyze")
        assert r_g.status_code == 200
        got_g = next(f for f in r_g.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_g == "FAIL", f"r52_gaps_{n_gaps}: expected FAIL (ambiguous), got {got_g}"

    r52_main_cpp = (
        "namespace Core { struct RadioImpl { void stop() { WiFi.mode(WIFI_OFF); } }; }\n"
        "namespace Bus { using namespace Core; }\n"
        "using Probe = Bus::Radio;\n"
        "void setup() { WiFi.begin(s, p); using Bus::Radio; Radio r; r.stop(); analogRead(14); }\nvoid loop() {}\n"
    )
    r52_radio_h = "namespace Core { using Radio = RadioImpl; }\n"
    for order_lbl, files_cf in [
        ("main_first", [{"path": "main.cpp", "content": r52_main_cpp}, {"path": "radio.h", "content": r52_radio_h}]),
        ("header_first", [{"path": "radio.h", "content": r52_radio_h}, {"path": "main.cpp", "content": r52_main_cpp}]),
    ]:
        p_cf = client.post(
            "/api/projects",
            json={"title": f"r52_cf_{order_lbl}", "symptom": order_lbl, "board_type": "ESP32-WROOM-32", "firmware_files": files_cf},
        )
        assert p_cf.status_code == 200
        pid_cf = p_cf.json()["project_id"]
        r_cf = client.post(f"/api/projects/{pid_cf}/analyze")
        assert r_cf.status_code == 200
        got_cf = next(f for f in r_cf.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got_cf == "WARN", f"r52_cf_{order_lbl}: expected WARN, got {got_cf}"

    # 14. Round 53 regression: 3-file cross-file alias chain (`main.cpp -> radio.h -> relay.h`) MUST converge
    #     regardless of file upload order for EVERY type source independently (`Probe`, outer `using`, local `using`)!
    r53_relay_h = "namespace Relay { struct Impl { void stop() { WiFi.mode(WIFI_OFF); } }; using RadioAlias = Impl; }\n"
    r53_radio_h = "namespace Core { using Radio = Relay::RadioAlias; }\n"
    for src_lbl, main_src in [
        (
            "outer_probe_alias",
            "namespace Bus { using namespace Core; }\n"
            "using Probe = Bus::Radio;\n"
            "void setup() { WiFi.begin(s, p); Probe r; r.stop(); analogRead(14); }\nvoid loop() {}\n",
        ),
        (
            "outer_using_decl",
            "namespace Bus { using namespace Core; }\n"
            "using Bus::Radio;\n"
            "void setup() { WiFi.begin(s, p); Radio r; r.stop(); analogRead(14); }\nvoid loop() {}\n",
        ),
        (
            "local_using_decl",
            "namespace Bus { using namespace Core; }\n"
            "void setup() { WiFi.begin(s, p); using Bus::Radio; Radio r; r.stop(); analogRead(14); }\nvoid loop() {}\n",
        ),
    ]:
        for ord_lbl, fls_3 in [
            (
                "main_radio_relay",
                [
                    {"path": "main.cpp", "content": main_src},
                    {"path": "radio.h", "content": r53_radio_h},
                    {"path": "relay.h", "content": r53_relay_h},
                ],
            ),
            (
                "relay_radio_main",
                [
                    {"path": "relay.h", "content": r53_relay_h},
                    {"path": "radio.h", "content": r53_radio_h},
                    {"path": "main.cpp", "content": main_src},
                ],
            ),
        ]:
            p_3 = client.post(
                "/api/projects",
                json={"title": f"r53_{src_lbl}_{ord_lbl}", "symptom": ord_lbl, "board_type": "ESP32-WROOM-32", "firmware_files": fls_3},
            )
            assert p_3.status_code == 200
            pid_3 = p_3.json()["project_id"]
            r_3 = client.post(f"/api/projects/{pid_3}/analyze")
            assert r_3.status_code == 200
            got_3 = next(f for f in r_3.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
            assert got_3 == "WARN", f"r53_{src_lbl}_{ord_lbl}: expected WARN, got {got_3}"

    # 15. Cross-file namespace alias, function using-decl, outer receiver var chains (both orders) + cyclic-alias control!
    r53_ns_main = (
        "namespace Bus { using namespace CoreAlias; }\n"
        "void setup() { WiFi.begin(s, p); Bus::Impl r; r.stop(); analogRead(14); }\nvoid loop() {}\n"
    )
    r53_ns_radio = "namespace CoreAlias = Relay;\n"
    r53_ns_relay = "namespace Relay { struct Impl { void stop() { WiFi.mode(WIFI_OFF); } }; }\n"
    r53_fn_main = (
        "namespace Bus { using namespace Core; }\n"
        "using Bus::stopRadio;\n"
        "void setup() { WiFi.begin(s, p); stopRadio(); analogRead(14); }\nvoid loop() {}\n"
    )
    r53_fn_radio = "namespace Core { using Relay::stopRadio; }\n"
    r53_fn_relay = "namespace Relay { void stopRadio() { WiFi.mode(WIFI_OFF); } }\n"
    r53_var_main = (
        "namespace Bus { using namespace Core; }\n"
        "using Bus::g_radio;\n"
        "void setup() { WiFi.begin(s, p); g_radio.stop(); analogRead(14); }\nvoid loop() {}\n"
    )
    r53_var_radio = "namespace Core { using Relay::g_radio; }\n"
    r53_var_relay = "namespace Relay { struct Impl { void stop() { WiFi.mode(WIFI_OFF); } }; Impl g_radio; }\n"
    for grp_lbl, f_main, f_radio, f_relay in [
        ("cf_ns_alias", r53_ns_main, r53_ns_radio, r53_ns_relay),
        ("cf_fn_using", r53_fn_main, r53_fn_radio, r53_fn_relay),
        ("cf_var_using", r53_var_main, r53_var_radio, r53_var_relay),
    ]:
        for ord_lbl, fls_g in [
            ("rev", [{"path": "main.cpp", "content": f_main}, {"path": "radio.h", "content": f_radio}, {"path": "relay.h", "content": f_relay}]),
            ("fwd", [{"path": "relay.h", "content": f_relay}, {"path": "radio.h", "content": f_radio}, {"path": "main.cpp", "content": f_main}]),
        ]:
            p_g = client.post(
                "/api/projects",
                json={"title": f"r53_{grp_lbl}_{ord_lbl}", "symptom": ord_lbl, "board_type": "ESP32-WROOM-32", "firmware_files": fls_g},
            )
            assert p_g.status_code == 200
            r_g = client.post(f"/api/projects/{p_g.json()['project_id']}/analyze")
            assert r_g.status_code == 200
            got_g = next(f for f in r_g.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
            assert got_g == "WARN", f"r53_{grp_lbl}_{ord_lbl}: expected WARN, got {got_g}"

    # Cyclic ill-formed cross-file aliases MUST break cleanly without falsely triggering budget degradation (stays FAIL!)
    # Includes `Noop::missing()` so `missing` is in `short_to_quals` and forced budget exhaustion visibly flips FAIL -> WARN!
    deep_open = "".join(f"namespace D{i}{{" for i in range(260))
    deep_close = "}" * 260
    cyc_main = (
        f"{deep_open}void unrelatedDeepStop(){{WiFi.mode(WIFI_OFF);}}{deep_close}\n"
        "namespace Noop { void missing() {} }\n"
        "namespace A { using X = B::Y; }\n"
        "namespace NA = NB;\n"
        "namespace Empty {}\n"
        "void setup() { WiFi.begin(s, p); Empty::missing(); analogRead(14); }\nvoid loop() {}\n"
    )
    cyc_hdr = "namespace B { using Y = A::X; }\nnamespace NB = NA;\n"
    p_cyc = client.post(
        "/api/projects",
        json={
            "title": "r53_cyclic_crossfile_control",
            "symptom": "cyclic crossfile control",
            "board_type": "ESP32-WROOM-32",
            "firmware_files": [{"path": "main.cpp", "content": cyc_main}, {"path": "hdr.h", "content": cyc_hdr}],
        },
    )
    assert p_cyc.status_code == 200
    r_cyc = client.post(f"/api/projects/{p_cyc.json()['project_id']}/analyze")
    assert r_cyc.status_code == 200
    got_cyc = next(f for f in r_cyc.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got_cyc == "FAIL", f"r53_cyclic_crossfile_control: expected FAIL, got {got_cyc}"


@pytest.mark.parametrize(
    "case_lbl,files_order",
    [
        (f"3file_alias_perm_{idx}", perm)
        for idx, perm in enumerate(
            itertools.permutations(
                [
                    (
                        "main.cpp",
                        "namespace Bus = Core::RadioNS;\n"
                        "void setup() { WiFi.begin(s, p); Bus::Impl r; r.stop(); analogRead(14); }\nvoid loop() {}\n",
                    ),
                    ("radio.h", "namespace Core { using namespace Root; }\n"),
                    ("relay.h", "namespace Root { namespace RadioNS { struct Impl { void stop() { WiFi.mode(WIFI_OFF); } }; } }\n"),
                ]
            )
        )
    ]
    + [
        (f"3file_using2_perm_{idx}", perm)
        for idx, perm in enumerate(
            itertools.permutations(
                [
                    (
                        "main.cpp",
                        "namespace Bus { using namespace Core::RadioNS; }\n"
                        "void setup() { WiFi.begin(s, p); Bus::Impl r; r.stop(); analogRead(14); }\nvoid loop() {}\n",
                    ),
                    ("radio.h", "namespace Core { using namespace Root; }\n"),
                    ("relay.h", "namespace Root { namespace RadioNS { struct Impl { void stop() { WiFi.mode(WIFI_OFF); } }; } }\n"),
                ]
            )
        )
    ]
    + [
        (f"4file_transitive_perm_{idx}", perm)
        for idx, perm in enumerate(
            itertools.permutations(
                [
                    (
                        "main.cpp",
                        "namespace Bus = Mid::RadioNS;\n"
                        "void setup() { WiFi.begin(s, p); Bus::Impl r; r.stop(); analogRead(14); }\nvoid loop() {}\n",
                    ),
                    ("mid.h", "namespace Mid { using namespace Core; }\n"),
                    ("radio.h", "namespace Core { using namespace Root; }\n"),
                    ("relay.h", "namespace Root { namespace RadioNS { struct Impl { void stop() { WiFi.mode(WIFI_OFF); } }; } }\n"),
                ]
            )
        )
    ],
)
def test_round54_crossfile_pass0b_using_and_alias_all_permutations(case_lbl: str, files_order: tuple[tuple[str, str], ...]) -> None:
    """Round 54 Major #1: double-buffered Pass 0b cross-file `using namespace` + namespace alias chains
    converge identically across ALL 6 three-file and ALL 24 four-file upload-order permutations."""
    client = _client()
    p = client.post(
        "/api/projects",
        json={
            "title": case_lbl,
            "symptom": case_lbl,
            "board_type": "ESP32-WROOM-32",
            "firmware_files": [{"path": fn, "content": src} for fn, src in files_order],
        },
    )
    assert p.status_code == 200
    r = client.post(f"/api/projects/{p.json()['project_id']}/analyze")
    assert r.status_code == 200
    got = next(f for f in r.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == "WARN", f"{case_lbl}: expected WARN, got {got}"


@pytest.mark.parametrize("stop_mode", ["normal_ns", "deep_260"])
def test_round54_unrelated_enum_usings_across_headers_never_exhaust_budget(stop_mode: str) -> None:
    """Round 54 Major #2: 15,001 unrelated enum `using N::X;` declarations split across 2 headers consume
    zero shared BFS budget and NEVER degrade an actual Wi-Fi/ADC2 overlap (`FAIL`) to `WARN`."""
    client = _client()
    if stop_mode == "deep_260":
        stop_decl = "".join(f"namespace D{i}{{" for i in range(260)) + "void stopOther(){WiFi.mode(WIFI_OFF);}" + ("}" * 260)
    else:
        stop_decl = "namespace Other { void stopOther() { WiFi.mode(WIFI_OFF); } }"
    main_cpp = (
        f"{stop_decl}\n"
        "namespace N { enum E { X = 1 }; }\n"
        "namespace Gate { void harmless() {} }\n"
        "void setup() { WiFi.begin(s, p); Gate::harmless(); analogRead(14); }\nvoid loop() {}\n"
    )
    hdr1 = "namespace H1 { " + ("using N::X;" * 7501) + " }\n"
    hdr2 = "namespace H2 { " + ("using N::X;" * 7500) + " }\n"
    p = client.post(
        "/api/projects",
        json={
            "title": f"r54_enum_budget_{stop_mode}",
            "symptom": stop_mode,
            "board_type": "ESP32-WROOM-32",
            "firmware_files": [
                {"path": "main.cpp", "content": main_cpp},
                {"path": "hdr1.h", "content": hdr1},
                {"path": "hdr2.h", "content": hdr2},
            ],
        },
    )
    assert p.status_code == 200
    pid = p.json()["project_id"]
    r = client.post(f"/api/projects/{pid}/analyze")
    assert r.status_code == 200
    got = next(f for f in r.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == "FAIL", f"r54_enum_budget_{stop_mode}: expected FAIL, got {got}"


def test_round54_crossfile_4000_distinct_fn_usings_perf_under_2s() -> None:
    """Round 54 Major #3: 3-file 200k-char payload with 4,000 distinct cross-file function `using` imports
    and 4,000 calls runs in strictly O(N) via by-name bucketing (< 2.0s on BOTH /evidence and /analyze)."""
    client = _client()
    defs_h = "namespace Src{" + "".join(f"void f{i}(){{}}" for i in range(3999)) + "void f3999(){WiFi.mode(WIFI_OFF);}}"
    usings_h = "namespace Imp{" + "".join(f"using Src::f{i};" for i in range(4000)) + "}"
    main_base = (
        "namespace Bus{using namespace Imp;}"
        "void setup(){WiFi.begin(s,p);"
        + "".join(f"Bus::f{i}();" for i in range(4000))
        + "analogRead(14);}void loop(){}"
    )
    pad = max(0, 200_000 - len(defs_h) - len(usings_h) - len(main_base))
    main_cpp = main_base + (" " * pad)
    p = client.post(
        "/api/projects",
        json={
            "title": "r54_4000_cf_fn_usings",
            "symptom": "4000 distinct cross-file fn usings",
            "board_type": "ESP32-WROOM-32",
            "firmware_files": [
                {"path": "main.cpp", "content": main_cpp},
                {"path": "usings.h", "content": usings_h},
                {"path": "defs.h", "content": defs_h},
            ],
        },
    )
    assert p.status_code == 200
    pid = p.json()["project_id"]
    t_ev = time.perf_counter()
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": "r54_4000"}})
    dt_ev = time.perf_counter() - t_ev
    assert r_ev.status_code == 200 and dt_ev < 2.0, f"r54_4000 /evidence: {r_ev.status_code} {dt_ev:.3f}s"
    t_an = time.perf_counter()
    r_an = client.post(f"/api/projects/{pid}/analyze")
    dt_an = time.perf_counter() - t_an
    assert r_an.status_code == 200 and dt_an < 2.0, f"r54_4000 /analyze: {r_an.status_code} {dt_an:.3f}s"
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == "WARN", f"r54_4000: expected WARN, got {got}"


@pytest.mark.parametrize(
    "case_lbl,files_order",
    [
        (f"3file_static_call_perm_{idx}", perm)
        for idx, perm in enumerate(
            itertools.permutations(
                [
                    (
                        "main.cpp",
                        "namespace Bus { using namespace Core::RadioNS; }\n"
                        "void setup() { WiFi.begin(s, p); Bus::Impl::stop(); analogRead(14); }\nvoid loop() {}\n",
                    ),
                    ("radio.h", "namespace Core { using namespace Root; }\n"),
                    ("relay.h", "namespace Root { namespace RadioNS { struct Impl { static void stop() { WiFi.mode(WIFI_OFF); } }; } }\n"),
                ]
            )
        )
    ]
    + [
        (
            "local_alias_static_call",
            (
                (
                    "main.cpp",
                    "namespace Bus { using namespace Core::RadioNS; }\n"
                    "void setup() { WiFi.begin(s, p); using LocalImpl = Bus::Impl; LocalImpl::stop(); analogRead(14); }\nvoid loop() {}\n",
                ),
                ("radio.h", "namespace Core { using namespace Root; }\n"),
                ("relay.h", "namespace Root { namespace RadioNS { struct Impl { static void stop() { WiFi.mode(WIFI_OFF); } }; } }\n"),
            ),
        ),
        (
            "local_using_decl_static_call",
            (
                (
                    "main.cpp",
                    "namespace Bus { using namespace Core::RadioNS; }\n"
                    "void setup() { WiFi.begin(s, p); using Bus::Impl; Impl::stop(); analogRead(14); }\nvoid loop() {}\n",
                ),
                ("radio.h", "namespace Core { using namespace Root; }\n"),
                ("relay.h", "namespace Root { namespace RadioNS { struct Impl { static void stop() { WiFi.mode(WIFI_OFF); } }; } }\n"),
            ),
        ),
    ],
)
def test_round55_static_member_call_via_using_namespace(case_lbl: str, files_order: tuple[tuple[str, str], ...]) -> None:
    """Round 55 Major #1: static member calls (`Bus::Impl::stop()`, `LocalImpl::stop()`, `Impl::stop()`)
    on types imported via `using namespace` / aliases resolve across all upload-order permutations."""
    client = _client()
    p = client.post(
        "/api/projects",
        json={
            "title": case_lbl,
            "symptom": case_lbl,
            "board_type": "ESP32-WROOM-32",
            "firmware_files": [{"path": fn, "content": src} for fn, src in files_order],
        },
    )
    assert p.status_code == 200
    r = client.post(f"/api/projects/{p.json()['project_id']}/analyze")
    assert r.status_code == 200
    got = next(f for f in r.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == "WARN", f"{case_lbl}: expected WARN, got {got}"


@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # Positive convergent-branch controls -> WARN
        (
            "if_else_two_diff_stops",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { WiFi.mode(WIFI_OFF); } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "if_else_same_stop",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { WiFi.mode(WIFI_OFF); } else { WiFi.mode(WIFI_OFF); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "if_elseif_else_all_stop",
            "void setup() { WiFi.begin(s, p); if (a) { WiFi.mode(WIFI_OFF); } else if (b) { esp_wifi_stop(); } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "braceless_if_else_stop",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) WiFi.mode(WIFI_OFF); else WiFi.disconnect(true); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "nested_if_else_stop",
            "void setup() { WiFi.begin(s, p); if (a) { if (b) { WiFi.mode(WIFI_OFF); } else { esp_wifi_stop(); } } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "if_else_helper_stops",
            "void stopA() { WiFi.mode(WIFI_OFF); }\nvoid stopB() { WiFi.disconnect(true); }\nvoid setup() { WiFi.begin(s, p); if (digitalRead(4)) { stopA(); } else { stopB(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "helper_with_convergent_if_else",
            "void stopBoth(bool fast) { if (fast) { WiFi.mode(WIFI_OFF); } else { WiFi.disconnect(true); } }\nvoid setup() { WiFi.begin(s, p); stopBoth(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # Negative proven-overlap controls -> MUST STAY FAIL
        (
            "if_without_else_must_fail",
            "void stopRadio() { WiFi.mode(WIFI_OFF); }\nvoid setup() { WiFi.begin(s, p); if (false) stopRadio(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "if_else_single_arm_stop_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { WiFi.mode(WIFI_OFF); } else { Serial.println(1); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "if_else_one_arm_restart_after_both_stop_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { WiFi.mode(WIFI_OFF); WiFi.begin(s, p); } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "if_else_both_arms_restart_after_stop_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { WiFi.mode(WIFI_OFF); WiFi.begin(s, p); } else { WiFi.disconnect(true); WiFi.begin(s, p); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "if_else_inner_if_and_else_stop_warns",
            "void setup() { WiFi.begin(s, p); if (a) { if (b) { WiFi.mode(WIFI_OFF); } } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "if_else_uninvoked_lambda_with_else_stop_warns",
            "void setup() { WiFi.begin(s, p); if (a) { auto f = [](){ WiFi.mode(WIFI_OFF); }; } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "uninvoked_lambda_no_else_stop_must_fail",
            "void setup() { WiFi.begin(s, p); auto f = [](){ WiFi.mode(WIFI_OFF); }; analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "setup_if_stop_else_return_loop_adc2_warns",
            "void setup() { WiFi.begin(s, p); if (a) { WiFi.mode(WIFI_OFF); } else { return; } }\nvoid loop() { analogRead(14); }\n",
            "WARN",
        ),
        (
            "setup_dead_if_false_stop_else_return_loop_adc2_must_fail",
            "void setup() { WiFi.begin(s, p); if (false) { WiFi.mode(WIFI_OFF); } else { return; } }\nvoid loop() { analogRead(14); }\n",
            "FAIL",
        ),
        (
            "restart_after_convergent_if_else_must_fail",
            "void setup() { WiFi.begin(s, p); if (a) { WiFi.mode(WIFI_OFF); } else { WiFi.disconnect(true); } WiFi.begin(s, p); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
    ],
)
def test_round55_convergent_if_else_wifi_stops(case_lbl: str, code_src: str, expected: str) -> None:
    """Round 55 Major #2: exhaustive `if / else if / else` chains where EVERY branch unconditionally stops
    Wi-Fi merge cleanly to `WARN`, while incomplete/restarting/returning/lambda controls stay `FAIL`."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}})
    assert r_ev.status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"




@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 1a. Local `using Radio = Noop;` shadows outer stopping `namespace Radio` -> FAIL
        (
            "local_type_alias_shadows_stopping_ns",
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "struct Noop { static void stop() {} };\n"
            "void setup() { WiFi.begin(s, p); using Radio = Noop; Radio::stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 1b. Swapped: local `using Radio = Stopper;` shadows outer empty `namespace Radio` -> WARN
        (
            "local_type_alias_shadows_empty_ns",
            "namespace Radio { void stop() {} }\n"
            "struct Stopper { static void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "void setup() { WiFi.begin(s, p); using Radio = Stopper; Radio::stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 1c. Local `typedef` and local `struct` definitions also shadow outer `namespace Radio`
        (
            "local_typedef_shadows_stopping_ns",
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "struct Noop { static void stop() {} };\n"
            "void setup() { WiFi.begin(s, p); typedef Noop Radio; Radio::stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "local_struct_shadows_stopping_ns",
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "void setup() { WiFi.begin(s, p); struct Radio { static void stop() {} }; Radio::stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 1d. Block-scoped local alias expires at `}` -> outer stopping `namespace Radio` takes over -> WARN
        (
            "block_local_alias_expires_before_outer_ns_call",
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "struct Noop { static void stop() {} };\n"
            "void setup() { WiFi.begin(s, p); { using Radio = Noop; Radio::stop(); } Radio::stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 1e. Enclosing-namespace type alias shadows outer stopping namespace -> FAIL; swapped -> WARN
        (
            "enclosing_ns_type_shadows_outer_stopping_ns",
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "struct Noop { static void stop() {} };\n"
            "namespace App { using Radio = Noop; void run() { WiFi.begin(s, p); Radio::stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "enclosing_ns_type_shadows_outer_empty_ns",
            "namespace Radio { void stop() {} }\n"
            "struct Stopper { static void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "namespace App { using Radio = Stopper; void run() { WiFi.begin(s, p); Radio::stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "WARN",
        ),
        # 1f. Unqualified static-member call via local AND global `using namespace Drivers;` -> WARN
        (
            "local_using_ns_static_member_call",
            "namespace Drivers { struct Impl { static void stop() { WiFi.mode(WIFI_OFF); } }; }\n"
            "void setup() { WiFi.begin(s, p); using namespace Drivers; Impl::stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "global_using_ns_static_member_call",
            "namespace Drivers { struct Impl { static void stop() { WiFi.mode(WIFI_OFF); } }; }\n"
            "using namespace Drivers;\n"
            "void setup() { WiFi.begin(s, p); Impl::stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 1g. Ambiguous dual `using namespace` (two types OR namespace vs type) -> MUST STAY FAIL
        (
            "ambiguous_dual_using_ns_types_must_fail",
            "namespace DriversA { struct Impl { static void stop() { WiFi.mode(WIFI_OFF); } }; }\n"
            "namespace DriversB { struct Impl { static void stop() {} }; }\n"
            "void setup() { WiFi.begin(s, p); using namespace DriversA; using namespace DriversB; Impl::stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "ambiguous_using_ns_namespace_vs_type_must_fail",
            "namespace DriversA { namespace Impl { void stop() { WiFi.mode(WIFI_OFF); } } }\n"
            "namespace DriversB { struct Impl { static void stop() {} }; }\n"
            "void setup() { WiFi.begin(s, p); using namespace DriversA; using namespace DriversB; Impl::stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
    ],
)
def test_round56_static_call_shadowing_and_using_namespace_types(case_lbl: str, code_src: str, expected: str) -> None:
    """Round 56 Major #1: local/enclosing type bindings shadow outer namespaces on qualified calls, while
    unqualified static-member calls honor visible local & global `using namespace` imports without ambiguity."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}})
    assert r_ev.status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"




@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 2a. Uninvoked lambda with >=2 stops: WARN when `else` has a reachable stop; FAIL when no other stop exists!
        (
            "uninvoked_lambda_two_stops_with_else_stop_warns",
            "void setup() { WiFi.begin(s, p); if (a) { auto f = [](){ WiFi.mode(WIFI_OFF); WiFi.disconnect(true); }; } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "uninvoked_lambda_two_stops_no_else_must_fail",
            "void setup() { WiFi.begin(s, p); auto f = [](){ WiFi.mode(WIFI_OFF); WiFi.disconnect(true); }; analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "uninvoked_lambda_in_plain_block_with_else_stop_warns",
            "void setup() { WiFi.begin(s, p); if (a) { { auto f = [](){ WiFi.mode(WIFI_OFF); WiFi.disconnect(true); }; } } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "uninvoked_lambda_in_plain_block_no_else_must_fail",
            "void setup() { WiFi.begin(s, p); { auto f = [](){ WiFi.mode(WIFI_OFF); WiFi.disconnect(true); }; } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 2b. Plain unconditional `{ ... }` compound blocks inside branch arms count as executed -> WARN
        (
            "plain_compound_block_inside_branch_stops",
            "void setup() { WiFi.begin(s, p); if (a) { { WiFi.mode(WIFI_OFF); } } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "nested_plain_compound_blocks_inside_both_branches",
            "void setup() { WiFi.begin(s, p); if (a) { { { WiFi.mode(WIFI_OFF); } } } else { { WiFi.disconnect(true); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 2c. Plain block stop followed by single-arm restart -> WARN (else arm stops Wi-Fi); BOTH arms restarting OR unconditional early return -> FAIL
        (
            "plain_block_stop_then_one_arm_restart_warns",
            "void setup() { WiFi.begin(s, p); if (a) { { WiFi.mode(WIFI_OFF); } WiFi.begin(s, p); } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "plain_block_stop_then_both_arms_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (a) { { WiFi.mode(WIFI_OFF); } WiFi.begin(s, p); } else { { WiFi.disconnect(true); } WiFi.begin(s, p); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "conditional_return_before_plain_block_stop_warns",
            "void setup() { WiFi.begin(s, p); if (a) { if (b) return; { WiFi.mode(WIFI_OFF); } } else { WiFi.disconnect(true); } }\nvoid loop() { analogRead(14); }\n",
            "WARN",
        ),
        (
            "unconditional_return_before_plain_block_stop_must_fail",
            "void setup() { WiFi.begin(s, p); return; { WiFi.mode(WIFI_OFF); } }\nvoid loop() { analogRead(14); }\n",
            "FAIL",
        ),
    ],
)
def test_round56_convergent_branch_lambda_and_plain_blocks(case_lbl: str, code_src: str, expected: str) -> None:
    """Round 56 Major #2: uninvoked lambdas with 2+ stops never count as executed branch stops, while plain
    unconditional `{ ... }` compound blocks inside branches do (still respecting restarts and early exits)."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}})
    assert r_ev.status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"




@pytest.mark.parametrize("edges,top_down,expected", [
    (8, True, "WARN"),
    (8, False, "WARN"),
    (9, True, "FAIL"),
    (9, False, "FAIL"),
    (10, True, "FAIL"),
    (10, False, "FAIL"),
    (16, True, "FAIL"),
    (16, False, "FAIL"),
])
def test_round56_unrelated_convergent_helper_never_widens_8_hop_cap(edges: int, top_down: bool, expected: str) -> None:
    """Round 56 Major #3b: adding an unrelated convergent `if/else` stop helper NEVER resets origin hop depth
    or allows 9/10/16-hop chains to bypass the exact 8-call-edge propagation bound."""
    client = _client()
    decls = [f"void h{k}();" for k in range(edges)]
    defs = ["void h0() { WiFi.mode(WIFI_OFF); }"] + [f"void h{k}() {{ h{k - 1}(); }}" for k in range(1, edges)]
    ordered_defs = list(reversed(defs)) if top_down else defs
    unrelated = "void unrelatedConv(bool b) { if (b) { WiFi.mode(WIFI_OFF); } else { WiFi.disconnect(true); } }\n"
    code_src = (
        unrelated
        + "\n".join(decls)
        + "\n"
        + "\n".join(ordered_defs)
        + f"\nvoid setup() {{ WiFi.begin(s, p); h{edges - 1}(); analogRead(14); }}\nvoid loop() {{}}\n"
    )
    pid = _new_project(client, code=code_src, symptom=f"r56_hop_{edges}_{top_down}", board_type="ESP32-WROOM-32")
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"edges={edges} top_down={top_down}: expected {expected}, got {got}"


def test_round56_nested_convergent_helper_called_in_caller_branches() -> None:
    """Round 56 Major #3a: `stopRadio()` converges across `stopA()`/`stopB()`, and `setup()` converges across
    calling `stopRadio()` in both `if`/`else` arms (within 2 call edges <= 8) -> WARN."""
    client = _client()
    code_src = (
        "void stopA() { WiFi.mode(WIFI_OFF); }\n"
        "void stopB() { WiFi.disconnect(true); }\n"
        "void stopRadio(bool fast) { if (fast) { stopA(); } else { stopB(); } }\n"
        "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { stopRadio(true); } else { stopRadio(false); } analogRead(14); }\n"
        "void loop() {}\n"
    )
    pid = _new_project(client, code=code_src, symptom="r56_nested_conv_helper", board_type="ESP32-WROOM-32")
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": "r56_nested"}})
    assert r_ev.status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == "WARN", f"nested convergent helper: expected WARN, got {got}"


@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 4a. Exact Round 56 repro: `reconnect()` after stop in both branches -> FAIL
        (
            "branch_reconnect_both_arms_must_fail",
            "void reconnect() { WiFi.begin(s, p); }\n"
            "void setup() { WiFi.begin(s, p); if (a) { WiFi.mode(WIFI_OFF); reconnect(); } else { WiFi.disconnect(true); reconnect(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 4b. Single-arm restart after BOTH arms stopped -> conditional overlap -> WARN (calibrated per v1.13!)
        (
            "branch_reconnect_one_arm_after_both_stop_warns",
            "void reconnect() { WiFi.begin(s, p); }\n"
            "void setup() { WiFi.begin(s, p); if (a) { WiFi.mode(WIFI_OFF); reconnect(); } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 4c. Transitive `reconnectWrap() -> reconnect()` on BOTH arms -> FAIL; on ONE arm after both stop -> WARN
        (
            "branch_transitive_reconnect_both_arms_must_fail",
            "void reconnect() { WiFi.begin(s, p); }\n"
            "void reconnectWrap() { reconnect(); }\n"
            "void setup() { WiFi.begin(s, p); if (a) { WiFi.mode(WIFI_OFF); reconnectWrap(); } else { WiFi.disconnect(true); reconnectWrap(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "branch_transitive_reconnect_one_arm_warns",
            "void reconnect() { WiFi.begin(s, p); }\n"
            "void reconnectWrap() { reconnect(); }\n"
            "void setup() { WiFi.begin(s, p); if (a) { WiFi.mode(WIFI_OFF); reconnectWrap(); } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 4d. Conditional `maybeReconnect()` inside branch after both arms stop -> conditional overlap -> WARN;
        #     inside a helper, `maybeReconnect()` still prevents the helper from entering `stop_depth` -> FAIL!
        (
            "branch_conditional_reconnect_after_both_stop_warns",
            "void maybeReconnect(bool r) { if (r) { WiFi.begin(s, p); } }\n"
            "void setup() { WiFi.begin(s, p); if (a) { WiFi.mode(WIFI_OFF); maybeReconnect(flag); } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "helper_stop_then_conditional_reconnect_blocks_stop_helper",
            "void maybeReconnect(bool r) { if (r) { WiFi.begin(s, p); } }\n"
            "void stopMaybeRestart() { WiFi.mode(WIFI_OFF); maybeReconnect(flag); }\n"
            "void setup() { WiFi.begin(s, p); stopMaybeRestart(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 4e. Unconditional `reconnect()` AFTER convergent `if/else` stop -> FAIL
        (
            "post_merge_reconnect_must_fail",
            "void reconnect() { WiFi.begin(s, p); }\n"
            "void setup() { WiFi.begin(s, p); if (a) { WiFi.mode(WIFI_OFF); } else { WiFi.disconnect(true); } reconnect(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 4f. Stop helper that calls `reconnect()` before returning -> FAIL
        (
            "stop_helper_calling_reconnect_must_fail",
            "void reconnect() { WiFi.begin(s, p); }\n"
            "void badStop() { WiFi.mode(WIFI_OFF); reconnect(); }\n"
            "void setup() { WiFi.begin(s, p); badStop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 4g. Positive control: stopped AGAIN after `reconnect()` inside branch -> WARN
        (
            "branch_reconnect_then_stop_again_warns",
            "void reconnect() { WiFi.begin(s, p); }\n"
            "void setup() { WiFi.begin(s, p); if (a) { WiFi.mode(WIFI_OFF); reconnect(); WiFi.disconnect(true); } else { esp_wifi_stop(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 4h. Positive control: helper starts Wi-Fi then stops via verified helper before returning -> WARN
        (
            "helper_starts_then_stops_via_helper_warns",
            "void stopHw() { WiFi.mode(WIFI_OFF); }\n"
            "void resetAndStop() { WiFi.begin(s, p); stopHw(); }\n"
            "void setup() { WiFi.begin(s, p); if (a) { resetAndStop(); } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
    ],
)
def test_round56_helper_mediated_wifi_restart_blocks_convergence(case_lbl: str, code_src: str, expected: str) -> None:
    """Round 56 Major #4: helper-mediated Wi-Fi restarts (`reconnect()`) inside branches, after merges, or inside
    stop helpers block false stop claims (`FAIL`), while re-stopped helpers stay `WARN`."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}})
    assert r_ev.status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"




def test_round56_deep_braceless_nested_if_strict_linear_perf() -> None:
    """Round 56 Minor: 2,000-deep braceless nested `if` statements stay strictly O(N) (< 1.0s per request)
    on BOTH `/evidence` and `/analyze`, with zero crashes: reachable `if (a)` chain -> `WARN`, paired with
    dead-outer `if (false)` 2,000-deep control -> `FAIL`."""
    client = _client()
    code_src = (
        "void setup() { WiFi.begin(s, p); "
        + ("if (a) " * 2000)
        + "WiFi.mode(WIFI_OFF); else WiFi.disconnect(true); analogRead(14); }\nvoid loop() {}\n"
    )
    pid = _new_project(client, code=code_src, symptom="r56_braceless_2000_if", board_type="ESP32-WROOM-32")
    t_ev = time.perf_counter()
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": "r56_2000"}})
    dt_ev = time.perf_counter() - t_ev
    assert r_ev.status_code == 200 and dt_ev < 1.0, f"/evidence: {r_ev.status_code} {dt_ev:.3f}s"
    t_an = time.perf_counter()
    r_an = client.post(f"/api/projects/{pid}/analyze")
    dt_an = time.perf_counter() - t_an
    assert r_an.status_code == 200 and dt_an < 1.0, f"/analyze: {r_an.status_code} {dt_an:.3f}s"
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == "WARN", f"r56_braceless_2000_if: expected WARN, got {got}"

    # Dead-outer `if (false)` 2,000-deep braceless nested `if` control -> MUST stay `FAIL` AND < 1.0s!
    dead_code = (
        "void setup() { WiFi.begin(s, p); if (false) "
        + ("if (a) " * 2000)
        + "WiFi.mode(WIFI_OFF); else WiFi.disconnect(true); analogRead(14); }\nvoid loop() {}\n"
    )
    pid_d = _new_project(client, code=dead_code, symptom="r56_braceless_2000_dead_if", board_type="ESP32-WROOM-32")
    t_dev = time.perf_counter()
    r_dev = client.post(f"/api/projects/{pid_d}/evidence", json={"qa_answers": {"note": "r56_2000_dead"}})
    dt_dev = time.perf_counter() - t_dev
    assert r_dev.status_code == 200 and dt_dev < 1.0, f"/evidence dead: {r_dev.status_code} {dt_dev:.3f}s"
    t_dan = time.perf_counter()
    r_dan = client.post(f"/api/projects/{pid_d}/analyze")
    dt_dan = time.perf_counter() - t_dan
    assert r_dan.status_code == 200 and dt_dan < 1.0, f"/analyze dead: {r_dan.status_code} {dt_dan:.3f}s"
    got_d = next(f for f in r_dan.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got_d == "FAIL", f"r56_braceless_2000_dead_if: expected FAIL, got {got_d}"


@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 1a. Exact Round 57 Major #1 repro: local struct static stop() WITHOUT outer namespace Radio -> WARN
        (
            "local_struct_static_stop_no_outer_ns",
            "void setup() { WiFi.begin(s, p); struct Radio { static void stop() { WiFi.mode(WIFI_OFF); } }; Radio::stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 1b. Local struct static stop() WITH outer empty namespace Radio -> WARN
        (
            "local_struct_static_stop_with_outer_empty_ns",
            "namespace Radio { void stop() {} }\n"
            "void setup() { WiFi.begin(s, p); struct Radio { static void stop() { WiFi.mode(WIFI_OFF); } }; Radio::stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 1c. Reverse control: local struct empty static stop() shadows outer stopping namespace Radio -> FAIL
        (
            "local_struct_empty_stop_shadows_outer_stopping_ns",
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "void setup() { WiFi.begin(s, p); struct Radio { static void stop() {} }; Radio::stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 1d. Uncalled local struct static stop() MUST NEVER stop Wi-Fi -> FAIL
        (
            "local_struct_uncalled_stop_must_fail",
            "void setup() { WiFi.begin(s, p); struct Radio { static void stop() { WiFi.mode(WIFI_OFF); } }; analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 1e. Uncalled local struct inside if-branch when `else` has reachable stop -> WARN (no-`else` uncalled is 1d above -> FAIL)
        (
            "local_struct_uncalled_with_else_stop_warns",
            "void setup() { WiFi.begin(s, p); if (a) { struct Radio { static void stop() { WiFi.mode(WIFI_OFF); } }; } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 1f. Local struct calling outer helper OR sibling static method -> WARN
        (
            "local_struct_calls_outer_helper",
            "void hwOff() { WiFi.mode(WIFI_OFF); }\n"
            "void setup() { WiFi.begin(s, p); struct Radio { static void stop() { hwOff(); } }; Radio::stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "local_struct_calls_sibling_method",
            "void setup() { WiFi.begin(s, p); struct Radio { static void inner() { WiFi.mode(WIFI_OFF); } static void stop() { inner(); } }; Radio::stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 1g. Non-static member call on local struct instance -> WARN
        (
            "local_struct_member_instance_stop",
            "void setup() { WiFi.begin(s, p); struct Radio { void stop() { WiFi.mode(WIFI_OFF); } }; Radio r; r.stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 1h. Block-scoped local stopping struct expires at `}` -> outer empty namespace takes over -> FAIL
        (
            "local_struct_block_scope_expires",
            "namespace Radio { void stop() {} }\n"
            "void setup() { WiFi.begin(s, p); { struct Radio { static void stop() { WiFi.mode(WIFI_OFF); } }; } Radio::stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
    ],
)
def test_round57_local_struct_methods_stop_empty_and_uncalled(case_lbl: str, code_src: str, expected: str) -> None:
    """Round 57 Major #1: function-local `struct`/`class` inline methods bind to their real definitions (both
    stopping `WARN` and empty `FAIL`), never leaking uncalled method bodies into enclosing scopes."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}})
    assert r_ev.status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"




@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 2a. Exact Round 57 Major #2 repro: App's `using namespace Driver;` beats global stopping `::Radio` -> FAIL
        (
            "inner_using_ns_empty_type_beats_global_stopping_ns",
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace App { namespace Driver { struct Radio { static void stop() {} }; } using namespace Driver; void sample() { WiFi.begin(s, p); Radio::stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        # 2b. Swapped Round 57 Major #2 repro: App's `using namespace Driver;` stopping type beats global empty `::Radio` -> WARN
        (
            "inner_using_ns_stopping_type_beats_global_empty_ns",
            "namespace Radio { void stop() {} }\n"
            "namespace App { namespace Driver { struct Radio { static void stop() { WiFi.mode(WIFI_OFF); } }; } using namespace Driver; void sample() { WiFi.begin(s, p); Radio::stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "WARN",
        ),
        # 2c. Local `using namespace Driver;` inside `App::sample()` also beats global `::Radio` in both directions
        (
            "local_using_ns_inside_app_empty_beats_global_stopping",
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace App { namespace Driver { struct Radio { static void stop() {} }; } void sample() { using namespace Driver; WiFi.begin(s, p); Radio::stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "local_using_ns_inside_app_stopping_beats_global_empty",
            "namespace Radio { void stop() {} }\n"
            "namespace App { namespace Driver { struct Radio { static void stop() { WiFi.mode(WIFI_OFF); } }; } void sample() { using namespace Driver; WiFi.begin(s, p); Radio::stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "WARN",
        ),
        # 2d. Same-level dual import ambiguity inside App MUST stay FAIL even when global `::Radio` stops!
        (
            "inner_dual_import_ambiguous_never_falls_through_to_global",
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace App { namespace D1 { struct Radio { static void stop() { WiFi.mode(WIFI_OFF); } }; } namespace D2 { struct Radio { static void stop() {} }; } using namespace D1; using namespace D2; void sample() { WiFi.begin(s, p); Radio::stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        # 2e. Object declaration `Radio r; r.stop();` inside App also honors closer `using namespace Driver;`
        (
            "inner_using_ns_obj_decl_empty_beats_global_stopping",
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } };\n"
            "namespace App { namespace Driver { struct Radio { void stop() {} }; } using namespace Driver; void sample() { WiFi.begin(s, p); Radio r; r.stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "inner_using_ns_obj_decl_stopping_beats_global_empty",
            "struct Radio { void stop() {} };\n"
            "namespace App { namespace Driver { struct Radio { void stop() { WiFi.mode(WIFI_OFF); } }; } using namespace Driver; void sample() { WiFi.begin(s, p); Radio r; r.stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "WARN",
        ),
        # 2f. Unqualified free function `stop();` inside App honors closer `using namespace Driver;`
        (
            "inner_using_ns_free_fn_empty_beats_global_stopping",
            "void stop() { WiFi.mode(WIFI_OFF); }\n"
            "namespace App { namespace Driver { void stop() {} } using namespace Driver; void sample() { WiFi.begin(s, p); stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "inner_using_ns_free_fn_stopping_beats_global_empty",
            "void stop() {}\n"
            "namespace App { namespace Driver { void stop() { WiFi.mode(WIFI_OFF); } } using namespace Driver; void sample() { WiFi.begin(s, p); stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "WARN",
        ),
        # 2g. Imported child namespace inside App beats global `::Radio` in both directions
        (
            "inner_using_ns_child_ns_empty_beats_global_stopping",
            "namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } }\n"
            "namespace App { namespace Driver { namespace Radio { void stop() {} } } using namespace Driver; void sample() { WiFi.begin(s, p); Radio::stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "inner_using_ns_child_ns_stopping_beats_global_empty",
            "namespace Radio { void stop() {} }\n"
            "namespace App { namespace Driver { namespace Radio { void stop() { WiFi.mode(WIFI_OFF); } } } using namespace Driver; void sample() { WiFi.begin(s, p); Radio::stop(); analogRead(14); } }\n"
            "void setup() {}\nvoid loop() {}\n",
            "WARN",
        ),
    ],
)
def test_round57_inner_using_namespace_beats_outer_same_name(case_lbl: str, code_src: str, expected: str) -> None:
    """Round 57 Major #2: ISO C++ `[namespace.udir]` per-scope lookup resolves closer `using namespace` imports
    (static calls, object declarations, child namespaces, and free functions) before moving to outer global scope,
    while rejecting same-level ambiguity."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}})
    assert r_ev.status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"




@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 3a. Exact Round 57 Major #3 repro: helper stops then calls `reconnectWiFi()` on BOTH branches -> FAIL
        (
            "helper_both_branches_reconnect_helper_must_fail",
            "void reconnectWiFi() { WiFi.begin(s, p); }\n"
            "void cycleWiFi(bool a) { if (a) { WiFi.mode(WIFI_OFF); reconnectWiFi(); } else { WiFi.disconnect(true); reconnectWiFi(); } }\n"
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); cycleWiFi(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 3b. Direct `WiFi.begin()` at end of BOTH branches of `cycleWiFi()` -> FAIL
        (
            "helper_both_branches_direct_wifi_begin_must_fail",
            "void cycleWiFi(bool a) { if (a) { WiFi.mode(WIFI_OFF); WiFi.begin(s, p); } else { WiFi.disconnect(true); WiFi.begin(s, p); } }\n"
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); cycleWiFi(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 3c. Direct convergent restart in `setup()` itself after stop -> FAIL
        (
            "setup_direct_convergent_restart_after_stop_must_fail",
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); if (digitalRead(4)) { WiFi.begin(s, p); } else { WiFi.softAP(s, p); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 3d. Safety control: `cycleWiFi` may conditionally stop after restart in one branch -> MUST STAY WARN
        (
            "helper_restart_then_maybe_stop_in_branch_warns",
            "void reconnectWiFi() { WiFi.begin(s, p); }\n"
            "void maybeStop(bool x) { if (x) { WiFi.mode(WIFI_OFF); } }\n"
            "void cycleWiFi(bool a) { if (a) { reconnectWiFi(); maybeStop(flag); } else { reconnectWiFi(); } }\n"
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); cycleWiFi(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 3e. Safety control: `cycleWiFi` calls `maybeStop` after convergent restart merge -> MUST STAY WARN
        (
            "helper_restart_then_post_merge_maybe_stop_warns",
            "void reconnectWiFi() { WiFi.begin(s, p); }\n"
            "void maybeStop(bool x) { if (x) { WiFi.mode(WIFI_OFF); } }\n"
            "void cycleWiFi(bool a) { if (a) { WiFi.mode(WIFI_OFF); reconnectWiFi(); } else { WiFi.disconnect(true); reconnectWiFi(); } maybeStop(flag); }\n"
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); cycleWiFi(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 3f. Safety control: `cycleWiFi` restarts on ONLY ONE branch -> MUST STAY WARN
        (
            "helper_restart_one_branch_only_warns",
            "void reconnectWiFi() { WiFi.begin(s, p); }\n"
            "void cycleWiFi(bool a) { if (a) { WiFi.mode(WIFI_OFF); reconnectWiFi(); } else { WiFi.disconnect(true); } }\n"
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); cycleWiFi(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 3g. Safety control: `setup()` stops Wi-Fi AGAIN after `cycleWiFi()` before `analogRead(14)` -> MUST STAY WARN
        (
            "setup_stops_after_cycle_wifi_warns",
            "void reconnectWiFi() { WiFi.begin(s, p); }\n"
            "void cycleWiFi(bool a) { if (a) { WiFi.mode(WIFI_OFF); reconnectWiFi(); } else { WiFi.disconnect(true); reconnectWiFi(); } }\n"
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); cycleWiFi(digitalRead(4)); WiFi.mode(WIFI_OFF); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
    ],
)
def test_round57_convergent_branch_wifi_restart_helpers(case_lbl: str, code_src: str, expected: str) -> None:
    """Round 57 Major #3: symmetric convergent-branch Wi-Fi restart propagation detects proven post-stop overlap
    (`FAIL`) while conservatively staying `WARN` whenever any path might re-stop Wi-Fi."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}})
    assert r_ev.status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"




@pytest.mark.parametrize("edges,expected", [(8, "FAIL"), (9, "WARN")])
def test_round57_convergent_restart_helper_respects_8_hop_cap(edges: int, expected: str) -> None:
    """Round 57 Major #3: symmetric helper start propagation honors the exact 8-call-edge cap even with an
    unrelated convergent start helper present (8 edges -> FAIL; 9 edges -> WARN)."""
    client = _client()
    decls = [f"void s{k}();" for k in range(edges)]
    defs = ["void s0() { WiFi.begin(s, p); }"] + [f"void s{k}() {{ s{k - 1}(); }}" for k in range(1, edges)]
    unrelated = "void unrelatedStart(bool b) { if (b) { WiFi.begin(s, p); } else { WiFi.softAP(s, p); } }\n"
    code_src = (
        unrelated
        + "\n".join(decls)
        + "\n"
        + "\n".join(defs)
        + f"\nvoid setup() {{ WiFi.begin(s, p); WiFi.mode(WIFI_OFF); s{edges - 1}(); analogRead(14); }}\nvoid loop() {{}}\n"
    )
    pid = _new_project(client, code=code_src, symptom=f"r57_start_hop_{edges}", board_type="ESP32-WROOM-32")
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"start edges={edges}: expected {expected}, got {got}"


@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 1a. Exact Round 58 Major #1 repro: local `struct Radio { ... } radio; radio.stop();` -> WARN
        (
            "local_struct_trailing_var_stop_warns",
            "void setup() { WiFi.begin(s, p); struct Radio { void stop() { WiFi.mode(WIFI_OFF); } } radio; radio.stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 1b. Reverse control: local `struct Radio { void stop() {} } radio; radio.stop();` -> FAIL
        (
            "local_struct_trailing_var_empty_must_fail",
            "void setup() { WiFi.begin(s, p); struct Radio { void stop() {} } radio; radio.stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 1c. Anonymous local struct with trailing variable (`struct { ... } radio;`) -> WARN & empty -> FAIL
        (
            "local_anon_struct_trailing_var_stop_warns",
            "void setup() { WiFi.begin(s, p); struct { void stop() { WiFi.mode(WIFI_OFF); } } radio; radio.stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "local_anon_struct_trailing_var_empty_must_fail",
            "void setup() { WiFi.begin(s, p); struct { void stop() {} } radio; radio.stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 1d. Local struct trailing array + pointer + typedef declarators -> WARN
        (
            "local_struct_trailing_array_stop_warns",
            "void setup() { WiFi.begin(s, p); struct Radio { void stop() { WiFi.mode(WIFI_OFF); } } radios[1]; radios[0].stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "local_typedef_anon_struct_stop_warns",
            "void setup() { WiFi.begin(s, p); typedef struct { void stop() { WiFi.mode(WIFI_OFF); } } RadioT; RadioT r; r.stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 1e. Outer global struct with trailing declarator (`struct Radio { ... } radio;`) -> WARN & empty -> FAIL
        (
            "outer_struct_trailing_var_stop_warns",
            "struct Radio { void stop() { WiFi.mode(WIFI_OFF); } } radio;\n"
            "void setup() { WiFi.begin(s, p); radio.stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "outer_struct_trailing_var_empty_must_fail",
            "struct Radio { void stop() {} } radio;\n"
            "void setup() { WiFi.begin(s, p); radio.stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 1f. Outer anonymous struct trailing var & outer `typedef struct { ... } RadioT;` -> WARN & empty -> FAIL
        (
            "outer_anon_struct_trailing_var_stop_warns",
            "struct { void stop() { WiFi.mode(WIFI_OFF); } } radio;\n"
            "void setup() { WiFi.begin(s, p); radio.stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "outer_anon_struct_trailing_var_empty_must_fail",
            "struct { void stop() {} } radio;\n"
            "void setup() { WiFi.begin(s, p); radio.stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "outer_typedef_anon_struct_stop_warns",
            "typedef struct { void stop() { WiFi.mode(WIFI_OFF); } } RadioT;\n"
            "RadioT radio;\n"
            "void setup() { WiFi.begin(s, p); radio.stop(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "outer_typedef_anon_struct_empty_must_fail",
            "typedef struct { void stop() {} } RadioT;\n"
            "RadioT radio;\n"
            "void setup() { WiFi.begin(s, p); radio.stop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
    ],
)
def test_round58_trailing_struct_declarators_local_and_outer(case_lbl: str, code_src: str, expected: str) -> None:
    """Round 58 Major #1: trailing declarators (`struct Radio { ... } radio;`, anonymous structs, arrays, typedefs,
    both local and outer) bind to their real type definitions for both stopping (`WARN`) and empty (`FAIL`) controls."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}})
    assert r_ev.status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"




@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 2a. Exact Round 58 Major #2 Repro 1: `cycle(pin)` then `maybeStop(pin)` before `analogRead(14)` -> WARN
        (
            "caller_cycle_then_maybe_stop_warns",
            "void cycle(bool a) { if (a) { WiFi.begin(s, p); } else { WiFi.softAP(s, p); } }\n"
            "void maybeStop(bool x) { if (x) { WiFi.mode(WIFI_OFF); } }\n"
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); cycle(digitalRead(4)); maybeStop(digitalRead(13)); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 2b. Exact Round 58 Major #2 Repro 2: `if/else` in `setup()` where BOTH arms stop and only one restarts -> WARN
        (
            "setup_both_arms_stop_one_arm_reconnect_warns",
            "void reconnect() { WiFi.begin(s, p); }\n"
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { WiFi.mode(WIFI_OFF); reconnect(); } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 2c. Positive `FAIL` controls: dead `if (false) doStop();`, dead `maybeStop` body, or `maybeStop` BEFORE `cycle()`!
        (
            "dead_if_false_do_stop_must_fail",
            "void doStop() { WiFi.mode(WIFI_OFF); }\n"
            "void setup() { WiFi.begin(s, p); if (false) doStop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "dead_if_false_maybe_stop_must_fail",
            "void maybeStop(bool x) { if (x) { WiFi.mode(WIFI_OFF); } }\n"
            "void setup() { WiFi.begin(s, p); if (false) maybeStop(true); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "dead_helper_if_false_body_must_fail",
            "void deadStop() { if (false) { WiFi.mode(WIFI_OFF); } }\n"
            "void setup() { WiFi.begin(s, p); deadStop(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "maybe_stop_before_cycle_must_fail",
            "void cycle(bool a) { if (a) { WiFi.begin(s, p); } else { WiFi.softAP(s, p); } }\n"
            "void maybeStop(bool x) { if (x) { WiFi.mode(WIFI_OFF); } }\n"
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); maybeStop(digitalRead(13)); cycle(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "setup_both_arms_stop_both_arms_reconnect_must_fail",
            "void reconnect() { WiFi.begin(s, p); }\n"
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { WiFi.mode(WIFI_OFF); reconnect(); } else { WiFi.disconnect(true); reconnect(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 2d. Runtime `if (pin) doStop();` (non-`false`!) -> WARN; same-block unconditional restart after stop -> FAIL
        (
            "runtime_if_pin_do_stop_warns",
            "void doStop() { WiFi.mode(WIFI_OFF); }\n"
            "void setup() { WiFi.begin(s, p); if (digitalRead(13)) { doStop(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "same_block_stop_then_uncond_restart_must_fail",
            "void doStop() { WiFi.mode(WIFI_OFF); }\n"
            "void setup() { WiFi.begin(s, p); if (digitalRead(13)) { doStop(); WiFi.begin(s, p); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_block_maybe_stop_then_uncond_restart_must_fail",
            "void maybeStop(bool x) { if (x) { WiFi.mode(WIFI_OFF); } }\n"
            "void setup() { WiFi.begin(s, p); if (digitalRead(13)) { maybeStop(digitalRead(12)); WiFi.begin(s, p); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_block_if_stop_else_restart_warns",
            "void doStop() { WiFi.mode(WIFI_OFF); }\n"
            "void setup() { WiFi.begin(s, p); if (digitalRead(13)) { if (digitalRead(12)) doStop(); else WiFi.begin(s, p); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
    ],
)
def test_round58_possible_stop_reaches_adc2_while_dead_stops_fail(case_lbl: str, code_src: str, expected: str) -> None:
    """Round 58 Major #2: reachable `maybeStop(pin)` helpers and exhaustive all-arms-stop/one-arm-restart branches
    propagate `possible_stop` to ADC2 reads (`WARN`), while statically dead `if (false)` stops strictly remain `FAIL`."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}})
    assert r_ev.status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"




def test_round58_local_struct_method_event_attribution_uncalled_vs_called() -> None:
    """Round 58 Minor: uncalled local `struct` methods re-attribute their body Wi-Fi start/stop events to the local
    method scope (NEVER leaving a stray `setup` event), while calling `Radio::start()` emits a `setup` event (`FAIL`)."""
    from analyzers.code_analyzer import analyze_firmware
    from context.schemas import FirmwareFileInput

    uncalled_src = (
        "void setup() { struct Radio { static void start() { WiFi.begin(s, p); } }; analogRead(14); }\nvoid loop() {}\n"
    )
    called_src = (
        "void setup() { struct Radio { static void start() { WiFi.begin(s, p); } }; Radio::start(); analogRead(14); }\nvoid loop() {}\n"
    )
    info_uncalled = analyze_firmware(
        [FirmwareFileInput(path="main.cpp", content=uncalled_src)], symptom="uncalled local start", board_type="ESP32-WROOM-32"
    )
    assert all(w["scope"] != "setup" for w in info_uncalled["wifi_active_starts"]), info_uncalled["wifi_active_starts"]
    assert any(w["scope"] == "func:Radio::start" for w in info_uncalled["wifi_active_starts"])

    info_called = analyze_firmware(
        [FirmwareFileInput(path="main.cpp", content=called_src)], symptom="called local start", board_type="ESP32-WROOM-32"
    )
    assert any(w["scope"] == "setup" and not w["conditional"] for w in info_called["wifi_active_starts"])

    client = _client()
    for lbl, src, exp in (("uncalled_local_start", uncalled_src, "WARN"), ("called_local_start", called_src, "FAIL")):
        pid = _new_project(client, code=src, symptom=lbl, board_type="ESP32-WROOM-32")
        assert client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": lbl}}).status_code == 200
        r_an = client.post(f"/api/projects/{pid}/analyze")
        assert r_an.status_code == 200
        got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
        assert got == exp, f"{lbl}: expected {exp}, got {got}"


@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # Major #1: direct conditional stop in setup()/loop() -> WARN; dead if(false) & same-block restart -> FAIL
        (
            "r59_direct_cond_stop_in_setup_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r59_direct_dead_if_false_stop_in_setup_must_fail",
            "void setup() { WiFi.begin(s, p); if (false) { esp_wifi_stop(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "r59_direct_same_block_stop_then_restart_in_setup_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); WiFi.begin(s, p); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # Cross-iteration pattern (3) control from v1.18: setup() stops (defeats k=1), loop() restarts after ADC2 (k>=2 -> FAIL!)
        (
            "r59_v118_setup_stop_loop_wrap_around_must_fail",
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); }\nvoid loop() { analogRead(14); WiFi.begin(s, p); }\n",
            "FAIL",
        ),
        # Major #3: invoked local lambdas (named, IIFE, parenthesized IIFE, C++20 generic, helper-calling) -> WARN; uninvoked/dead/cancelled -> FAIL
        (
            "r59_named_lambda_invoked_stop_warns",
            "void setup() { WiFi.begin(s, p); auto off = []() { esp_wifi_stop(); }; off(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r59_iife_lambda_stop_warns",
            "void setup() { WiFi.begin(s, p); []() { esp_wifi_stop(); }(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r59_paren_iife_lambda_stop_warns",
            "void setup() { WiFi.begin(s, p); ([]() { esp_wifi_stop(); })(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r59_cpp20_generic_lambda_invoked_stop_warns",
            "void setup() { WiFi.begin(s, p); auto off = []<class T>(T) { esp_wifi_stop(); }; off(1); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r59_lambda_calling_helper_stop_warns",
            "void hwOff() { esp_wifi_stop(); }\n"
            "void setup() { WiFi.begin(s, p); auto off = []() { hwOff(); }; off(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "r59_lambda_uninvoked_must_fail",
            "void setup() { WiFi.begin(s, p); auto off = []() { esp_wifi_stop(); }; analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "r59_lambda_dead_if_false_call_must_fail",
            "void setup() { WiFi.begin(s, p); auto off = []() { esp_wifi_stop(); }; if (false) off(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "r59_lambda_same_block_stop_restart_must_fail",
            "void setup() { WiFi.begin(s, p); auto off = []() { if (digitalRead(4)) { esp_wifi_stop(); WiFi.begin(s, p); } }; off(); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # Major #4: helper with same-block stop then unconditional restart (direct & helper-called) -> FAIL; conditional restart -> WARN
        (
            "r59_helper_same_block_direct_stop_restart_must_fail",
            "void refresh(bool x) { if (x) { esp_wifi_stop(); WiFi.begin(s, p); } }\n"
            "void setup() { WiFi.begin(s, p); refresh(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "r59_helper_same_block_call_stop_restart_must_fail",
            "void doStop() { esp_wifi_stop(); }\n"
            "void reconnect() { WiFi.begin(s, p); }\n"
            "void refresh(bool x) { if (x) { doStop(); reconnect(); } }\n"
            "void setup() { WiFi.begin(s, p); refresh(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "r59_helper_same_block_nested_stop_then_outer_restart_must_fail",
            "void refresh(bool x, bool y) { if (x) { if (y) { esp_wifi_stop(); } WiFi.begin(s, p); } }\n"
            "void setup() { WiFi.begin(s, p); refresh(digitalRead(4), digitalRead(5)); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "r59_helper_same_block_stop_then_cond_restart_warns",
            "void refresh(bool x, bool y) { if (x) { esp_wifi_stop(); if (y) WiFi.begin(s, p); } }\n"
            "void setup() { WiFi.begin(s, p); refresh(digitalRead(4), digitalRead(5)); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # Major #5: nested braceless dead `if (false) if (x) esp_wifi_stop(); else WiFi.disconnect(true);` -> FAIL; outer else -> WARN
        (
            "r59_nested_braceless_dead_if_false_in_helper_must_fail",
            "void deadBranch(bool x) { if (false) if (x) esp_wifi_stop(); else WiFi.disconnect(true); }\n"
            "void setup() { WiFi.begin(s, p); deadBranch(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "r59_nested_braceless_dead_if_false_in_setup_must_fail",
            "void setup() { WiFi.begin(s, p); if (false) if (digitalRead(4)) esp_wifi_stop(); else WiFi.disconnect(true); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "r59_nested_braceless_dead_while_false_must_fail",
            "void setup() { WiFi.begin(s, p); while (false) if (digitalRead(4)) esp_wifi_stop(); else WiFi.disconnect(true); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "r59_dead_if_false_with_live_outer_else_warns",
            "void setup() { WiFi.begin(s, p); if (false) { esp_wifi_stop(); } else { WiFi.disconnect(true); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
    ],
)
def test_round59_direct_stops_lambdas_helper_cancel_and_dead_branches(case_lbl: str, code_src: str, expected: str) -> None:
    """Round 59 Majors #1, #3, #4, #5 + v1.18 cross-iteration pattern (3) control."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    assert client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}}).status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"




@pytest.mark.parametrize(
    "edges,expected",
    [
        (2, "WARN"),
        (3, "WARN"),
        (7, "WARN"),
        (8, "WARN"),
        (9, "FAIL"),
    ],
)
def test_round59_conditional_wrapper_chain_exact_2_to_8_vs_9_hops(edges: int, expected: str) -> None:
    """Round 59 Major #2: conditional wrapper `r_{edges-1}` calling a multi-hop stop chain `r_{edges-2} -> ... -> r0`
    propagates `possible_stop` cleanly for 2, 3, 7, and 8 total call edges (`WARN`) while capping at 9 edges (`FAIL`)."""
    client = _client()
    # `setup()` -> `r_{edges-1}` (conditional!) -> `r_{edges-2}` -> ... -> `r0` (`esp_wifi_stop()`)
    decls = [f"void r{k}();" for k in range(edges)]
    defs = ["void r0() { esp_wifi_stop(); }"]
    for k in range(1, edges - 1):
        defs.append(f"void r{k}() {{ r{k - 1}(); }}")
    defs.append(f"void r{edges - 1}() {{ if (digitalRead(4)) {{ r{edges - 2}(); }} }}")
    code_src = (
        "\n".join(decls)
        + "\n"
        + "\n".join(defs)
        + f"\nvoid setup() {{ WiFi.begin(s, p); r{edges - 1}(); analogRead(14); }}\nvoid loop() {{}}\n"
    )
    pid = _new_project(client, code=code_src, symptom=f"r59_cond_wrap_{edges}", board_type="ESP32-WROOM-32")
    assert client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": f"r59_wrap_{edges}"}}).status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"cond wrapper edges={edges}: expected {expected}, got {got}"


@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 1. Short-circuit & ternary restarts inside same block must NOT cancel a reachable stop (setup() & helper) -> WARN
        (
            "sc_false_and_restart_in_setup_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); false && esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "sc_cond_and_restart_in_setup_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); digitalRead(5) && esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "sc_true_or_restart_in_setup_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); true || esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "sc_ternary_restart_in_setup_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); digitalRead(5) ? esp_wifi_start() : 0; } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "sc_false_and_restart_in_helper_warns",
            "void refresh(bool a) { if (a) { esp_wifi_stop(); false && esp_wifi_start(); } }\n"
            "void setup() { WiFi.begin(s, p); refresh(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "sc_ternary_restart_in_helper_warns",
            "void refresh(bool a, bool b) { if (a) { esp_wifi_stop(); b ? esp_wifi_start() : 0; } }\n"
            "void setup() { WiFi.begin(s, p); refresh(digitalRead(4), digitalRead(5)); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "sc_uncond_restart_control_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); bool ok = digitalRead(5) && digitalRead(6); (void)ok; esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 2. Conditional early return / forward goto skipping later WiFi.begin(...) -> WARN; dead if(false) & uncond wrap-around -> FAIL
        (
            "early_return_braceless_skips_loop_restart_warns",
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); }\n"
            "void loop() { analogRead(14); if (digitalRead(4)) return; WiFi.begin(s, p); }\n",
            "WARN",
        ),
        (
            "early_return_braced_skips_loop_restart_warns",
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); }\n"
            "void loop() { analogRead(14); if (digitalRead(4)) { return; } WiFi.begin(s, p); }\n",
            "WARN",
        ),
        (
            "early_goto_skips_loop_restart_warns",
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); }\n"
            "void loop() { analogRead(14); if (digitalRead(4)) goto skip; WiFi.begin(s, p); skip: ; }\n",
            "WARN",
        ),
        (
            "early_return_in_setup_before_start_loop_adc2_warns",
            "void setup() { if (digitalRead(4)) return; WiFi.begin(s, p); }\n"
            "void loop() { analogRead(14); }\n",
            "WARN",
        ),
        (
            "dead_if_false_return_loop_restart_must_fail",
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); }\n"
            "void loop() { analogRead(14); if (false) return; WiFi.begin(s, p); }\n",
            "FAIL",
        ),
        (
            "dead_if_false_braced_return_loop_restart_must_fail",
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); }\n"
            "void loop() { analogRead(14); if (false) { return; } WiFi.begin(s, p); }\n",
            "FAIL",
        ),
        (
            "dead_if_false_goto_loop_restart_must_fail",
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); }\n"
            "void loop() { analogRead(14); if (false) goto skip; WiFi.begin(s, p); skip: ; }\n",
            "FAIL",
        ),
        (
            "goto_label_reconverge_before_restart_must_fail",
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); }\n"
            "void loop() { analogRead(14); if (digitalRead(4)) goto skip; skip: WiFi.begin(s, p); }\n",
            "FAIL",
        ),
        # 3. Local lambda brace-init, paren-init, parenthesized calls, direct capture, and inner callable shadowing
        (
            "lambda_brace_init_direct_call_warns",
            "void setup() { WiFi.begin(s, p); auto off{[]{ esp_wifi_stop(); }}; off(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "lambda_paren_wrapped_init_direct_call_warns",
            "void setup() { WiFi.begin(s, p); auto off = ([]{ esp_wifi_stop(); }); off(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "lambda_parenthesized_call_warns",
            "void setup() { WiFi.begin(s, p); auto off = []{ esp_wifi_stop(); }; (off)(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "lambda_double_parenthesized_call_warns",
            "void setup() { WiFi.begin(s, p); auto off = []{ esp_wifi_stop(); }; ((off))(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "lambda_captured_by_ref_iife_call_warns",
            "void setup() { WiFi.begin(s, p); auto off = []{ esp_wifi_stop(); }; [&off]{ off(); }(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "lambda_captured_by_ref_named_wrapper_call_warns",
            "void setup() { WiFi.begin(s, p); auto off = []{ esp_wifi_stop(); }; auto run = [&off]{ off(); }; run(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "lambda_captured_by_default_and_init_capture_warns",
            "void setup() { WiFi.begin(s, p); auto off = []{ esp_wifi_stop(); }; [fn = off]{ fn(); }(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "lambda_shadowed_by_inner_local_struct_callable_must_fail",
            "void setup() { WiFi.begin(s, p); auto off = []{ esp_wifi_stop(); }; { struct Noop { void operator()() const {} } off; off(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "lambda_shadowed_by_inner_named_struct_callable_must_fail",
            "struct Noop { void operator()() const {} };\n"
            "void setup() { WiFi.begin(s, p); auto off = []{ esp_wifi_stop(); }; { Noop off; off(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "lambda_shadowed_in_inner_block_then_captured_must_fail",
            "struct Noop { void operator()() const {} };\n"
            "void setup() { WiFi.begin(s, p); auto off = []{ esp_wifi_stop(); }; { Noop off; [&off]{ off(); }(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "lambda_outer_call_after_inner_shadow_block_ends_warns",
            "struct Noop { void operator()() const {} };\n"
            "void setup() { WiFi.begin(s, p); auto off = []{ esp_wifi_stop(); }; { Noop off; off(); } off(); analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
    ],
)
def test_short_circuit_early_exit_and_lambda_lexical_scoping(case_lbl: str, code_src: str, expected: str) -> None:
    """Verify short-circuit/ternary restart non-cancellation, reachable early return/goto control transfers,
    and C++ lexical scoping for local lambda init forms, parenthesized calls, direct captures, and inner shadowing."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    assert client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}}).status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"



@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # Same-block unconditional restart after dead branch, isolated lambda return, inner switch break, or parens -> FAIL
        (
            "same_blk_dead_braceless_return_before_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); if (false) return; esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_dead_braced_return_before_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); if (false) { return; } esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_lambda_return_before_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); auto cb = []() { return; }; (void)cb; esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_switch_break_before_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); switch (digitalRead(5)) { case 0: break; default: break; } esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_parenthesized_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); (esp_wifi_start()); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_helper_dead_return_before_restart_must_fail",
            "void refresh(bool x) { if (x) { esp_wifi_stop(); if (false) return; esp_wifi_start(); } }\n"
            "void setup() { WiFi.begin(s, p); refresh(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_helper_parenthesized_restart_must_fail",
            "void refresh(bool x) { if (x) { esp_wifi_stop(); (esp_wifi_start()); } }\n"
            "void setup() { WiFi.begin(s, p); refresh(digitalRead(4)); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_prior_early_return_before_stop_then_restart_must_fail",
            "void refresh(bool a, bool b) { if (a) { if (b) return; esp_wifi_stop(); esp_wifi_start(); } }\n"
            "void setup() { WiFi.begin(s, p); refresh(digitalRead(4), digitalRead(3)); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # Negative WARN controls: live early return / outer loop break / switch continue / ternary alt-arm must NOT cancel stop!
        (
            "same_blk_live_cond_return_skips_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); if (digitalRead(5)) return; esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "same_blk_outer_loop_cond_break_skips_restart_warns",
            "void setup() { WiFi.begin(s, p); while (digitalRead(3)) { if (digitalRead(4)) { esp_wifi_stop(); if (digitalRead(5)) break; esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "same_blk_switch_continue_skips_restart_warns",
            "void setup() { WiFi.begin(s, p); while (digitalRead(3)) { if (digitalRead(4)) { esp_wifi_stop(); switch (digitalRead(5)) { case 0: continue; default: break; } esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "same_blk_ternary_mutually_exclusive_arms_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { digitalRead(5) ? esp_wifi_stop() : esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
    ],
)
def test_same_block_restart_control_flow_and_parens(case_lbl: str, code_src: str, expected: str) -> None:
    """Verify same-block restart cancellation reuses full control-flow semantics (dead returns, isolated lambdas,
    inner switch breaks, and parenthesized restarts) while rejecting live early exits and mutually-exclusive ternary arms."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    assert client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}}).status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"



def test_deep_nested_parenthesized_lambda_call_linear_time() -> None:
    """96,000 layers of nested parentheses around a local stopping lambda call (~192 KB) must stay strictly linear
    and return HTTP 200 / WARN promptly on both `/evidence` and `/analyze` (zero O(N^2) backtracking)."""
    import time

    client = _client()
    depth = 96_000
    deep_code = (
        "void setup() { WiFi.begin(s, p); auto off = []{ esp_wifi_stop(); }; "
        + ("(" * depth)
        + "off"
        + (")" * depth)
        + "(); analogRead(14); }\nvoid loop() {}\n"
    )
    pid = _new_project(client, code=deep_code, symptom="deep_nested_paren_lambda_96k", board_type="ESP32-WROOM-32")
    t0 = time.monotonic()
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": "deep_paren"}})
    dt_ev = time.monotonic() - t0
    assert r_ev.status_code == 200 and dt_ev < 2.0, f"/evidence status={r_ev.status_code} dt={dt_ev:.3f}s"

    t1 = time.monotonic()
    r_an = client.post(f"/api/projects/{pid}/analyze")
    dt_an = time.monotonic() - t1
    assert r_an.status_code == 200 and dt_an < 2.0, f"/analyze status={r_an.status_code} dt={dt_an:.3f}s"
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == "WARN", f"Expected WARN for 96k-deep parenthesized lambda call, got {got}"


@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 1. Convergent all-arms restart & `if (true)` restart inside same block (setup & helper) -> FAIL
        (
            "same_blk_convergent_if_else_braced_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); if (digitalRead(5)) { esp_wifi_start(); } else { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_convergent_if_else_braceless_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); if (digitalRead(5)) esp_wifi_start(); else esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_helper_convergent_if_else_restart_must_fail",
            "void refresh(bool a, bool b) { if (a) { esp_wifi_stop(); if (b) { esp_wifi_start(); } else { esp_wifi_start(); } } }\n"
            "void setup() { WiFi.begin(s, p); refresh(digitalRead(4), digitalRead(5)); analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_if_true_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); if (true) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_convergent_only_one_arm_restarts_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); if (digitalRead(5)) { esp_wifi_start(); } else { delay(1); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "same_blk_convergent_one_arm_stops_again_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); if (digitalRead(5)) { esp_wifi_start(); esp_wifi_stop(); } else { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 2. Comma operator after parenthesized/bare ternary executes RHS unconditionally -> FAIL; true ternary alt-arm -> WARN
        (
            "same_blk_paren_ternary_comma_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { (digitalRead(5) ? esp_wifi_stop() : 0), esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_bare_ternary_comma_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { digitalRead(5) ? esp_wifi_stop() : 0, esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "same_blk_ternary_false_arm_paren_comma_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { digitalRead(5) ? esp_wifi_stop() : (delay(1), esp_wifi_start()); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 3. C++ `try`/`throw`/`catch` along a stop's restart path degrades fail-safely to WARN (never speculative FAIL)
        (
            "same_blk_try_cond_throw_skips_inner_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { if (digitalRead(5)) throw 1; esp_wifi_start(); } catch (int) { delay(1); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "same_blk_try_cond_throw_restart_after_catch_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { if (digitalRead(5)) throw 1; } catch (int) { delay(1); } esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "same_blk_try_dead_if_false_throw_before_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { if (false) throw 1; esp_wifi_start(); } catch (int) { delay(1); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
    ],
)
def test_same_block_convergent_restart_comma_ternary_and_try_throw(case_lbl: str, code_src: str, expected: str) -> None:
    """Verify same-block convergent all-arms / `if (true)` restarts, comma-after-ternary precedence,
    and `try`/`throw`/`catch` exception control flow on both `/evidence` and `/analyze`."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    assert client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}}).status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"


@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 1. Function-call argument separators & binary ops are unsequenced (-> WARN), whereas grouping comma operator is sequenced (-> FAIL)
        (
            "call_arg_unsequenced_ternary_stop_and_start_warns",
            "void logValues(int, int);\n"
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { logValues(digitalRead(5) ? esp_wifi_stop() : 0, esp_wifi_start()); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "call_arg_unsequenced_direct_stop_and_start_warns",
            "void logValues(int, int);\n"
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { logValues(esp_wifi_stop(), esp_wifi_start()); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "binary_add_unsequenced_stop_and_start_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { int v = esp_wifi_stop() + esp_wifi_start(); (void)v; } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "call_single_arg_grouped_comma_operator_sequenced_must_fail",
            "void logValue(int);\n"
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { logValue((digitalRead(5) ? esp_wifi_stop() : 0, esp_wifi_start())); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 2. Condition-header `throw` inside `try` degrades fail-safely to WARN
        (
            "cond_header_short_circuit_throw_in_try_skips_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { if (digitalRead(5) && (throw 1, true)) delay(1); esp_wifi_start(); } catch (int) { delay(1); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "cond_header_short_circuit_throw_restart_after_catch_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { if (digitalRead(5) && (throw 1, true)) delay(1); } catch (int) { delay(1); } esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "cond_header_dead_false_and_throw_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { if (false && (throw 1, true)) delay(1); esp_wifi_start(); } catch (int) { delay(1); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 3. Unconditional `throw` inside `try` degrades fail-safely to WARN (no speculative catch/unwind FAIL proofs)
        (
            "try_uncond_throw_recovers_after_catch_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { throw 1; } catch (int) { delay(1); } esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "try_throw_operand_comma_restart_before_throw_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { throw (esp_wifi_start(), 1); } catch (int) { delay(1); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "try_uncond_throw_catch_returns_skips_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { throw 1; } catch (int) { return; } esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 4. Constant-false `if (false)` followed by constant-true `else if (true)` / `if constexpr` / `else` -> guaranteed restart (FAIL)
        (
            "if_false_else_if_true_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); if (false) { delay(1); } else if (true) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "if_constexpr_false_else_if_constexpr_true_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); if constexpr (false) { delay(1); } else if constexpr (true) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "if_false_else_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); if (false) { delay(1); } else { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "if_runtime_else_if_true_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); if (digitalRead(5)) { delay(1); } else if (true) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "ternary_inner_comma_true_arm_never_cancels_false_arm_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { digitalRead(5) ? (esp_wifi_stop(), 0) : esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "call_arg_inner_comma_never_cancels_second_arg_warns",
            "void logValues(int, int);\n"
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { logValues((esp_wifi_stop(), 0), esp_wifi_start()); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "cond_header_throw_blocks_convergent_if_else_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { if (digitalRead(5) && (throw 1, true)) { esp_wifi_start(); } else { esp_wifi_start(); } } catch (int) { delay(1); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
    ],
)
def test_call_arg_sequencing_header_throw_try_recovery_and_const_else_if(case_lbl: str, code_src: str, expected: str) -> None:
    """Verify unsequenced call-argument / binary-operator separation vs sequenced comma operator, condition-header
    `throw` tracking, `try`/`catch` throw-operand & post-`catch` reachability recovery, and `if (false) ... else if (true)`."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    assert client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}}).status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"


@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 1. Unparenthesized comma inside ternary true-arm never cancels false-arm restart -> WARN; same-arm / post-ternary comma -> FAIL
        (
            "ternary_true_arm_bare_comma_never_cancels_false_arm_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { digitalRead(5) ? esp_wifi_stop(), delay(1), 0 : esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "ternary_true_arm_bare_comma_same_arm_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { digitalRead(5) ? esp_wifi_stop(), esp_wifi_start() : 0; } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "ternary_true_arm_bare_comma_then_outer_comma_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { (digitalRead(5) ? esp_wifi_stop(), delay(1), 0 : 1), esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 2. Compound comparison before `&&` (`retries != 0 && (throw 1, true)`), `do-while` tail `throw`, & dead `else if` header
        (
            "cond_header_neq_zero_and_throw_is_live_warns",
            "void setup() { int retries = digitalRead(5); WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { if (retries != 0 && (throw 1, true)) delay(1); esp_wifi_start(); } catch (int) { delay(1); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "do_while_tail_cond_throw_skips_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { do { delay(1); } while (digitalRead(5) && (throw 1, true)); esp_wifi_start(); } catch (int) { delay(1); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "dead_else_if_after_if_true_throw_header_ignored_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { if (true) { delay(1); } else if (digitalRead(5) && (throw 1, true)) { delay(1); } esp_wifi_start(); } catch (int) { delay(1); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "cond_header_bang_zero_and_throw_is_live_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { if (!0 && (throw 1, true)) delay(1); esp_wifi_start(); } catch (int) { delay(1); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 3. C++ `try`/`catch`/`throw` handler paths stay fail-safe WARN (no speculative catch-type FAIL proofs)
        (
            "try_uncond_throw_int_matched_catch_int_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { throw 1; } catch (int) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "try_uncond_throw_int_matched_catch_ellipsis_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { throw 1; } catch (...) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "try_uncond_throw_int_second_catch_int_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { throw 1; } catch (double) { delay(1); } catch (int) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "try_uncond_throw_int_dead_second_catch_return_ignored_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { throw 1; } catch (int) { delay(1); } catch (...) { return; } esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "try_uncond_throw_int_unmatched_catch_double_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { throw 1; } catch (double) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "try_cond_throw_int_catch_int_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { if (digitalRead(5)) throw 1; } catch (int) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "neq_zero_and_direct_stop_is_live_warns",
            "void setup() { int retries = digitalRead(5); WiFi.begin(s, p); if (digitalRead(4)) { retries != 0 && esp_wifi_stop(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
    ],
)
def test_ternary_comma_header_throw_reachability_and_matched_catch(case_lbl: str, code_src: str, expected: str) -> None:
    """Verify ternary true-arm bare comma isolation, complete-operand short-circuit reachability, and fail-safe WARN
    degradation on C++ `try`/`catch`/`throw` exception paths on both `/evidence` and `/analyze`."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    assert client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}}).status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"


@pytest.mark.parametrize(
    "case_lbl,code_src,expected",
    [
        # 1. Label / case colons before ternary true-arm bare comma never cross `:` into false-arm -> WARN; same-arm & outer comma -> FAIL
        (
            "label_colon_ternary_true_arm_comma_never_cancels_false_arm_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { retry: digitalRead(5) ? esp_wifi_stop(), delay(1), 0 : esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "case_colon_ternary_true_arm_comma_never_cancels_false_arm_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { switch (digitalRead(5)) { case 1: digitalRead(6) ? esp_wifi_stop(), delay(1), 0 : esp_wifi_start(); break; } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "label_colon_ternary_same_arm_comma_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { retry: digitalRead(5) ? esp_wifi_stop(), esp_wifi_start() : 0; } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "label_colon_ternary_outer_comma_restart_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { retry: (digitalRead(5) ? esp_wifi_stop(), delay(1), 0 : 1), esp_wifi_start(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 2. C++ `&&`-over-`||` short-circuit precedence & paren/lower-precedence scope bounds
        (
            "mixed_and_true_or_stop_is_live_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { digitalRead(5) && true || esp_wifi_stop(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "false_and_delay_or_stop_is_live_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { false && delay(1) || esp_wifi_stop(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "paren_false_and_then_comma_stop_is_live_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { (false && delay(1)), esp_wifi_stop(); } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "true_or_delay_and_stop_is_dead_must_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { true || delay(1) && esp_wifi_stop(); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        # 3. C++ `try`/`catch`/`throw` handler qualifiers, aliases, 32-bit literal width, & `do-while` throw stay fail-safe WARN
        (
            "try_throw_catch_const_int_ref_then_ellipsis_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { throw 1; } catch (const int &e) { delay(1); } catch (...) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "try_throw_catch_signed_int_then_ellipsis_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { throw 1; } catch (signed int) { delay(1); } catch (...) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "try_throw_catch_using_alias_then_ellipsis_restart_warns",
            "using Status = int;\nvoid setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { throw 1; } catch (Status) { delay(1); } catch (...) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "try_throw_2147483648_catch_int_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { throw 2147483648; } catch (int) { esp_wifi_start(); } } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        (
            "try_do_break_while_throw_then_restart_warns",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { esp_wifi_stop(); try { do { break; } while (digitalRead(5) && (throw 1, true)); esp_wifi_start(); } catch (int) {} } analogRead(14); }\nvoid loop() {}\n",
            "WARN",
        ),
        # 4. Positive `FAIL` preservation controls: zero-stop unrelated `try`, dead non-exception stop with unrelated `try`, & non-exception `do-while break`
        (
            "zero_stop_unrelated_try_catch_preserves_fail",
            "void setup() { WiFi.begin(s, p); try { delay(1); } catch (...) {} analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "dead_if_false_stop_with_unrelated_try_preserves_fail",
            "void setup() { WiFi.begin(s, p); if (false) { esp_wifi_stop(); } try { delay(1); } catch (...) {} analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
        (
            "non_exception_do_break_skips_stop_preserves_fail",
            "void setup() { WiFi.begin(s, p); if (digitalRead(4)) { do { break; esp_wifi_stop(); } while (digitalRead(5)); } analogRead(14); }\nvoid loop() {}\n",
            "FAIL",
        ),
    ],
)
def test_label_colon_ternary_boolean_precedence_and_exception_fail_safe(case_lbl: str, code_src: str, expected: str) -> None:
    """Verify labeled ternary comma isolation, C++ `&&`-over-`||` short-circuit precedence & scope bounds, fail-safe
    `WARN` on C++ `try`/`catch`/`throw` paths, and positive `FAIL` preservation on zero-stop / dead-stop controls."""
    client = _client()
    pid = _new_project(client, code=code_src, symptom=case_lbl, board_type="ESP32-WROOM-32")
    assert client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": case_lbl}}).status_code == 200
    r_an = client.post(f"/api/projects/{pid}/analyze")
    assert r_an.status_code == 200
    got = next(f for f in r_an.json()["deterministic_findings"] if f["rule"] == "esp32_adc2_wifi_conflict")["status"]
    assert got == expected, f"{case_lbl}: expected {expected}, got {got}"


@pytest.mark.parametrize(
    "code_src,expected",
    [
        pytest.param(
            "void prepareRadio() { if (digitalRead(5)) throw 1; } "
            "void setup() { WiFi.begin(s, p); esp_wifi_stop(); "
            "try { prepareRadio(); esp_wifi_start(); } catch (int) {} analogRead(14); } void loop() {}",
            "WARN",
            id="try-restart-can-be-skipped",
        ),
        pytest.param(
            "void prepareRadio() { if (digitalRead(5)) throw 1; } "
            "void setup() { WiFi.begin(s, p); try { if (digitalRead(4)) { "
            "esp_wifi_stop(); prepareRadio(); esp_wifi_start(); } } catch (int) {} analogRead(14); } void loop() {}",
            "WARN",
            id="restart-in-nested-try-block",
        ),
        pytest.param(
            "void setup() { WiFi.begin(s, p); WiFi.mode(WIFI_OFF); } "
            "void loop() { analogRead(14); try { delay(1); } catch (...) {} WiFi.begin(s, p); }",
            "FAIL",
            id="independent-loop-wraparound",
        ),
        pytest.param(
            "void setup() { WiFi.begin(s, p); esp_wifi_stop(); "
            "try { esp_wifi_start(); } catch (...) {} WiFi.begin(s, p); } "
            "void loop() { analogRead(14); }",
            "FAIL",
            id="independent-setup-to-loop",
        ),
        *[
            pytest.param(
                f"void setup() {{ WiFi.begin(s, p); {statement} analogRead(14); }} void loop() {{}}",
                expected,
                id=case_id,
            )
            for case_id, statement, expected in (
                ("unrelated-try", "try { delay(1); } catch (...) {}", "FAIL"),
                ("dead-stop-unrelated-try", "if (false) { esp_wifi_stop(); } try { delay(1); } catch (...) {}", "FAIL"),
                ("if-body-or", "if (digitalRead(5)) true || esp_wifi_stop();", "FAIL"),
                ("if-body-and", "if (digitalRead(5)) false && esp_wifi_stop();", "FAIL"),
                ("while-body-or", "while (digitalRead(5)) true or esp_wifi_stop();", "FAIL"),
                ("for-body-and", "for (; digitalRead(5); ) false and esp_wifi_stop();", "FAIL"),
                ("if-header-or", "if (true || esp_wifi_stop()) digitalRead(5);", "FAIL"),
                ("if-header-and", "if (false && esp_wifi_stop()) digitalRead(5);", "FAIL"),
                ("while-header-or", "while (true || esp_wifi_stop()) digitalRead(5);", "FAIL"),
                ("for-header-and", "for (; false && esp_wifi_stop(); ) digitalRead(5);", "FAIL"),
                ("if-header-alt-or", "if (true or esp_wifi_stop()) digitalRead(5);", "FAIL"),
                ("for-header-alt-and", "for (; false and esp_wifi_stop(); ) digitalRead(5);", "FAIL"),
                ("if-body-mixed", "if (digitalRead(5)) flag && true || esp_wifi_stop();", "WARN"),
                ("if-body-live-after-or", "if (digitalRead(5)) false && delay(1) || esp_wifi_stop();", "WARN"),
                ("if-header-mixed", "if (flag && true || esp_wifi_stop()) digitalRead(5);", "WARN"),
                ("if-header-live-after-or", "if (false && delay(1) || esp_wifi_stop()) digitalRead(5);", "WARN"),
                ("if-header-cast", "if ((int)0 && esp_wifi_stop()) delay(1);", "WARN"),
                ("if-header-comparison", "if (retries != 0 && esp_wifi_stop()) delay(1);", "WARN"),
                ("if-header-sizeof", "if (sizeof(0) && esp_wifi_stop()) delay(1);", "WARN"),
                ("if-header-ternary", "if (digitalRead(5) ? false : esp_wifi_stop()) delay(1);", "WARN"),
                ("if-header-subscript", "if (values[true || flag] && esp_wifi_stop()) delay(1);", "WARN"),
                ("for-init-before-dead-body", "for (esp_wifi_stop(); false; ) delay(1);", "WARN"),
            )
        ],
    ],
)
def test_adc2_wifi_try_restart_and_control_short_circuit(code_src: str, expected: str) -> None:
    client = _client()
    pid = _new_project(client, code=code_src, board_type="ESP32-WROOM-32")
    evidence = client.post(f"/api/projects/{pid}/evidence", json={"qa_answers": {"note": "ADC2 and Wi-Fi"}})
    assert evidence.status_code == 200
    analysis = client.post(f"/api/projects/{pid}/analyze")
    assert analysis.status_code == 200
    finding = next(item for item in analysis.json()["deterministic_findings"] if item["rule"] == "esp32_adc2_wifi_conflict")
    assert finding["status"] == expected, code_src
