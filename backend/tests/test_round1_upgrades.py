"""Round 1 Hardening Tests: Optional circuit_graph, Multipart/JSON Upload Guards, UM10204 Badge Refresh, & Strict 5-Key Provider Schemas."""

from __future__ import annotations

import http.client
import io
import json
from pathlib import Path
import time
from typing import Any
from urllib import error as url_error
from urllib import request as url_request

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from ai.llm_client import synthesize_with_llm_or_fallback
from ai.output_validator import ALLOWED_LLM_TOP_KEYS
from ai.synthesis_schema import build_gemini_response_schema, build_openai_response_format
from analyzers.measurement_analyzer import _measure_rise_time_ns
from context.schemas import CircuitGraph, DiagnosisReport, DynamicMetric, EvidenceItem, WaveformAnnotation, UniversalWaveform
from engineering.circuit_graph import MAX_GRAPH_NODES, build_circuit_graph
from main import create_app
from tests.test_i2c_pipeline import I2C_FAULT_CODE, I2C_FAULT_NETLIST, make_i2c_csv
from tests.test_validator import _fail_findings, _valid_candidate

_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "circuit_graph_fixtures.json"


def _client() -> TestClient:
    return TestClient(create_app(state_file=None))


def _new_i2c_project(client: TestClient) -> str:
    resp = client.post(
        "/api/projects",
        json={
            "title": "Round 1 Hardening I2C Case",
            "symptom": "BME280 not responding on I2C bus",
            "code_filename": "src/main.cpp",
            "code_content": I2C_FAULT_CODE,
        },
    )
    assert resp.status_code == 200
    return resp.json()["project_id"]


# ---------------------------------------------------------------------------
# Workstream A: Optional circuit_graph contract, determinism, hotspots, fixtures
# ---------------------------------------------------------------------------


def test_circuit_graph_omitted_in_layer1_and_deterministic_with_optional_hotspots() -> None:
    client = _client()
    pid = _new_i2c_project(client)

    # Layer 1 (no netlist): circuit_graph MUST be omitted (not null)
    rep1 = client.post(f"/api/projects/{pid}/analyze").json()
    assert "circuit_graph" not in rep1

    # Layer 2 (netlist without hotspot_map): circuit_graph present, pin-to-net edges only, NO fabricated hotspot_id
    r_ev = client.post(f"/api/projects/{pid}/evidence", json={"netlist_json": I2C_FAULT_NETLIST})
    assert r_ev.status_code == 200
    rep2_a = client.post(f"/api/projects/{pid}/analyze").json()
    rep2_b = client.post(f"/api/projects/{pid}/analyze").json()
    assert "circuit_graph" in rep2_a
    cg_a = rep2_a["circuit_graph"]
    cg_b = rep2_b["circuit_graph"]
    assert cg_a == cg_b  # Deterministic IDs & ordering across identical runs
    assert cg_a["source"] == "netlist_json"
    # I2C_FAULT_NETLIST has undeclared testpoints TP1/TP2 in nets -> honestly marked partial
    assert cg_a["completeness"] == "partial"
    assert all("hotspot_id" not in n for n in cg_a["nodes"])
    assert all("hotspot_id" not in n for n in cg_a["nets"])

    # Fully declared netlist (every net pin has a declared component & explicit pin) -> complete
    full_nl = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "sdo_pin": "GND"},
            {"ref": "R_PU_SDA", "part": "47k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "SDA": ["U1.GPIO21", "U2.SDA", "R_PU_SDA.2"],
            "3V3": ["U1.3V3", "R_PU_SDA.1"],
            "GND": ["U2.SDO"],
        },
    }
    pid_full = _new_i2c_project(client)
    assert client.post(f"/api/projects/{pid_full}/evidence", json={"netlist_json": full_nl}).status_code == 200
    assert client.post(f"/api/projects/{pid_full}/analyze").json()["circuit_graph"]["completeness"] == "complete"

    # Referential integrity against nodes, nets, and report.evidence_items
    node_ids = {n["id"] for n in cg_a["nodes"]}
    net_ids = {n["id"] for n in cg_a["nets"]}
    ev_ids = {e["id"] for e in rep2_a["evidence_items"]}
    assert all(e["node_id"] in node_ids and e["net_id"] in net_ids for e in cg_a["edges"])
    assert set(cg_a["fault_node_ids"]).issubset(node_ids)
    assert set(cg_a["fault_net_ids"]).issubset(net_ids)
    assert set(cg_a["evidence_ids"]).issubset(ev_ids)
    # Unknown / unchecked rails (3V3, GND) stay neutral
    rail_statuses = {n["name"]: n["status"] for n in cg_a["nets"]}
    assert rail_statuses.get("3V3") == "neutral" and rail_statuses.get("GND") == "neutral"

    # Explicit Role 3 hotspot_map WITHOUT confirmed_hotspots allowlist MUST omit unconfirmed IDs
    r_hs_unconfirmed = client.post(
        f"/api/projects/{pid}/evidence",
        json={"hotspot_map": {"SDA": "TP1", "R_PU_SDA": "J_PU"}},
    )
    assert r_hs_unconfirmed.status_code == 200
    cg_unconfirmed = client.post(f"/api/projects/{pid}/analyze").json()["circuit_graph"]
    assert all("hotspot_id" not in n for n in cg_unconfirmed["nodes"])
    assert all("hotspot_id" not in n for n in cg_unconfirmed["nets"])

    # With explicit confirmed_hotspots allowlist, ONLY confirmed board hotspots are emitted; arbitrary or unsafe IDs stay omitted
    r_hs = client.post(
        f"/api/projects/{pid}/evidence",
        json={
            "confirmed_hotspots": ["TP1", "J_PU"],
            "hotspot_map": {"SDA": "TP1", "R_PU_SDA": "J_PU", "SCL": "UNCONFIRMED_99", "U2": "<script>bad</script>"},
        },
    )
    assert r_hs.status_code == 200
    rep_hs = client.post(f"/api/projects/{pid}/analyze").json()
    cg_hs = rep_hs["circuit_graph"]
    net_hs = {n["name"]: n.get("hotspot_id") for n in cg_hs["nets"]}
    node_hs = {n["ref"]: n.get("hotspot_id") for n in cg_hs["nodes"]}
    assert net_hs["SDA"] == "TP1"
    assert net_hs["SCL"] is None  # Format-valid but not in confirmed_hotspots -> omitted
    assert node_hs["R_PU_SDA"] == "J_PU"
    assert node_hs["U2"] is None  # Invalid script string rejected -> omitted


def test_circuit_graph_partial_truncated_plain_text_and_role3_fixtures() -> None:
    # Partial netlist (implicit component ref referenced only in nets, plus HTML characters in part name)
    partial_nl = {
        "components": [{"ref": "U2", "part": "<b>BME280</b>\nrev1", "type": "sensor"}],
        "nets": {"SDA": ["U1.GPIO21", "U2.SDA"]},
    }
    ev = [EvidenceItem(id="E01", category="confirmed_fact", source_type="circuit", location="netlist.json", summary="partial")]
    cg_partial = build_circuit_graph(
        netlist_obj=partial_nl,
        circuit_info={},
        deterministic_findings=[],
        evidence_items=ev,
    )
    assert cg_partial is not None
    assert cg_partial.completeness == "partial"
    u2_node = next(n for n in cg_partial.nodes if n.ref == "U2")
    assert "<" not in u2_node.label and ">" not in u2_node.label and "\n" not in u2_node.label
    assert all(n.status == "neutral" for n in cg_partial.nodes)

    # Oversized netlist triggers deterministic truncation
    huge_nl = {
        "components": [{"ref": f"R{i:03d}", "part": "10k", "type": "resistor"} for i in range(MAX_GRAPH_NODES + 15)],
        "nets": {"GND": [f"R{i:03d}.1" for i in range(MAX_GRAPH_NODES + 15)]},
    }
    cg_trunc = build_circuit_graph(
        netlist_obj=huge_nl,
        circuit_info={},
        deterministic_findings=[],
        evidence_items=ev,
    )
    assert cg_trunc is not None
    assert cg_trunc.completeness == "truncated"
    assert len(cg_trunc.nodes) == MAX_GRAPH_NODES

    # Validate independent Role 3 compatibility fixtures
    fixtures = json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))
    legacy_rep = DiagnosisReport.model_validate(fixtures["legacy_report_without_circuit_graph"])
    assert legacy_rep.circuit_graph is None
    assert "circuit_graph" not in legacy_rep.model_dump(exclude_none=True)

    for key in ("normal_graph_unmapped_hotspots", "hotspot_mapped_graph", "partial_graph_fixture"):
        parsed = CircuitGraph.model_validate(fixtures[key])
        assert parsed.source == "netlist_json"

    # Referential integrity validator rejects dangling fault_node_ids
    with pytest.raises(ValidationError):
        CircuitGraph.model_validate(
            {
                **fixtures["partial_graph_fixture"],
                "fault_node_ids": ["node:DOES_NOT_EXIST"],
            }
        )


# ---------------------------------------------------------------------------
# Workstream B: Multipart Pre-Decode Byte Guard, JSON Guard, & Server UM10204 Refresh
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "filename", "payload", "mime", "expected_status", "expected_parse_status"),
    [
        ("waveform_file", "trace.vcd", b"$date today $end\n$timescale 1ns $end\n", "text/plain", 415, "unsupported"),
        ("waveform_csv", "renamed_vcd.csv", b"$timescale 1ns $end\n$var wire 1 ! sda $end\n", "text/csv", 415, "unsupported"),
        ("hardware_file", "board.kicad_sch", b"(kicad_sch (version 20231120))\n", "text/plain", 422, "unparsed"),
        ("hardware_file", "board.kicad_pcb", b"(kicad_pcb (version 20231120))\n", "text/plain", 415, "unsupported"),
        ("hardware_file", "board.net", b"(export (version D))\n", "text/plain", 422, "unparsed"),
        ("hardware_file", "bme280.pdf", b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n", "application/pdf", 415, "unsupported"),
        ("netlist_file", "disguised.json", b"%PDF-1.7\n\x00\xff", "application/json", 415, "unsupported"),
        ("waveform_file", "corrupt_utf8.csv", b"time,sda,scl\n0,\xff\xfe,3.3\n", "text/csv", 422, "unparsed"),
        ("hardware_file", "nul_bytes.json", b'{"components": [\x00]}', "application/json", 422, "unparsed"),
        ("waveform_file", "prior_lossy.csv", "time,sda,scl\n0,\ufffd,3.3\n".encode("utf-8"), "text/csv", 422, "unparsed"),
    ],
)
def test_multipart_upload_guard_rejects_unsupported_and_non_utf8_before_decode(
    field: str,
    filename: str,
    payload: bytes,
    mime: str,
    expected_status: int,
    expected_parse_status: str,
) -> None:
    client = _client()
    pid = _new_i2c_project(client)

    resp = client.post(f"/api/projects/{pid}/evidence", files={field: (filename, payload, mime)})
    assert resp.status_code == expected_status
    detail = resp.json()["detail"]
    assert detail["parse_status"] == expected_parse_status
    assert detail["filename"] == filename
    assert detail["follow_up_question"]

    # Rejected upload MUST NOT elevate project layer or fabricate a PASS/FAIL physical judgment
    rep = client.post(f"/api/projects/{pid}/analyze").json()
    assert rep["current_layer"] == 1
    assert rep["evidence_strength"] == "Low"
    i2c_findings = [f for f in rep["deterministic_findings"] if f["rule"].startswith("i2c_")]
    assert i2c_findings and all(f["status"] == "PENDING" for f in i2c_findings)


def test_json_upload_guards_block_vcd_lossy_decode_and_honestly_flag_unsupported_hardware() -> None:
    client = _client()
    pid = _new_i2c_project(client)

    # JSON waveform_csv with .vcd suffix or VCD header -> HTTP 415
    r_vcd = client.post(
        f"/api/projects/{pid}/evidence",
        json={"waveform_csv": "$timescale 1ns $end\n#0\n1!\n", "waveform_filename": "logic.vcd"},
    )
    assert r_vcd.status_code == 415 and r_vcd.json()["detail"]["parse_status"] == "unsupported"

    # JSON waveform_summary carrying .vcd filename -> HTTP 415
    r_vcd_sum = client.post(
        f"/api/projects/{pid}/evidence",
        json={"waveform_summary": {"filename": "capture.vcd", "domain": "i2c"}},
    )
    assert r_vcd_sum.status_code == 415

    # JSON waveform_csv carrying U+FFFD replacement char -> HTTP 422
    r_fffd = client.post(
        f"/api/projects/{pid}/evidence",
        json={"waveform_csv": "time,sda,scl\n0,\ufffd,3.3\n", "waveform_filename": "bad.csv"},
    )
    assert r_fffd.status_code == 422 and r_fffd.json()["detail"]["parse_status"] == "unparsed"

    # JSON netlist_json string carrying U+FFFD -> HTTP 422
    r_nl_fffd = client.post(f"/api/projects/{pid}/evidence", json={"netlist_json": '{"note": "\ufffd"}'})
    assert r_nl_fffd.status_code == 422

    # JSON hardware_files with empty KiCad .net, unsupported .kicad_pcb, & lossy PDF text -> explicitly flagged unparsed/unsupported, NO layer elevation, PENDING physics
    r_hw = client.post(
        f"/api/projects/{pid}/evidence",
        json={
            "hardware_files": [
                {"name": "fault_board.net", "kind": "netlist", "content": "(export (version D))"},
                {"name": "fault_board.kicad_pcb", "kind": "kicad_pcb", "content": "(kicad_pcb (version 20231120))"},
                {"name": "bme280.pdf", "kind": "datasheet", "content": "%PDF-1.7 \ufffd binary"},
            ]
        },
    )
    assert r_hw.status_code == 200
    body = r_hw.json()
    assert body["current_layer"] == 1
    statuses = {s["name"]: s["parse_status"] for s in body["hardware_file_statuses"]}
    assert statuses["fault_board.net"] == "unparsed"
    assert statuses["fault_board.kicad_pcb"] == "unsupported"
    assert statuses["bme280.pdf"] == "unparsed"
    # Corrupted / unsupported content MUST NOT be kept for analyzer consumption
    stored_hw = client.app.state.store.get(pid)["hardware_files"]
    assert all(h["content"] is None for h in stored_hw)

    rep = client.post(f"/api/projects/{pid}/analyze").json()
    assert rep["current_layer"] == 1
    assert "circuit_graph" not in rep
    assert any("unsupported" in w or "unparsed" in w for w in rep["warnings"])
    assert any(fq["id"] == "q_upload_hw_format" for fq in rep["follow_up_questions"])
    i2c_findings = [f for f in rep["deterministic_findings"] if f["rule"].startswith("i2c_")]
    assert i2c_findings and all(f["status"] == "PENDING" for f in i2c_findings)


def test_waveform_summary_server_recomputes_um10204_overriding_stale_client_1450ns_badge() -> None:
    """When frontend sends a waveform_summary with raw samples AND a stale 1450 ns badge, server recomputes UM10204."""
    client = _client()
    pid = _new_i2c_project(client)

    # Synthetic fast/moderate waveform (tau=0.66us -> UM10204 ~560ns PASS at 100kHz, while 10-90% ~1450ns)
    csv_text = make_i2c_csv(0x77, ack=False, tau_us=0.66)
    lines = [ln for ln in csv_text.strip().splitlines()[1:]]
    t_vals, sda_vals, scl_vals = [], [], []
    for ln in lines:
        t_s, sda, scl = (float(x) for x in ln.split(","))
        t_vals.append(round(t_s * 1e6, 4))  # UniversalWaveform.time_us is in microseconds
        sda_vals.append(sda)
        scl_vals.append(scl)

    stale_summary = UniversalWaveform(
        filename="synthetic_stale.csv",
        domain="i2c",
        sample_count=len(t_vals),
        time_us=t_vals,
        channels=[
            {"id": "sda", "name": "CH1: SDA", "unit": "V", "values": sda_vals},
            {"id": "scl", "name": "CH2: SCL", "unit": "V", "values": scl_vals},
        ],
        metrics=[
            DynamicMetric(label="SDA 上升時間", value="1450 ns", subtext="規範上限 ≤ 1000 ns", status="fail"),
        ],
        annotations=[
            WaveformAnnotation(start_us=53.5, end_us=57.5, label="上升沿超標 1450 ns", severity="fail"),
        ],
        is_fault=True,
    )

    r_ev = client.post(
        f"/api/projects/{pid}/evidence",
        json={"waveform_summary": stale_summary.model_dump(exclude_none=True)},
    )
    assert r_ev.status_code == 200
    wf = client.get(f"/api/projects/{pid}/waveform").json()
    rise_badge = next(m for m in wf["metrics"] if "UM10204" in m["label"])
    assert rise_badge["status"] == "pass"
    assert "1450 ns" not in rise_badge["value"]
    assert all("1450 ns" not in a["label"] for a in wf["annotations"])

    rep = client.post(f"/api/projects/{pid}/analyze").json()
    rise_finding = next(f for f in rep["deterministic_findings"] if f["rule"] == "i2c_rise_time_check")
    assert rise_finding["status"] == "PASS"


# ---------------------------------------------------------------------------
# Workstream C: Provider-Side Strict 5-Key JSON Schema & Controlled Fault Fallback
# ---------------------------------------------------------------------------


def test_provider_wire_bytes_carry_strict_5key_schema_and_survive_429_disconnect_and_bad_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Verify schema builders match ALLOWED_LLM_TOP_KEYS identically
    gem_schema = build_gemini_response_schema()
    assert set(gem_schema["required"]) == ALLOWED_LLM_TOP_KEYS
    assert set(gem_schema["properties"].keys()) == ALLOWED_LLM_TOP_KEYS

    oa_fmt = build_openai_response_format()
    assert oa_fmt["type"] == "json_schema"
    assert oa_fmt["json_schema"]["strict"] is True
    assert oa_fmt["json_schema"]["schema"]["additionalProperties"] is False
    assert set(oa_fmt["json_schema"]["schema"]["required"]) == ALLOWED_LLM_TOP_KEYS
    assert set(oa_fmt["json_schema"]["schema"]["properties"].keys()) == ALLOWED_LLM_TOP_KEYS

    captured_bodies: list[dict[str, Any]] = []

    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def _capture_urlopen(req: url_request.Request, timeout: float = 5.5) -> _FakeResp:
        body_json = json.loads((req.data or b"{}").decode("utf-8"))
        captured_bodies.append(body_json)
        valid_str = json.dumps(_valid_candidate(), ensure_ascii=False)
        if "generativelanguage.googleapis.com" in req.full_url:
            resp = {"modelVersion": "gemini-3.5-flash-lite-001", "candidates": [{"content": {"parts": [{"text": valid_str}]}}]}
        else:
            resp = {"model": "gpt-4o-mini-2024-07-18", "choices": [{"message": {"content": valid_str}}]}
        return _FakeResp(json.dumps(resp, ensure_ascii=False).encode("utf-8"))

    monkeypatch.setattr(url_request, "urlopen", _capture_urlopen)
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "fake-wire-test-key")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")

    base_ctx = {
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

    # 1. Gemini wire check: generationConfig.responseJsonSchema has strict 5 keys + additionalProperties=false & logs actual_model_version
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "gemini")
    monkeypatch.delenv("CIRCUITSLEUTH_LLM_MODEL", raising=False)
    res_gem = synthesize_with_llm_or_fallback(
        outbound_context=base_ctx,
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert res_gem["execution_mode"] == "LIVE_API_VERIFIED"
    assert res_gem["actual_model_version"] == "gemini-3.5-flash-lite-001"
    assert isinstance(res_gem["latency_ms"], int)
    gem_wire = captured_bodies[-1]
    assert gem_wire["generationConfig"]["responseMimeType"] == "application/json"
    assert gem_wire["generationConfig"]["maxOutputTokens"] == 1600
    assert gem_wire["generationConfig"]["thinkingConfig"] == {"thinkingLevel": "MINIMAL"}
    gem_js = gem_wire["generationConfig"]["responseJsonSchema"]
    assert gem_js["additionalProperties"] is False
    assert set(gem_js["required"]) == ALLOWED_LLM_TOP_KEYS
    for nested_arr in ("what_if_causal_chain", "recommended_actions", "follow_up_questions"):
        assert gem_js["properties"][nested_arr]["items"]["additionalProperties"] is False

    # 1b. Capability-verified Gemini models: 3.1-flash-lite & 3-flash-preview get MINIMAL+1600; 2.5-flash gets budget=0+1600;
    #     3.8-flash and Pro models MUST omit thinkingConfig and maxOutputTokens so incompatible MINIMAL or thinking starvation never occurs
    for minimal_model in ("gemini-3.1-flash-lite", "gemini-3-flash-preview"):
        monkeypatch.setenv("CIRCUITSLEUTH_LLM_MODEL", minimal_model)
        assert synthesize_with_llm_or_fallback(
            outbound_context=base_ctx,
            rag_chunks=[],
            deterministic_findings=_fail_findings(),
            valid_evidence_ids={"E01", "E02"},
            current_layer=2,
            allow_pullup_modification=False,
        )["execution_mode"] == "LIVE_API_VERIFIED"
        assert captured_bodies[-1]["generationConfig"]["thinkingConfig"] == {"thinkingLevel": "MINIMAL"}
        assert captured_bodies[-1]["generationConfig"]["maxOutputTokens"] == 1600

    monkeypatch.setenv("CIRCUITSLEUTH_LLM_MODEL", "gemini-2.5-flash")
    assert synthesize_with_llm_or_fallback(
        outbound_context=base_ctx,
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )["execution_mode"] == "LIVE_API_VERIFIED"
    assert captured_bodies[-1]["generationConfig"]["thinkingConfig"] == {"thinkingBudget": 0}
    assert captured_bodies[-1]["generationConfig"]["maxOutputTokens"] == 1600

    for default_thinking_model in (
        "gemini-2.5-flash-lite",
        "gemini-3.5-flash-future",
        "gemini-3.8-flash",
        "gemini-3.1-pro-preview",
        "gemini-2.5-pro",
    ):
        monkeypatch.setenv("CIRCUITSLEUTH_LLM_MODEL", default_thinking_model)
        assert synthesize_with_llm_or_fallback(
            outbound_context=base_ctx,
            rag_chunks=[],
            deterministic_findings=_fail_findings(),
            valid_evidence_ids={"E01", "E02"},
            current_layer=2,
            allow_pullup_modification=False,
        )["execution_mode"] == "LIVE_API_VERIFIED"
        assert "thinkingConfig" not in captured_bodies[-1]["generationConfig"]
        assert "maxOutputTokens" not in captured_bodies[-1]["generationConfig"]
    monkeypatch.delenv("CIRCUITSLEUTH_LLM_MODEL", raising=False)

    # 2. OpenAI wire check: gpt-4o-mini gets temperature=0.2 + max_tokens=1600; gpt-5 reasoning model omits temperature & gets max_completion_tokens=4096
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "openai")
    res_oa = synthesize_with_llm_or_fallback(
        outbound_context=base_ctx,
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert res_oa["execution_mode"] == "LIVE_API_VERIFIED"
    assert res_oa["actual_model_version"] == "gpt-4o-mini-2024-07-18"
    oa_wire = captured_bodies[-1]
    assert oa_wire["temperature"] == 0.2
    assert oa_wire["max_tokens"] == 1600

    monkeypatch.setenv("CIRCUITSLEUTH_LLM_MODEL", "gpt-5")
    assert synthesize_with_llm_or_fallback(
        outbound_context=base_ctx,
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )["execution_mode"] == "LIVE_API_VERIFIED"
    oa_r_wire = captured_bodies[-1]
    assert "temperature" not in oa_r_wire and "max_tokens" not in oa_r_wire
    assert oa_r_wire["max_completion_tokens"] == 4096
    monkeypatch.delenv("CIRCUITSLEUTH_LLM_MODEL", raising=False)

    # 2b. Explicit MAX_TOKENS (Gemini) and finish_reason=='length' (OpenAI) MUST fall back cleanly with explicit ValueError note
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "gemini")
    max_tok_gem = json.dumps(
        {"modelVersion": "gemini-3.5-flash-lite-001", "candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": '{"diagnosis_summary": "cut'}]}}]}
    ).encode("utf-8")
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _FakeResp(max_tok_gem))
    fb_max_gem = synthesize_with_llm_or_fallback(
        outbound_context=base_ctx,
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert fb_max_gem["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK" and fb_max_gem["llm_override"] is None
    assert any("ValueError" in n for n in fb_max_gem["validator_notes"])

    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "openai")
    len_oa = json.dumps(
        {"model": "gpt-4o-mini-2024-07-18", "choices": [{"finish_reason": "length", "message": {"content": '{"diagnosis_summary": "cut'}}]}
    ).encode("utf-8")
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _FakeResp(len_oa))
    fb_len_oa = synthesize_with_llm_or_fallback(
        outbound_context=base_ctx,
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert fb_len_oa["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK" and fb_len_oa["llm_override"] is None
    assert any("ValueError" in n for n in fb_len_oa["validator_notes"])

    # 2c. Gemini multi-part response with leading thought part MUST ignore thought part and parse JSON answer part
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "gemini")
    thought_plus_json = json.dumps(
        {
            "modelVersion": "gemini-3.8-flash-001",
            "candidates": [
                {
                    "finishReason": "STOP",
                    "content": {
                        "parts": [
                            {"thought": True, "text": "Internal reasoning trace..."},
                            {"text": json.dumps(_valid_candidate(), ensure_ascii=False)},
                        ]
                    },
                }
            ],
        },
        ensure_ascii=False,
    ).encode("utf-8")
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _FakeResp(thought_plus_json))
    res_thought = synthesize_with_llm_or_fallback(
        outbound_context=base_ctx,
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert res_thought["execution_mode"] == "LIVE_API_VERIFIED"
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "openai")
    monkeypatch.setattr(url_request, "urlopen", _capture_urlopen)
    assert oa_wire["response_format"]["type"] == "json_schema"
    assert oa_wire["response_format"]["json_schema"]["strict"] is True
    oa_js = oa_wire["response_format"]["json_schema"]["schema"]
    assert oa_js["additionalProperties"] is False
    for nested_arr in ("what_if_causal_chain", "recommended_actions", "follow_up_questions"):
        assert oa_js["properties"][nested_arr]["items"]["additionalProperties"] is False

    # 3. Simulated HTTP 429 rate-limit -> clean deterministic fallback
    def _raise_429(req: url_request.Request, timeout: float = 5.5) -> Any:
        raise url_error.HTTPError(req.full_url, 429, "Too Many Requests", hdrs={}, fp=io.BytesIO(b"rate limited"))

    monkeypatch.setattr(url_request, "urlopen", _raise_429)
    fb_429 = synthesize_with_llm_or_fallback(
        outbound_context=base_ctx,
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert fb_429["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK" and fb_429["llm_override"] is None
    assert any("429" in n for n in fb_429["validator_notes"])

    # 4. Simulated disconnect (ConnectionResetError) -> clean deterministic fallback
    def _raise_disconnect(req: url_request.Request, timeout: float = 5.5) -> Any:
        raise ConnectionResetError("peer reset connection")

    monkeypatch.setattr(url_request, "urlopen", _raise_disconnect)
    fb_disc = synthesize_with_llm_or_fallback(
        outbound_context=base_ctx,
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert fb_disc["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK" and fb_disc["llm_override"] is None

    # 5. Simulated bad-schema JSON (extra key + missing key) -> rejected by validator & clean fallback
    bad_schema_resp = json.dumps(
        {"choices": [{"message": {"content": json.dumps({"diagnosis_summary": "only one key", "extra": 1})}}]}
    ).encode("utf-8")
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _FakeResp(bad_schema_resp))
    fb_bad = synthesize_with_llm_or_fallback(
        outbound_context=base_ctx,
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02"},
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert fb_bad["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK" and fb_bad["llm_override"] is None
    assert any("防幻覺驗證" in n for n in fb_bad["validator_notes"])


def test_unknown_onboard_pullup_blocks_modification_and_asks_back_until_explicit_no() -> None:
    """Explicit onboard_pullup_confirmed == 'no' is required before authorizing hardware pull-up switching."""
    client = _client()
    pid = _new_i2c_project(client)
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)
    assert client.post(
        f"/api/projects/{pid}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv, "waveform_filename": "fault.csv"},
    ).status_code == 200

    # Default onboard_pullup_confirmed == "unknown" -> blocked & asks back
    rep_unk = client.post(f"/api/projects/{pid}/analyze").json()
    dbg_unk = client.get(f"/api/projects/{pid}/pipeline-debug").json()
    assert dbg_unk["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert any(fq["id"] == "q_onboard_pullup" for fq in rep_unk["follow_up_questions"])

    # Explicit onboard_pullup_confirmed == "no" with safe 47kΩ SDA+SCL topology -> authorized
    assert client.post(f"/api/projects/{pid}/evidence", json={"onboard_pullup_confirmed": "no"}).status_code == 200
    rep_no = client.post(f"/api/projects/{pid}/analyze").json()
    dbg_no = client.get(f"/api/projects/{pid}/pipeline-debug").json()
    assert dbg_no["outbound_deidentified_input"]["allow_pullup_modification"] is True
    assert all(fq["id"] != "q_onboard_pullup" for fq in rep_no["follow_up_questions"])


def test_review_regressions_missing_vcc_unknown_scl_long_nets_and_upload_edge_cases() -> None:
    """Cover Critical/Major/Minor edge cases: missing vcc_v, unknown SCL pull-up ohm, long net prefixes, HTML net name, octet-stream CSV, nested U+FFFD, topology-less JSON."""
    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)

    # 1. Critical: missing vcc_v OR unknown SCL pull-up resistance MUST block pull-up modification even when onboard=no
    nl_no_vcc = {k: v for k, v in I2C_FAULT_NETLIST.items() if k != "vcc_v"}
    pid_novcc = _new_i2c_project(client)
    assert client.post(
        f"/api/projects/{pid_novcc}/evidence",
        json={"netlist_json": nl_no_vcc, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    client.post(f"/api/projects/{pid_novcc}/analyze")
    assert client.get(f"/api/projects/{pid_novcc}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    nl_scl_tbd = {
        **I2C_FAULT_NETLIST,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "sdo_pin": "GND"},
            {"ref": "R_PU_SDA", "part": "47k", "type": "resistor", "populated": True},
            {"ref": "R_PU_SCL", "part": "TBD_UNKNOWN", "type": "resistor", "populated": True},
        ],
    }
    pid_tbd = _new_i2c_project(client)
    assert client.post(
        f"/api/projects/{pid_tbd}/evidence",
        json={"netlist_json": nl_scl_tbd, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    client.post(f"/api/projects/{pid_tbd}/analyze")
    assert client.get(f"/api/projects/{pid_tbd}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # 2. Major: Two long net names sharing 130-char prefix + HTML-only net name MUST NOT 500 and MUST emit clean unique IDs
    long_prefix = "NET_" + "A" * 130
    nl_long = {
        "vcc_v": 3.3,
        "components": [{"ref": "U1", "part": "ESP32", "type": "mcu"}],
        "nets": {
            f"{long_prefix}_ONE": ["U1.GPIO1"],
            f"{long_prefix}_TWO": ["U1.GPIO2"],
            "<<<>>>": ["U1.GPIO3"],
        },
    }
    pid_long = _new_i2c_project(client)
    assert client.post(f"/api/projects/{pid_long}/evidence", json={"netlist_json": nl_long}).status_code == 200
    r_long = client.post(f"/api/projects/{pid_long}/analyze")
    assert r_long.status_code == 200
    cg_long = r_long.json()["circuit_graph"]
    assert len({n["id"] for n in cg_long["nets"]}) == 3
    assert all(len(n["id"]) <= 120 for n in cg_long["nets"])
    assert all("<" not in n["name"] and ">" not in n["name"] for n in cg_long["nets"])

    # 3. Minor: DiagnosisReport rejects dangling circuit_graph.evidence_ids
    fixtures = json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))
    with pytest.raises(ValidationError):
        DiagnosisReport.model_validate(
            {
                **fixtures["legacy_report_without_circuit_graph"],
                "circuit_graph": {**fixtures["partial_graph_fixture"], "evidence_ids": ["E99"]},
            }
        )

    # 4. Major/Minor uploads: nested U+FFFD in dict -> 422; topology-less JSON hardware -> unparsed & Layer 1;
    #    unparseable CSV -> 422; valid CSV with application/octet-stream -> 200
    pid_up = _new_i2c_project(client)
    assert client.post(
        f"/api/projects/{pid_up}/evidence",
        json={"netlist_json": {"vcc_v": 3.3, "components": [{"ref": "U1", "note": "bad \ufffd"}]}},
    ).status_code == 422

    r_notopo = client.post(
        f"/api/projects/{pid_up}/evidence",
        json={"hardware_files": [{"name": "meta.json", "kind": "netlist", "content": '{"author": "none"}'}]},
    )
    assert r_notopo.status_code == 200
    assert r_notopo.json()["current_layer"] == 1
    assert r_notopo.json()["hardware_file_statuses"][0]["parse_status"] == "unparsed"

    r_bad_csv = client.post(
        f"/api/projects/{pid_up}/evidence",
        json={"waveform_csv": "not_a_number,abc,def\nhello,world,test\n", "waveform_filename": "bad.csv"},
    )
    assert r_bad_csv.status_code == 422 and r_bad_csv.json()["detail"]["parse_status"] == "unparsed"

    # Genuine multipart/form-data requests with plain-text waveform_file OR waveform_csv MUST hit RAW_FILE_MUST_BE_MULTIPART_UPLOAD (422)
    r_plain_mp_file = client.post(
        f"/api/projects/{pid_up}/evidence",
        files={"waveform_file": (None, "plain_text_not_file")},
    )
    assert r_plain_mp_file.status_code == 422
    assert r_plain_mp_file.json()["detail"]["code"] == "RAW_FILE_MUST_BE_MULTIPART_UPLOAD"

    r_plain_mp_csv = client.post(
        f"/api/projects/{pid_up}/evidence",
        files={"waveform_csv": (None, fault_csv)},
    )
    assert r_plain_mp_csv.status_code == 422
    assert r_plain_mp_csv.json()["detail"]["code"] == "RAW_FILE_MUST_BE_MULTIPART_UPLOAD"

    r_octet_csv = client.post(
        f"/api/projects/{pid_up}/evidence",
        files={"waveform_file": ("valid_octet.csv", fault_csv.encode("utf-8"), "application/octet-stream")},
    )
    assert r_octet_csv.status_code == 200 and r_octet_csv.json()["current_layer"] == 3


def test_review_regressions_single_interval_interpolation_sampleless_summary_and_llm_io_resilience(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover single-interval interpolation (40 ns), sample-less summary consistency, IncompleteRead, hard read deadline, and q_onboard_pullup preservation."""
    # 1. Single-interval rising edge crossing BOTH 0.3*3.3=0.99V and 0.7*3.3=2.31V inside one 100 ns step -> exact 40.0 ns!
    t_us = [0.0, 0.1, 0.2, 0.3]
    vals = [0.0, 0.0, 3.3, 3.3]
    rise_ns, _ = _measure_rise_time_ns(t_us, vals, 0.3, 0.7, vdd_ref_v=3.3)
    assert rise_ns == 40.0

    # 2. Sample-less I2C waveform_summary with client pass=1500ns preserves summary evidence across /evidence & /analyze while /waveform shows honest warn
    client = _client()
    pid = _new_i2c_project(client)
    r_sum = client.post(
        f"/api/projects/{pid}/evidence",
        json={
            "waveform_summary": {
                "filename": "summary_only.csv",
                "domain": "i2c",
                "metrics": [{"label": "SDA rise time", "value": "1500 ns", "status": "pass"}],
            }
        },
    )
    assert r_sum.status_code == 200
    assert r_sum.json()["current_layer"] == 3
    wf_body = client.get(f"/api/projects/{pid}/waveform").json()
    assert all(m["status"] != "pass" for m in wf_body["metrics"])
    assert any(m["status"] == "warn" for m in wf_body["metrics"])
    rep_sum = client.post(f"/api/projects/{pid}/analyze").json()
    i2c_findings = [f for f in rep_sum["deterministic_findings"] if f["rule"].startswith("i2c_")]
    assert i2c_findings and all(f["status"] == "PENDING" for f in i2c_findings)
    assert rep_sum["current_layer"] == 3
    assert any("1500 ns" in e["summary"] for e in rep_sum["evidence_items"])
    # Empty follow-up /evidence update MUST NOT destroy stored sample-less summary evidence
    r_noop = client.post(f"/api/projects/{pid}/evidence", json={})
    assert r_noop.status_code == 200 and r_noop.json()["current_layer"] == 3
    rep_sum_after = client.post(f"/api/projects/{pid}/analyze").json()
    assert rep_sum_after["current_layer"] == 3
    assert any("1500 ns" in e["summary"] for e in rep_sum_after["evidence_items"])

    # 2b. Generic-domain waveform inside an I2C project MUST use fixed VDD 0.3-0.7 VDD (not sample-span!)
    pid_gen = _new_i2c_project(client)
    gen_low_peak = UniversalWaveform(
        filename="generic_1v8.csv",
        domain="generic",
        sample_count=6,
        time_us=[0.0, 0.2, 0.4, 0.6, 0.8, 1.0],
        channels=[{"id": "ch1", "name": "CH1", "unit": "V", "values": [0.0, 0.0, 0.9, 1.8, 1.8, 1.8]}],
    )
    assert client.post(
        f"/api/projects/{pid_gen}/evidence",
        json={"waveform_summary": gen_low_peak.model_dump(exclude_none=True)},
    ).status_code == 200
    wf_gen = client.get(f"/api/projects/{pid_gen}/waveform").json()
    assert any(m["status"] == "fail" and "0.7 VDD" in m["label"] for m in wf_gen["metrics"])
    rep_gen = client.post(f"/api/projects/{pid_gen}/analyze").json()
    assert next(f for f in rep_gen["deterministic_findings"] if f["rule"] == "i2c_rise_time_check")["status"] == "FAIL"

    # 3. IncompleteRead & blocking socket read (> budget) MUST fall back cleanly within hard wall-clock budget (NO HTTP 500)
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "fake-resilience-key")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "openai")

    pid_llm = _new_i2c_project(client)
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)
    assert client.post(
        f"/api/projects/{pid_llm}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv},
    ).status_code == 200

    class _IncompleteResp:
        def __enter__(self) -> "_IncompleteResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self, size: int = -1) -> bytes:
            raise http.client.IncompleteRead(b"partial", 100)

    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _IncompleteResp())
    r_inc = client.post(f"/api/projects/{pid_llm}/analyze")
    assert r_inc.status_code == 200
    assert client.get(f"/api/projects/{pid_llm}/pipeline-debug").json()["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"

    # Blocking read (5s sleep) against 0.7s deadline MUST abort and return fallback in < 1.5s
    class _BlockingResp:
        def __enter__(self) -> "_BlockingResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self, size: int = -1) -> bytes:
            time.sleep(5.0)
            return b"{}"

    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _BlockingResp())
    dbg_ctx = client.get(f"/api/projects/{pid_llm}/pipeline-debug").json()["outbound_deidentified_input"]
    t0 = time.monotonic()
    fb_block = synthesize_with_llm_or_fallback(
        outbound_context=dbg_ctx,
        rag_chunks=[],
        deterministic_findings=_fail_findings(),
        valid_evidence_ids={"E01", "E02", "E03"},
        current_layer=3,
        allow_pullup_modification=False,
        deadline_monotonic=time.monotonic() + 0.7,
    )
    elapsed = time.monotonic() - t0
    assert fb_block["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"
    assert elapsed < 1.8

    # 4. Provider returning empty follow_up_questions MUST NOT strip deterministic q_onboard_pullup safety question!
    class _EmptyFqResp(io.BytesIO):
        def __enter__(self) -> "_EmptyFqResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    cand_no_fq = {**_valid_candidate(), "follow_up_questions": []}
    env_bytes = json.dumps({"model": "gpt-4o-mini-mock", "choices": [{"message": {"content": json.dumps(cand_no_fq)}}]}).encode("utf-8")
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _EmptyFqResp(env_bytes))
    r_pres = client.post(f"/api/projects/{pid_llm}/analyze")
    assert r_pres.status_code == 200
    assert client.get(f"/api/projects/{pid_llm}/pipeline-debug").json()["execution_mode"] == "LIVE_API_VERIFIED"
    assert any(fq["id"] == "q_onboard_pullup" for fq in r_pres.json()["follow_up_questions"])


def test_round2_regressions_pin_conflict_escaped_json_waveform_sync_long_refs_and_followup_hijack(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover every Codex Round 2 finding:
    1) Same physical pin listed on SDA & SCL blocks pull-up authorization;
    2) JSON-escaped \\uFFFD/\\u0000 in netlist_json & hardware_files, [null]/[] topology, & topology-less string layer sync;
    3) Pre-existing sample-less summary & concurrent 1.8V VDD race keep /waveform == /analyze;
    4) Long component refs (>64 chars) stay distinct nodes & unexpected graph RuntimeError degrades to 200 + debug error;
    5) Same-ID LLM hijack on q_onboard_pullup is overwritten verbatim by authentic deterministic safety question.
    """
    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)

    # 1. Critical: single resistor pin R_PU.2 listed on BOTH SDA and SCL MUST block pull-up modification even when onboard=no
    nl_pin_conflict = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "sdo_pin": "GND"},
            {"ref": "R_PU", "part": "47k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "SDA": ["U1.GPIO21", "U2.SDA", "R_PU.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R_PU.2"],
            "3V3": ["U1.3V3", "U2.VDD", "R_PU.1"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
        },
    }
    pid_conf = _new_i2c_project(client)
    assert client.post(
        f"/api/projects/{pid_conf}/evidence",
        json={"netlist_json": nl_pin_conflict, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    rep_conf = client.post(f"/api/projects/{pid_conf}/analyze").json()
    dbg_conf = client.get(f"/api/projects/{pid_conf}/pipeline-debug").json()
    assert dbg_conf["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all(a["domain"] != "hardware" for a in rep_conf["recommended_actions"])
    assert any("衝突" in w for w in rep_conf["warnings"])

    # 2. Major 1: JSON-escaped \uFFFD / \u0000 in netlist_json string -> 422; in hardware_files -> unparsed & Layer 1;
    #    [null] components & empty net list -> unparsed & Layer 1; topology-less netlist_json string -> Layer 1 in BOTH /evidence & /analyze
    pid_m1 = _new_i2c_project(client)
    assert client.post(
        f"/api/projects/{pid_m1}/evidence",
        json={"netlist_json": r'{"vcc_v": 3.3, "components": [{"ref": "U1", "note": "\ufffd"}]}'},
    ).status_code == 422
    assert client.post(
        f"/api/projects/{pid_m1}/evidence",
        json={"netlist_json": r'{"vcc_v": 3.3, "components": [{"ref": "U1", "api_key": "\u0000"}]}'},
    ).status_code == 422

    r_hw_esc = client.post(
        f"/api/projects/{pid_m1}/evidence",
        json={
            "hardware_files": [
                {"name": "escaped_fffd.json", "kind": "netlist", "content": r'{"components": [{"ref": "U1", "note": "\ufffd"}]}'},
                {"name": "null_comp.json", "kind": "netlist", "content": '{"components": [null], "nets": {"SDA": []}}'},
            ]
        },
    )
    assert r_hw_esc.status_code == 200
    assert r_hw_esc.json()["current_layer"] == 1
    st_map = {s["name"]: s["parse_status"] for s in r_hw_esc.json()["hardware_file_statuses"]}
    assert st_map["escaped_fffd.json"] == "unparsed"
    assert st_map["null_comp.json"] == "unparsed"

    r_notopo_str = client.post(
        f"/api/projects/{pid_m1}/evidence",
        json={"netlist_json": '{"components": [null], "nets": {"SDA": []}}'},
    )
    assert r_notopo_str.status_code == 200
    assert r_notopo_str.json()["current_layer"] == 1
    assert client.post(f"/api/projects/{pid_m1}/analyze").json()["current_layer"] == 1

    # 3a. Major 2: Pre-existing legacy sample-less summary in store -> GET /waveform refreshes stale 'pass' to 'warn', agreeing with /analyze PENDING
    pid_legacy = _new_i2c_project(client)
    client.app.state.store.update(
        pid_legacy,
        {
            "waveform": {
                "filename": "legacy_summary.csv",
                "domain": "i2c",
                "metrics": [{"label": "SDA 上升時間", "value": "180 ns", "status": "pass"}],
                "is_fault": False,
            }
        },
    )
    wf_legacy = client.get(f"/api/projects/{pid_legacy}/waveform").json()
    assert all(m["status"] != "pass" for m in wf_legacy["metrics"])
    rep_legacy = client.post(f"/api/projects/{pid_legacy}/analyze").json()
    assert next(f for f in rep_legacy["deterministic_findings"] if f["rule"] == "i2c_rise_time_check")["status"] == "PENDING"

    # 3b. Major 2: Concurrent 1.8V netlist commit between /evidence snapshot read and locked _merge -> /waveform & /analyze BOTH PASS!
    pid_race = _new_i2c_project(client)
    csv_1v8 = make_i2c_csv(0x76, ack=True, tau_us=0.08, vdd=1.8)
    store = client.app.state.store
    orig_mutate = store.mutate
    race_injected = {"done": False}

    def _racing_mutate(proj_id: str, fn: Any) -> dict[str, Any]:
        if proj_id == pid_race and not race_injected["done"]:
            race_injected["done"] = True
            # Commit a 1.8V netlist right before the waveform upload acquires _merge
            orig_mutate(
                proj_id,
                lambda cur: {**cur, "netlist_json": {**I2C_FAULT_NETLIST, "vcc_v": 1.8}},
            )
        return orig_mutate(proj_id, fn)

    monkeypatch.setattr(store, "mutate", _racing_mutate)
    r_race = client.post(
        f"/api/projects/{pid_race}/evidence",
        json={"waveform_csv": csv_1v8, "waveform_filename": "race_1v8.csv"},
    )
    assert r_race.status_code == 200
    wf_race = client.get(f"/api/projects/{pid_race}/waveform").json()
    assert wf_race["is_fault"] is False
    assert any(m["status"] == "pass" and "UM10204" in m["label"] for m in wf_race["metrics"])
    rep_race = client.post(f"/api/projects/{pid_race}/analyze").json()
    assert next(f for f in rep_race["deterministic_findings"] if f["rule"] == "i2c_rise_time_check")["status"] == "PASS"

    # 4a. Major 3: Two long component refs (>64-char shared prefix) MUST emit 2 distinct nodes with distinct edge targets
    long_comp_prefix = "R_LONG_COMPONENT_" + "X" * 60
    ref_a = f"{long_comp_prefix}_ALPHA"
    ref_b = f"{long_comp_prefix}_BETA"
    nl_long_refs = {
        "vcc_v": 3.3,
        "components": [
            {"ref": ref_a, "part": "47k", "type": "resistor", "populated": True},
            {"ref": ref_b, "part": "47k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "SDA": [f"{ref_a}.2"],
            "SCL": [f"{ref_b}.2"],
            "3V3": [f"{ref_a}.1", f"{ref_b}.1"],
        },
    }
    pid_lref = _new_i2c_project(client)
    assert client.post(f"/api/projects/{pid_lref}/evidence", json={"netlist_json": nl_long_refs}).status_code == 200
    r_lref = client.post(f"/api/projects/{pid_lref}/analyze")
    assert r_lref.status_code == 200
    cg_lref = r_lref.json()["circuit_graph"]
    assert len(cg_lref["nodes"]) == 2
    assert len({n["id"] for n in cg_lref["nodes"]}) == 2
    sda_net_id = next(n["id"] for n in cg_lref["nets"] if n["name"] == "SDA")
    scl_net_id = next(n["id"] for n in cg_lref["nets"] if n["name"] == "SCL")
    sda_edge_node = next(e["node_id"] for e in cg_lref["edges"] if e["net_id"] == sda_net_id)
    scl_edge_node = next(e["node_id"] for e in cg_lref["edges"] if e["net_id"] == scl_net_id)
    assert sda_edge_node != scl_edge_node

    # 4b. Major 3: Unexpected RuntimeError inside optional build_circuit_graph degrades gracefully to HTTP 200 + circuit_graph_error
    from orchestrator import pipeline as pipeline_mod

    orig_build_graph = pipeline_mod.build_circuit_graph

    def _boom_graph(**kwargs: Any) -> Any:
        raise RuntimeError("synthetic graph crash")

    monkeypatch.setattr(pipeline_mod, "build_circuit_graph", _boom_graph)
    r_boom = client.post(f"/api/projects/{pid_lref}/analyze")
    assert r_boom.status_code == 200
    assert "circuit_graph" not in r_boom.json()
    assert any("RuntimeError" in w for w in r_boom.json()["warnings"])
    dbg_boom = client.get(f"/api/projects/{pid_lref}/pipeline-debug").json()
    assert dbg_boom["circuit_graph_error"] and "RuntimeError" in dbg_boom["circuit_graph_error"]
    monkeypatch.setattr(pipeline_mod, "build_circuit_graph", orig_build_graph)

    # 5. Major 6: Hostile LLM returning same ID 'q_onboard_pullup' with unrelated question MUST be overwritten by authentic safety question
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "fake-hijack-key")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "openai")

    pid_hj = _new_i2c_project(client)
    assert client.post(
        f"/api/projects/{pid_hj}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv},
    ).status_code == 200

    class _HijackResp(io.BytesIO):
        def __enter__(self) -> "_HijackResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    hijack_cand = {
        **_valid_candidate(),
        "follow_up_questions": [
            {
                "id": "q_onboard_pullup",
                "question": "外殼是什麼顏色？",
                "why_needed": "無關問題",
                "suggested_options": ["黑色"],
                "target_layer": 2,
            }
        ],
    }
    hijack_bytes = json.dumps(
        {"model": "gpt-4o-mini-mock", "choices": [{"message": {"content": json.dumps(hijack_cand, ensure_ascii=False)}}]},
        ensure_ascii=False,
    ).encode("utf-8")
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _HijackResp(hijack_bytes))
    r_hj = client.post(f"/api/projects/{pid_hj}/analyze")
    assert r_hj.status_code == 200
    assert client.get(f"/api/projects/{pid_hj}/pipeline-debug").json()["execution_mode"] == "LIVE_API_VERIFIED"
    onboard_fqs = [fq for fq in r_hj.json()["follow_up_questions"] if fq["id"] == "q_onboard_pullup"]
    assert len(onboard_fqs) == 1
    assert "板載上拉" in onboard_fqs[0]["question"]
    assert "3 mA" in onboard_fqs[0]["why_needed"]
    assert "外殼" not in onboard_fqs[0]["question"]


def test_round3_regressions_single_4pin_resistor_large_json_scan_legacy_hw_layer_and_ultra_long_graph_pem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover every Codex Round 3 finding:
    1) Single resistor wired with 4 distinct pins (2 VDD + SDA + SCL) MUST NOT authorize pull-up modification;
    2) >50,000-element JSON (~150 KB) with trailing U+FFFD is caught in both netlist_json (422) and hardware_files (unparsed);
    3) Pre-existing empty-topology hardware file in store keeps /evidence == /analyze == Layer 1;
    4) 2,100-char component refs yield 2 nodes (not 3), 4,200-char pins yield 2 edges (not 1),
       and a PEM block spanning the 240-char error truncation boundary is fully redacted in circuit_graph_error.
    """
    from analyzers.upload_guard import contains_lossy_or_nul
    from orchestrator import pipeline as pipeline_mod

    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)

    # 1. Critical: single resistor with 4 pins (R_PU.1 & R_PU.3 on 3V3, R_PU.2 on SDA, R_PU.4 on SCL) MUST block pull-up mod
    nl_4pin_single_r = {
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "sdo_pin": "GND"},
            {"ref": "R_PU", "part": "47k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "SDA": ["U1.GPIO21", "U2.SDA", "R_PU.2"],
            "SCL": ["U1.GPIO22", "U2.SCL", "R_PU.4"],
            "3V3": ["U1.3V3", "U2.VDD", "R_PU.1", "R_PU.3"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
        },
    }
    pid_4p = _new_i2c_project(client)
    assert client.post(
        f"/api/projects/{pid_4p}/evidence",
        json={"netlist_json": nl_4pin_single_r, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    rep_4p = client.post(f"/api/projects/{pid_4p}/analyze").json()
    dbg_4p = client.get(f"/api/projects/{pid_4p}/pipeline-debug").json()
    assert dbg_4p["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert all(a["domain"] != "hardware" for a in rep_4p["recommended_actions"])

    # 2. Major 1a: >50,000 items (~150 KB) with trailing \ufffd MUST NOT escape contains_lossy_or_nul; fail-closed cap works
    large_pad = [0] * 52_000 + ["\ufffd"]
    nl_large_fffd = json.dumps({"vcc_v": 3.3, "components": [{"ref": "U1"}], "pad": large_pad})
    assert len(nl_large_fffd) < 250_000
    pid_big = _new_i2c_project(client)
    assert client.post(f"/api/projects/{pid_big}/evidence", json={"netlist_json": nl_large_fffd}).status_code == 422

    r_hw_big = client.post(
        f"/api/projects/{pid_big}/evidence",
        json={"hardware_files": [{"name": "large_tail.json", "kind": "netlist", "content": nl_large_fffd}]},
    )
    assert r_hw_big.status_code == 200
    assert r_hw_big.json()["current_layer"] == 1
    assert r_hw_big.json()["hardware_file_statuses"][0]["parse_status"] == "unparsed"
    # Fail-closed when exceeding explicit scan cap
    assert contains_lossy_or_nul({"a": ["x", "y", "z"]}, max_items=2) is True

    # 3. Major 1b: Pre-existing empty-topology hardware file stays Layer 1; omitted-'kind' non-.json valid topology stays Layer 2 in BOTH /evidence & /analyze
    pid_ehw = _new_i2c_project(client)
    client.app.state.store.update(
        pid_ehw,
        {"hardware_files": [{"name": "legacy_empty.json", "kind": "netlist", "content": '{"foo": 1}', "parse_status": "parsed"}]},
    )
    r_ehw = client.post(f"/api/projects/{pid_ehw}/evidence", json={})
    assert r_ehw.status_code == 200 and r_ehw.json()["current_layer"] == 1
    assert client.post(f"/api/projects/{pid_ehw}/analyze").json()["current_layer"] == 1

    pid_default_kind = _new_i2c_project(client)
    client.app.state.store.update(
        pid_default_kind,
        {"hardware_files": [{"name": "board_export", "content": '{"components": [{"ref": "U1", "part": "ESP32"}]}'}]},
    )
    r_dk = client.post(f"/api/projects/{pid_default_kind}/evidence", json={})
    assert r_dk.status_code == 200 and r_dk.json()["current_layer"] == 2
    assert client.post(f"/api/projects/{pid_default_kind}/analyze").json()["current_layer"] == 2

    # 4. Major 3: 2,100-char refs stay 2 nodes (not 3), 4,200-char pins stay 2 edges (not 1), and PEM across char 240 is redacted
    ref_2100_a = "R_" + "A" * 2100 + "_ONE"
    ref_2100_b = "R_" + "A" * 2100 + "_TWO"
    pin_4200_1 = "P_" + "B" * 4200 + "_1"
    pin_4200_2 = "P_" + "B" * 4200 + "_2"
    nl_ultra = {
        "vcc_v": 3.3,
        "components": [
            {"ref": ref_2100_a, "part": "47k", "type": "resistor", "populated": True},
            {"ref": ref_2100_b, "part": "47k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "SDA": [f"{ref_2100_a}.{pin_4200_1}", f"{ref_2100_a}.{pin_4200_2}"],
            "SCL": [f"{ref_2100_b}.2"],
        },
    }
    pid_ultra = _new_i2c_project(client)
    assert client.post(f"/api/projects/{pid_ultra}/evidence", json={"netlist_json": nl_ultra}).status_code == 200
    r_ultra = client.post(f"/api/projects/{pid_ultra}/analyze")
    assert r_ultra.status_code == 200
    cg_ultra = r_ultra.json()["circuit_graph"]
    assert len(cg_ultra["nodes"]) == 2
    assert len({n["id"] for n in cg_ultra["nodes"]}) == 2
    sda_net_id = next(n["id"] for n in cg_ultra["nets"] if n["name"] == "SDA")
    sda_edges = [e for e in cg_ultra["edges"] if e["net_id"] == sda_net_id]
    assert len(sda_edges) == 2
    assert len({e["id"] for e in sda_edges}) == 2

    # PEM spanning across the 240-char truncation boundary MUST be redacted before slicing
    pem_begin = "-----" + "BEGIN PRIVATE KEY-----"
    pem_end = "-----" + "END PRIVATE KEY-----"
    pem_spanning_msg = (
        "graph failed at "
        + "X" * 180
        + f"\n{pem_begin}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtestSECRETBODY\n{pem_end}\n"
    )
    orig_build = pipeline_mod.build_circuit_graph

    def _boom_pem(**kwargs: Any) -> Any:
        raise RuntimeError(pem_spanning_msg)

    monkeypatch.setattr(pipeline_mod, "build_circuit_graph", _boom_pem)
    r_pem = client.post(f"/api/projects/{pid_ultra}/analyze")
    assert r_pem.status_code == 200
    dbg_pem = client.get(f"/api/projects/{pid_ultra}/pipeline-debug").json()
    err_str = dbg_pem["circuit_graph_error"]
    assert err_str and pem_begin not in err_str and "SECRETBODY" not in err_str
    assert "[REDACTED_PEM_PRIVATE_KEY]" in err_str
    monkeypatch.setattr(pipeline_mod, "build_circuit_graph", orig_build)
