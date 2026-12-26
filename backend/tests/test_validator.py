"""Step C/D Anti-Hallucination Output Validator, Hardware Safety Gate, & Outbound Wire-Bytes Tests."""

from __future__ import annotations

import io
import json
import time
from typing import Any
from urllib import request as url_request

from pydantic import ValidationError
import pytest

from ai.llm_client import MAX_LLM_RESPONSE_BYTES, build_diagnosis_prompt, synthesize_with_llm_or_fallback
from ai.output_validator import MAX_JSON_NODES, validate_llm_synthesis
from analyzers.redactor import redact_json_object
from context.schemas import DeterministicFinding, DynamicMetric, UniversalWaveform
from orchestrator.pipeline import run_project_analysis


def _valid_candidate() -> dict[str, Any]:
    return {
        "diagnosis_summary": "【Layer 2 中證據強度】已比對程式碼與硬體設定，鎖定地址不符，建議先確認板載／外部上拉電阻狀態並補傳波形。",
        "what_if_causal_chain": [
            {
                "cause": "程式碼設定地址 0x77 但硬體 SDO=GND (0x76)",
                "effect": "定址位元組第 9 位收不到從機 ACK",
                "consequence": "BME280 無回應",
                "severity": "high",
            }
        ],
        "recommended_actions": [
            {
                "priority": 1,
                "domain": "software",
                "action": "將 src/main.cpp 第 6 行地址由 0x77 改為 0x76",
                "rationale": "對齊硬體 SDO=GND 地址以取得 ACK。",
                "evidence_ids": ["E01", "E02"],
            }
        ],
        "missing_information": ["TP1/TP2 實測示波器波形 CSV"],
        "follow_up_questions": [
            {
                "id": "q_wf",
                "question": "請上傳 TP1/TP2 示波器 CSV 波形。",
                "why_needed": "確認實測上升時間與第 9 位應答。",
                "suggested_options": ["上傳故障波形 CSV", "上傳修復後波形 CSV"],
                "target_layer": 3,
            }
        ],
    }


def _fail_findings() -> list[DeterministicFinding]:
    return [
        DeterministicFinding(
            rule="i2c_rise_time_check",
            label="I2C SDA 實測上升時間驗證",
            status="FAIL",
            measured="2600 ns",
            limit="≤ 1000 ns",
            detail="實測上升時間超出上限。",
            evidence_ids=["E01"],
        ),
        DeterministicFinding(
            rule="i2c_address_check",
            label="Code vs Netlist vs 波形地址比對",
            status="MISMATCH",
            configured="0x77",
            expected="0x76",
            detail="地址不一致。",
            evidence_ids=["E01", "E02"],
        ),
    ]


def test_validator_accepts_clean_payload() -> None:
    ok, errs = validate_llm_synthesis(
        _valid_candidate(),
        valid_evidence_ids={"E01", "E02", "E03"},
        deterministic_findings=_fail_findings(),
        current_layer=2,
        allow_pullup_modification=False,
    )
    assert ok is True
    assert errs == []


def test_validator_rejects_hallucinated_evidence_id() -> None:
    bad = _valid_candidate()
    bad["recommended_actions"][0]["evidence_ids"] = ["E01", "E99"]
    ok, errs = validate_llm_synthesis(
        bad,
        valid_evidence_ids={"E01", "E02"},
        deterministic_findings=_fail_findings(),
        current_layer=2,
        allow_pullup_modification=True,
    )
    assert ok is False and any("E99" in e for e in errs)


@pytest.mark.parametrize(
    "percent_phrase",
    [
        "我們有 95% 信心判定為上拉電阻過大。",
        "判斷準確度 92% 指向匯流排問題。",
        "90% likely to be an I2C wiring issue.",
        "There is a 92.5 percent chance of a wiring fault.",
        "Confidence: 92%.",
    ],
)
def test_validator_rejects_fake_percentage_confidence(percent_phrase: str) -> None:
    bad = _valid_candidate()
    bad["diagnosis_summary"] = percent_phrase
    ok, errs = validate_llm_synthesis(
        bad,
        valid_evidence_ids={"E01", "E02"},
        deterministic_findings=_fail_findings(),
        current_layer=2,
        allow_pullup_modification=True,
    )
    assert ok is False and any("percentage confidence" in e for e in errs)


@pytest.mark.parametrize(
    "contradiction_text",
    [
        "目前系統完全正常，沒有任何故障。",
        "實測 SDA 上升時間正常，僅需檢查軟體。",
        "The rise time is comfortably below the limit.",
        "The rising edge conforms to the specification.",
        "I2C 地址一致且已收到正常 ACK。",
    ],
)
def test_validator_rejects_global_and_rule_specific_solver_contradictions(contradiction_text: str) -> None:
    bad = _valid_candidate()
    bad["diagnosis_summary"] = contradiction_text
    ok, errs = validate_llm_synthesis(
        bad,
        valid_evidence_ids={"E01", "E02"},
        deterministic_findings=_fail_findings(),
        current_layer=3,
        allow_pullup_modification=True,
    )
    assert ok is False and any("Semantic contradiction" in e for e in errs)


def test_validator_prescan_rejects_extra_keys_deep_nesting_wide_fanout_and_bad_optional_field() -> None:
    extra = _valid_candidate()
    extra["secret_extra"] = "unexpected"
    ok_extra, errs_extra = validate_llm_synthesis(
        extra,
        valid_evidence_ids={"E01", "E02"},
        deterministic_findings=_fail_findings(),
        current_layer=2,
        allow_pullup_modification=True,
    )
    assert ok_extra is False and any("extra top-level keys" in e for e in errs_extra)

    bad_opt = _valid_candidate()
    bad_opt["recommended_actions"][0]["highlight_target"] = 12345
    ok_opt, errs_opt = validate_llm_synthesis(
        bad_opt,
        valid_evidence_ids={"E01", "E02"},
        deterministic_findings=_fail_findings(),
        current_layer=2,
        allow_pullup_modification=True,
    )
    assert ok_opt is False and any("schema error" in e for e in errs_opt)

    deep: Any = "leaf"
    for _ in range(12):
        deep = {"nest": deep}
    bad_deep = _valid_candidate()
    bad_deep["recommended_actions"][0]["highlight_target"] = deep
    ok_deep, errs_deep = validate_llm_synthesis(
        bad_deep,
        valid_evidence_ids={"E01", "E02"},
        deterministic_findings=_fail_findings(),
        current_layer=2,
        allow_pullup_modification=True,
    )
    assert ok_deep is False and any("depth" in e for e in errs_deep)

    # Wide fan-out exceeding MAX_JSON_NODES must abort immediately in pre-scan
    wide = _valid_candidate()
    wide["missing_information"] = [f"item_{i}" for i in range(MAX_JSON_NODES + 50)]
    ok_wide, errs_wide = validate_llm_synthesis(
        wide,
        valid_evidence_ids={"E01", "E02"},
        deterministic_findings=_fail_findings(),
        current_layer=2,
        allow_pullup_modification=True,
    )
    assert ok_wide is False and any("node budget" in e for e in errs_wide)


@pytest.mark.parametrize(
    "unsafe_text",
    [
        "請直接在 SDA 上補焊 4.7kΩ 電阻。",
        "建議外接一顆 4.7kΩ 上拉電阻改善波形。",
        "請將上拉跳帽切換至 4.7kΩ 檔位。",
        "Please install a 4.7k pull-up resistor on SDA and SCL.",
    ],
)
def test_validator_hardware_pullup_safety_gate_blocks_unauthorized_mod(unsafe_text: str) -> None:
    bad = _valid_candidate()
    bad["recommended_actions"][0]["action"] = unsafe_text
    ok, errs = validate_llm_synthesis(
        bad,
        valid_evidence_ids={"E01", "E02"},
        deterministic_findings=_fail_findings(),
        current_layer=1,
        allow_pullup_modification=False,
    )
    assert ok is False and any("Hardware safety gate" in e for e in errs)


def test_validator_layer1_requires_followup_question() -> None:
    bad = _valid_candidate()
    bad["follow_up_questions"] = []
    ok, errs = validate_llm_synthesis(
        bad,
        valid_evidence_ids={"E01", "E02"},
        deterministic_findings=[],
        current_layer=1,
        allow_pullup_modification=False,
    )
    assert ok is False and any("Layer 1" in e for e in errs)


def test_json_key_based_redactor_masks_sensitive_keys() -> None:
    cleaned, count, warns = redact_json_object(
        {"board": "demo", "password": "PlainPasswordValue", "nested": {"api_key": "RawToken999"}}
    )
    assert count == 2
    assert warns
    assert cleaned["password"] == "[REDACTED_SECRET]"
    assert cleaned["nested"]["api_key"] == "[REDACTED_SECRET]"
    assert cleaned["board"] == "demo"


def test_outbound_http_wire_bytes_zero_pii_strict_nested_values_and_size_timeout_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, Any]] = []

    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def _fake_urlopen(req: url_request.Request, timeout: float = 5.5) -> _FakeResp:
        body_bytes = req.data or b""
        captured.append(
            {
                "url": req.full_url,
                "headers": {k.lower(): v for k, v in req.header_items()},
                "body": body_bytes.decode("utf-8"),
                "timeout": timeout,
            }
        )
        valid_json = json.dumps(_valid_candidate(), ensure_ascii=False)
        if "generativelanguage.googleapis.com" in req.full_url:
            resp_obj = {"candidates": [{"content": {"parts": [{"text": valid_json}]}}]}
        else:
            resp_obj = {"choices": [{"message": {"content": valid_json}}]}
        return _FakeResp(json.dumps(resp_obj, ensure_ascii=False).encode("utf-8"))

    monkeypatch.setattr(url_request, "urlopen", _fake_urlopen)
    monkeypatch.setenv("CIRCUITSLEUTH_API_KEY", "test-fake-key-never-in-url")
    monkeypatch.setenv("CIRCUITSLEUTH_USE_LIVE_LLM", "true")
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "gemini")
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_MODEL", "gemini-2.5-flash")

    # Regression (Critical 1): attempt PII injection in symptom, firmware path, netlist default_i2c_addr, AND waveform badge!
    wf_pii = UniversalWaveform(
        filename="lab_trace.csv",
        domain="i2c",
        metrics=[
            DynamicMetric(label="SDA 上升時間", value="2500 ns", status="fail"),
            DynamicMetric(label="解碼 I2C 地址", value="0x77 BobSecretPhone", status="fail"),
        ],
    ).model_dump()
    proj = {
        "project_id": "proj_pii0001",
        "title": "Private Student Lab",
        "board_type": "ESP32",
        "symptom": "我是王小明 0912-345-678，住香港九龍，BME280 無回應。",
        "firmware_files": [
            {
                "path": "/workspace/private_lab/main.cpp",
                "content": (
                    '#define WIFI_PASS "TopSecretWiFi99"\n'
                    "#define BME280_ADDR 0x77\n"
                    "#define I2C_CLOCK_HZ 100000\n"
                    "void setup() { Wire.begin(21, 22); }\n"
                ),
                "language": "cpp",
            }
        ],
        "hardware_files": [],
        "netlist_json": {
            "components": [
                {"ref": "U2", "part": "BME280", "type": "sensor", "default_i2c_addr": "0x76 AliceEmail@lab.test"},
                {"ref": "Q_CUSTOM", "part": "CustomMOSFET_AlicePhone0912", "type": "mosfet"},
            ],
            "nets": {"GND": ["U2.GND"]},
        },
        "manual_measurements": [],
        "qa_answers": {"owner_note": "學生王小明測試"},
        "waveform": wf_pii,
        "onboard_pullup_confirmed": "unknown",
        "redaction_warnings": [],
        "waveform_warnings": [],
    }

    report, dbg = run_project_analysis(proj)
    assert dbg["execution_mode"] == "LIVE_API_VERIFIED"
    assert len(captured) == 1
    req_cap = captured[0]
    assert "key=" not in req_cap["url"]
    assert req_cap["headers"].get("x-goog-api-key") == "test-fake-key-never-in-url"
    assert req_cap["timeout"] <= 6.0
    for forbidden in (
        "王小明",
        "0912-345-678",
        "TopSecretWiFi99",
        "private_lab",
        "AlicePhone0912",
        "AliceEmail",
        "BobSecretPhone",
    ):
        assert forbidden not in req_cap["body"]

    # OpenAI Bearer header check
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_PROVIDER", "openai")
    monkeypatch.setenv("CIRCUITSLEUTH_LLM_MODEL", "gpt-4o-mini")
    _, dbg_oa = run_project_analysis(proj)
    assert dbg_oa["execution_mode"] == "LIVE_API_VERIFIED"
    assert captured[-1]["headers"].get("authorization") == "Bearer test-fake-key-never-in-url"

    # Oversized LLM HTTP response (> MAX_LLM_RESPONSE_BYTES) MUST safely fall back
    def _oversized_urlopen(req: url_request.Request, timeout: float = 5.5) -> _FakeResp:
        return _FakeResp(b"x" * (MAX_LLM_RESPONSE_BYTES + 2048))

    monkeypatch.setattr(url_request, "urlopen", _oversized_urlopen)
    fb_big = synthesize_with_llm_or_fallback(
        outbound_context=dbg["outbound_deidentified_input"],
        rag_chunks=dbg["rag_hits"],
        deterministic_findings=report.deterministic_findings,
        valid_evidence_ids={e.id for e in report.evidence_items},
        current_layer=3,
        allow_pullup_modification=False,
    )
    assert fb_big["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK" and fb_big["llm_override"] is None

    # Timeout fallback check
    def _timeout_urlopen(req: url_request.Request, timeout: float = 5.5) -> Any:
        raise TimeoutError("simulated timeout")

    monkeypatch.setattr(url_request, "urlopen", _timeout_urlopen)
    fb_to = synthesize_with_llm_or_fallback(
        outbound_context=dbg["outbound_deidentified_input"],
        rag_chunks=dbg["rag_hits"],
        deterministic_findings=report.deterministic_findings,
        valid_evidence_ids={e.id for e in report.evidence_items},
        current_layer=3,
        allow_pullup_modification=False,
    )
    assert fb_to["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"
    assert any("TimeoutError" in n for n in fb_to["validator_notes"])

    # Regression (Round 2 M3): deeply nested < 128 KiB JSON causing RecursionError inside json.loads MUST fallback cleanly!
    deep_inner = "[" * 10000 + "0" + "]" * 10000
    deep_envelope = json.dumps({"choices": [{"message": {"content": deep_inner}}]}).encode("utf-8")
    assert len(deep_envelope) < MAX_LLM_RESPONSE_BYTES
    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _FakeResp(deep_envelope))
    fb_rec = synthesize_with_llm_or_fallback(
        outbound_context=dbg["outbound_deidentified_input"],
        rag_chunks=dbg["rag_hits"],
        deterministic_findings=report.deterministic_findings,
        valid_evidence_ids={e.id for e in report.evidence_items},
        current_layer=3,
        allow_pullup_modification=False,
    )
    assert fb_rec["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"
    assert fb_rec["llm_override"] is None
    assert any(("RecursionError" in n or "depth" in n or "JSON object" in n) for n in fb_rec["validator_notes"])

    # Regression (Round 3 M4): slow read crossing deadline_monotonic MUST reject LIVE_API_VERIFIED and fallback!
    valid_envelope = json.dumps(
        {"choices": [{"message": {"content": json.dumps(_valid_candidate(), ensure_ascii=False)}}]}
    ).encode("utf-8")

    class _SlowDeadlineResp(_FakeResp):
        def read(self, size: int = -1) -> bytes:
            time.sleep(0.05)
            return super().read(size)

    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _SlowDeadlineResp(valid_envelope))
    # Set deadline 0.01s from now, wait: initial remaining check requires > 0.5s, so simulate clock advance during read!
    import ai.llm_client as llm_mod

    clock = [100.0]
    monkeypatch.setattr(llm_mod.time, "monotonic", lambda: clock[0])

    class _ClockAdvancingResp(_FakeResp):
        def read(self, size: int = -1) -> bytes:
            clock[0] += 7.0  # Cross deadline during read
            return super().read(size)

    monkeypatch.setattr(url_request, "urlopen", lambda req, timeout=5.5: _ClockAdvancingResp(valid_envelope))
    fb_slow = synthesize_with_llm_or_fallback(
        outbound_context=dbg["outbound_deidentified_input"],
        rag_chunks=dbg["rag_hits"],
        deterministic_findings=report.deterministic_findings,
        valid_evidence_ids={e.id for e in report.evidence_items},
        current_layer=3,
        allow_pullup_modification=False,
        deadline_monotonic=106.5,
    )
    assert fb_slow["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK" and fb_slow["llm_override"] is None

    # Regression (Round 2 M4): exhausted shared deadline skips HTTP call cleanly
    fb_deadline = synthesize_with_llm_or_fallback(
        outbound_context=dbg["outbound_deidentified_input"],
        rag_chunks=dbg["rag_hits"],
        deterministic_findings=report.deterministic_findings,
        valid_evidence_ids={e.id for e in report.evidence_items},
        current_layer=3,
        allow_pullup_modification=False,
        deadline_monotonic=time.monotonic() - 0.1,
    )
    assert fb_deadline["execution_mode"] == "OFFLINE_DETERMINISTIC_FALLBACK"
    assert any("預算不足" in n for n in fb_deadline["validator_notes"])


def test_direct_prompt_builder_rejects_unvalidated_evidence_ids() -> None:
    # Regression (Round 2 C1): direct prompt builder rejects non-E## or unknown evidence_ids in outbound context
    bad_ctx = {
        "domain": "i2c",
        "current_layer": 1,
        "evidence_strength": "Low",
        "symptom_tags": ["i2c_no_response"],
        "onboard_pullup_confirmed": "unknown",
        "allow_pullup_modification": False,
        "code_metrics": {},
        "circuit_metrics": {},
        "waveform_metrics": {},
        "valid_evidence_ids": ["E01", "free text PII"],
        "evidence_index": [{"id": "E01", "category": "confirmed_fact", "source_type": "code"}],
        "deterministic_findings": [{"rule": "code_unit_check", "status": "PASS", "evidence_ids": ["E99"]}],
    }
    with pytest.raises(ValidationError):
        build_diagnosis_prompt(outbound_context=bad_ctx, rag_chunks=[])
