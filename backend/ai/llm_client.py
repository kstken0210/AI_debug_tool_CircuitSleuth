"""[B17] Step C: Dynamic Prompt Assembly + Constrained Multi-Provider Client + 5.5s Timeout Fallback.

- ID: B17 | Job: Assemble schema-validated allowlisted Prompt (Input + RAG + diagnosis.md), optionally invoke live API
  strictly over a 4-host HTTPS allowlist (gemini, openai, deepseek, kimi) with ProxyHandler({}) + NoRedirect,
  validate via [B18], and fallback safely
- Depends on: B04 (schemas), B06 (builder), B16 (prompts/diagnosis.md), B18 (output_validator)
- Test: pytest tests/test_validator.py tests/test_pr2_extensions.py -v
"""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any
from urllib import error as url_error
from urllib import request as url_request

from ai.output_validator import validate_llm_synthesis
from ai.synthesis_schema import build_gemini_response_schema, build_openai_response_format
from context.builder import OutboundDeidentifiedContext
from context.schemas import DeterministicFinding

_PROMPT_TEMPLATE_PATH = Path(__file__).resolve().parent / "prompts" / "diagnosis.md"
_MODEL_NAME_RE = re.compile(r"\A[A-Za-z0-9._-]{1,80}\Z")
# Keep LLM timeout strictly below frontend's 8s overall fetch timeout so fallback completes inside budget
LLM_TIMEOUT_SECONDS = 5.5
MAX_LLM_RESPONSE_BYTES = 131_072  # 128 KiB cap against oversized/malicious responses
MAX_LLM_OUTPUT_TOKENS = 1600  # Output token cap applied only to non-reasoning or minimal-thinking models
MAX_REASONING_OUTPUT_TOKENS = 4096  # Completion token ceiling for OpenAI reasoning models sharing the budget

# Static 4-host HTTPS provider allowlist (NO arbitrary base URL env var; unknown providers fail closed to offline!)
_ALLOWED_PROVIDERS: frozenset[str] = frozenset({"gemini", "openai", "deepseek", "kimi"})
_PROVIDER_DEFAULT_MODELS: dict[str, str] = {
    "gemini": "gemini-3.5-flash-lite",
    "openai": "gpt-4o-mini",
    "deepseek": "deepseek-flash",
    "kimi": "kimi-k3.2-flash",
}
_OPENAI_COMPAT_URLS: dict[str, str] = {
    "openai": "https://api.openai.com/v1/chat/completions",
    "deepseek": "https://api.deepseek.com/chat/completions",
    "kimi": "https://api.moonshot.ai/v1/chat/completions",
}
_DEEPSEEK_NO_THINKING_MODELS: frozenset[str] = frozenset({"deepseek-flash"})

# Exact verified Gemini model IDs confirmed for each thinkingConfig (unlisted/future models omit thinkingConfig & cap)
_GEMINI_MINIMAL_THINKING_MODELS: frozenset[str] = frozenset(
    {
        "gemini-3-flash-preview",
        "gemini-3.1-flash-lite",
        "gemini-3.1-flash-lite-preview",
        "gemini-3.5-flash",
        "gemini-3.5-flash-lite",
    }
)
_GEMINI_ZERO_BUDGET_MODELS: frozenset[str] = frozenset({"gemini-2.5-flash"})
_OPENAI_REASONING_PREFIXES = ("o1", "o3", "o4", "gpt-5")


class _NoRedirectHandler(url_request.HTTPRedirectHandler):
    """Block all HTTP 3xx redirects so an allowlisted host cannot divert API keys or payloads off-host."""

    def redirect_request(  # type: ignore[override]
        self,
        req: url_request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise url_error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) blocked by fixed-destination security policy",
            headers,
            fp,
        )


# Explicit empty ProxyHandler disables BOTH env vars (HTTP_PROXY/HTTPS_PROXY) AND Windows registry proxies!
_FIXED_DESTINATION_OPENER = url_request.build_opener(url_request.ProxyHandler({}), _NoRedirectHandler())
_DEFAULT_URLOPEN = url_request.urlopen


def _open_fixed_destination(req: url_request.Request, *, timeout: float) -> Any:
    """Open outbound HTTPS request strictly via no-proxy/no-redirect opener (honors test urlopen monkeypatch)."""
    if url_request.urlopen is not _DEFAULT_URLOPEN:
        return url_request.urlopen(req, timeout=timeout)
    return _FIXED_DESTINATION_OPENER.open(req, timeout=timeout)


def _gemini_thinking_config(model: str) -> dict[str, Any] | None:
    """Return a thinkingConfig strictly for exact verified Gemini model IDs, or None otherwise."""
    model_l = model.lower()
    if model_l in _GEMINI_MINIMAL_THINKING_MODELS:
        return {"thinkingLevel": "MINIMAL"}
    if model_l in _GEMINI_ZERO_BUDGET_MODELS:
        return {"thinkingBudget": 0}
    return None

LLM_SYNTHESIS_SCHEMA: dict[str, str] = {
    "diagnosis_summary": "non-empty string in Traditional Chinese (NO percentage confidence)",
    "what_if_causal_chain": "list[{cause, effect, consequence, severity ('high'|'medium')}]",
    "recommended_actions": "non-empty list[{priority (1..20), domain ('software'|'hardware'|'measurement'), action, rationale, evidence_ids[]}]",
    "missing_information": "list[string]",
    "follow_up_questions": "list[{id, question, why_needed, suggested_options[], target_layer (2|3)}]",
}


def get_llm_runtime_status() -> dict[str, Any]:
    """Report current LLM runtime status from environment variables (never echoes key value; fail-closed on empty/unknown provider)."""
    env_provider = os.environ.get("CIRCUITSLEUTH_LLM_PROVIDER")
    # Default to gemini ONLY when the env var is unset; an explicit empty string "" MUST fail closed!
    raw_provider = "gemini" if env_provider is None else env_provider.strip().lower()
    provider_valid = raw_provider in _ALLOWED_PROVIDERS
    provider = raw_provider
    default_model = _PROVIDER_DEFAULT_MODELS.get(provider, "")
    raw_model = (os.environ.get("CIRCUITSLEUTH_LLM_MODEL") or default_model).strip()
    model = raw_model if _MODEL_NAME_RE.fullmatch(raw_model) else default_model
    key_configured = bool((os.environ.get("CIRCUITSLEUTH_API_KEY") or "").strip())
    live_enabled = (os.environ.get("CIRCUITSLEUTH_USE_LIVE_LLM") or "false").strip().lower() == "true"
    return {
        "provider": provider,
        "provider_valid": provider_valid,
        "model": model,
        "api_key_configured": key_configured,
        "live_llm_enabled": live_enabled,
        "ready_for_live_api": provider_valid and key_configured and live_enabled,
    }


def _sanitize_outbound_context(raw_ctx: dict[str, Any]) -> dict[str, Any]:
    """Re-validate every nested key, type, enum, and regex through OutboundDeidentifiedContext."""
    validated = OutboundDeidentifiedContext.model_validate(raw_ctx)
    return validated.model_dump(exclude_none=True)


def _sanitize_rag_chunks(rag_chunks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    safe: list[dict[str, Any]] = []
    for c in rag_chunks[:8]:
        if not isinstance(c, dict):
            continue
        page_raw = c.get("page", 1)
        page_val = page_raw if isinstance(page_raw, int) and not isinstance(page_raw, bool) and page_raw >= 1 else 1
        safe.append(
            {
                "doc_id": str(c.get("doc_id", ""))[:64],
                "doc_name": str(c.get("doc_name", ""))[:120],
                "page": page_val,
                "source_tier": str(c.get("source_tier", "project_source"))[:32],
                "title": str(c.get("title", ""))[:160],
                "excerpt": str(c.get("excerpt", ""))[:450],
            }
        )
    return safe


def build_diagnosis_prompt(
    *,
    outbound_context: dict[str, Any],
    rag_chunks: list[dict[str, Any]],
) -> dict[str, Any]:
    """Assemble transparent System + User Prompt combining strictly validated input, official RAG, and output schema."""
    system_prompt = _PROMPT_TEMPLATE_PATH.read_text(encoding="utf-8").strip()
    user_payload = {
        "task": "根據確定性工程分析結果與官方 Datasheet RAG，產出結構化診斷摘要、因果鏈、修復動作與追問",
        "structured_input": _sanitize_outbound_context(outbound_context),
        "rag_context": _sanitize_rag_chunks(rag_chunks),
        "required_output_schema": LLM_SYNTHESIS_SCHEMA,
    }
    user_prompt = json.dumps(user_payload, ensure_ascii=False, indent=2)
    return {
        "system_prompt": system_prompt,
        "user_prompt": user_prompt,
        "char_count": len(system_prompt) + len(user_prompt),
        "rag_hit_count": len(user_payload["rag_context"]),
    }


def _read_bounded_json(resp: Any, deadline_monotonic: float | None = None) -> dict[str, Any]:
    """Read bounded JSON in chunks, checking wall-clock deadline continuously."""
    chunks: list[bytes] = []
    total = 0
    chunk_size = 4096
    while True:
        if deadline_monotonic is not None and time.monotonic() > deadline_monotonic:
            raise TimeoutError("LLM response read exceeded shared request deadline")
        remaining_bytes = (MAX_LLM_RESPONSE_BYTES + 1) - total
        if remaining_bytes <= 0:
            raise ValueError(f"LLM HTTP response exceeded {MAX_LLM_RESPONSE_BYTES} byte limit")
        part = resp.read(min(chunk_size, remaining_bytes))
        if not part:
            break
        chunks.append(part)
        total += len(part)
        if total > MAX_LLM_RESPONSE_BYTES:
            raise ValueError(f"LLM HTTP response exceeded {MAX_LLM_RESPONSE_BYTES} byte limit")
    if deadline_monotonic is not None and time.monotonic() > deadline_monotonic:
        raise TimeoutError("LLM response read exceeded shared request deadline")
    raw = b"".join(chunks)
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("LLM envelope must be a JSON object")
    return parsed


def _run_with_hard_deadline(fn: Any, *, timeout_s: float) -> Any:
    """Enforce wall-clock deadline even if an underlying socket read blocks past socket timeout."""
    result_box: dict[str, Any] = {}
    error_box: dict[str, BaseException] = {}

    def _worker() -> None:
        try:
            result_box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001
            error_box["exc"] = exc

    worker = threading.Thread(target=_worker, daemon=True)
    worker.start()
    worker.join(timeout=max(0.05, timeout_s))
    if worker.is_alive():
        raise TimeoutError(f"LLM HTTP I/O exceeded hard wall-clock budget ({timeout_s:.2f}s)")
    if "exc" in error_box:
        raise error_box["exc"]
    return result_box["value"]


def _call_gemini(
    api_key: str,
    model: str,
    prompt: dict[str, Any],
    timeout_s: float,
    deadline_monotonic: float | None = None,
) -> tuple[Any, str | None]:
    # Pass API key strictly via x-goog-api-key header (never in URL query string).
    # Use responseJsonSchema so Gemini receives closed additionalProperties=false matching OpenAI.
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    gen_cfg: dict[str, Any] = {
        "responseMimeType": "application/json",
        "responseJsonSchema": build_gemini_response_schema(),
        "temperature": 0.2,
    }
    thinking_cfg = _gemini_thinking_config(model)
    if thinking_cfg is not None:
        # Minimize hidden thinking tokens on verified Flash models and cap output tokens safely
        gen_cfg["thinkingConfig"] = thinking_cfg
        gen_cfg["maxOutputTokens"] = MAX_LLM_OUTPUT_TOKENS
    body = {
        "system_instruction": {"parts": [{"text": prompt["system_prompt"]}]},
        "contents": [{"role": "user", "parts": [{"text": prompt["user_prompt"]}]}],
        "generationConfig": gen_cfg,
    }
    req = url_request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
        method="POST",
    )
    with _open_fixed_destination(req, timeout=timeout_s) as resp:
        data = _read_bounded_json(resp, deadline_monotonic=deadline_monotonic)
    actual_version = str(data.get("modelVersion") or "") or None
    candidates = data.get("candidates")
    if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):
        raise ValueError("Gemini response missing candidates")
    cand = candidates[0]
    if str(cand.get("finishReason") or "").upper() == "MAX_TOKENS":
        raise ValueError("Gemini response truncated by MAX_TOKENS")
    parts = ((cand.get("content") or {}).get("parts")) if isinstance(cand.get("content"), dict) else None
    text = (
        "".join(
            p["text"]
            for p in parts
            if isinstance(p, dict) and not p.get("thought") and isinstance(p.get("text"), str)
        )
        if isinstance(parts, list)
        else ""
    )
    if not text.strip():
        raise ValueError("Gemini response missing JSON text content")
    return json.loads(text), actual_version


def _call_openai_compat(
    provider: str,
    api_key: str,
    model: str,
    prompt: dict[str, Any],
    timeout_s: float,
    deadline_monotonic: float | None = None,
) -> tuple[Any, str | None]:
    """Call an allowlisted OpenAI-compatible Chat Completions host (openai, deepseek, kimi) with verified contracts."""
    if provider not in _OPENAI_COMPAT_URLS:
        raise ValueError(f"Unsupported OpenAI-compatible provider: {provider}")
    url = _OPENAI_COMPAT_URLS[provider]
    model_l = model.lower()
    body: dict[str, Any] = {
        "model": model,
        "messages": [
            {"role": "system", "content": prompt["system_prompt"]},
            {"role": "user", "content": prompt["user_prompt"]},
        ],
    }

    if provider == "openai":
        body["response_format"] = build_openai_response_format()
        if model_l.startswith(_OPENAI_REASONING_PREFIXES):
            # OpenAI reasoning models reject custom temperature=0.2 and share max_completion_tokens with reasoning tokens
            body["max_completion_tokens"] = MAX_REASONING_OUTPUT_TOKENS
        else:
            body["temperature"] = 0.2
            body["max_tokens"] = MAX_LLM_OUTPUT_TOKENS
    elif provider == "deepseek":
        body["response_format"] = {"type": "json_object"}
        if model_l in _DEEPSEEK_NO_THINKING_MODELS:
            # Verified DeepSeek Flash contract: explicitly disable default thinking mode for fast structured JSON
            body["thinking"] = {"type": "disabled"}
            body["temperature"] = 0.2
            body["max_tokens"] = MAX_LLM_OUTPUT_TOKENS
        else:
            # deepseek-v4-pro and any non-default model ID: conservative reasoning-safe payload (omit temperature)
            body["max_tokens"] = MAX_REASONING_OUTPUT_TOKENS
    elif provider == "kimi":
        # Verified Moonshot K3.2 Flash contract: always-thinking -> omit temperature, use max_completion_tokens + low effort
        body["response_format"] = {"type": "json_object"}
        body["max_completion_tokens"] = MAX_REASONING_OUTPUT_TOKENS
        body["reasoning_effort"] = "low"

    req = url_request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    with _open_fixed_destination(req, timeout=timeout_s) as resp:
        data = _read_bounded_json(resp, deadline_monotonic=deadline_monotonic)
    actual_version = str(data.get("model") or "") or None
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise ValueError(f"{provider} response missing choices")
    choice = choices[0]
    if str(choice.get("finish_reason") or "").lower() == "length":
        raise ValueError(f"{provider} response truncated by length limit")
    msg = choice.get("message") if isinstance(choice.get("message"), dict) else {}
    # Strictly parse message.content ONLY (never fall back to reasoning_content)
    content = msg.get("content")
    if not isinstance(content, str) or not content.strip():
        raise ValueError(f"{provider} response missing JSON message content")
    return json.loads(content), actual_version


def _call_openai(
    api_key: str,
    model: str,
    prompt: dict[str, Any],
    timeout_s: float,
    deadline_monotonic: float | None = None,
) -> tuple[Any, str | None]:
    return _call_openai_compat("openai", api_key, model, prompt, timeout_s, deadline_monotonic=deadline_monotonic)


def synthesize_with_llm_or_fallback(
    *,
    outbound_context: dict[str, Any],
    rag_chunks: list[dict[str, Any]],
    deterministic_findings: list[DeterministicFinding],
    valid_evidence_ids: set[str],
    current_layer: int,
    allow_pullup_modification: bool,
    deadline_monotonic: float | None = None,
) -> dict[str, Any]:
    """Invoke Gemini/OpenAI within remaining request deadline; catch RecursionError/timeout/validation & fallback cleanly."""
    prompt = build_diagnosis_prompt(outbound_context=outbound_context, rag_chunks=rag_chunks)
    rt = get_llm_runtime_status()
    api_key = (os.environ.get("CIRCUITSLEUTH_API_KEY") or "").strip()

    actual_model_version: str | None = None
    call_started = time.monotonic()
    if rt["ready_for_live_api"] and api_key:
        effective_timeout = LLM_TIMEOUT_SECONDS
        if deadline_monotonic is not None:
            remaining = deadline_monotonic - time.monotonic()
            if remaining <= 0.5:
                return {
                    "execution_mode": "OFFLINE_DETERMINISTIC_FALLBACK",
                    "provider": rt["provider"],
                    "model": rt["model"],
                    "actual_model_version": None,
                    "latency_ms": 0,
                    "validator_passed": True,
                    "validator_notes": ["剩餘請求時間預算不足，已直接回退確定性結果以確保低於前端 8s 逾時。"],
                    "assembled_prompt": prompt,
                    "llm_override": None,
                }
            effective_timeout = min(LLM_TIMEOUT_SECONDS, remaining)
        try:
            if rt["provider"] == "gemini":
                call_fn = lambda: _call_gemini(
                    api_key, rt["model"], prompt, effective_timeout, deadline_monotonic=deadline_monotonic
                )
            elif rt["provider"] in _OPENAI_COMPAT_URLS:
                call_fn = lambda: _call_openai_compat(
                    rt["provider"], api_key, rt["model"], prompt, effective_timeout, deadline_monotonic=deadline_monotonic
                )
            else:
                raise ValueError(f"Unsupported LLM provider: {rt['provider']}")
            raw_json, actual_model_version = _run_with_hard_deadline(call_fn, timeout_s=effective_timeout)
            if deadline_monotonic is not None and time.monotonic() > deadline_monotonic:
                raise TimeoutError("Shared request deadline exceeded before adopting LLM output")
            ok, errs = validate_llm_synthesis(
                raw_json,
                valid_evidence_ids=valid_evidence_ids,
                deterministic_findings=deterministic_findings,
                current_layer=current_layer,
                allow_pullup_modification=allow_pullup_modification,
            )
            elapsed_ms = max(0, int((time.monotonic() - call_started) * 1000))
            if ok and (deadline_monotonic is None or time.monotonic() <= deadline_monotonic):
                return {
                    "execution_mode": "LIVE_API_VERIFIED",
                    "provider": rt["provider"],
                    "model": rt["model"],
                    "actual_model_version": actual_model_version,
                    "latency_ms": elapsed_ms,
                    "validator_passed": True,
                    "validator_notes": [],
                    "assembled_prompt": prompt,
                    "llm_override": raw_json,
                }
            if deadline_monotonic is not None and time.monotonic() > deadline_monotonic:
                raise TimeoutError("Shared request deadline exceeded after validation")
            note = f"LLM 輸出未通過防幻覺驗證，已自動切換為確定性 Fallback：{'; '.join(errs)}"
        except url_error.HTTPError as exc:
            note = f"LLM API 回傳 HTTP {exc.code}，已自動切換為確定性 Fallback。"
        except (
            http.client.HTTPException,
            url_error.URLError,
            OSError,
            TimeoutError,
            KeyError,
            IndexError,
            OverflowError,
            RecursionError,
            TypeError,
            ValueError,
            json.JSONDecodeError,
        ) as exc:
            note = f"LLM API 呼叫失敗或逾時（>{effective_timeout:.1f}s），已自動切換為確定性 Fallback：{type(exc).__name__}"
    elif not rt.get("provider_valid", True):
        note = (
            f"不支援的 CIRCUITSLEUTH_LLM_PROVIDER='{rt['provider']}'（僅允許 gemini / openai / deepseek / kimi），"
            "已依安全規則直接回退離線確定性管線。"
        )
    else:
        note = "目前以離線確定性管線運行（Prompt 與 RAG 已完整組裝；設定 CIRCUITSLEUTH_API_KEY + CIRCUITSLEUTH_USE_LIVE_LLM=true 即可啟用真 API）。"

    return {
        "execution_mode": "OFFLINE_DETERMINISTIC_FALLBACK",
        "provider": rt["provider"],
        "model": rt["model"],
        "actual_model_version": actual_model_version,
        "latency_ms": max(0, int((time.monotonic() - call_started) * 1000)),
        "validator_passed": True,
        "validator_notes": [note],
        "assembled_prompt": prompt,
        "llm_override": None,
    }
