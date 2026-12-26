"""[B08] Stage 0 Static Credential Redactor (never logs or forwards uploaded secrets).

- ID: B08 | Job: Redact Wi-Fi passwords, API keys, Bearer tokens, and PEM private keys before storing or prompting
- Depends on: none (pure stdlib)
- Test: pytest tests/test_validator.py -v
"""

from __future__ import annotations

import json
from dataclasses import dataclass
import re
from typing import Any

REDACTED_SECRET = "[REDACTED_SECRET]"
REDACTED_PEM = "[REDACTED_PEM_PRIVATE_KEY]"
_SENSITIVE_KEY_RE = re.compile(
    r"(?:pass(?:word|wd)?|secret|token|api[_-]?key|wifi[_-]?pass|wifi[_-]?ssid|auth|credential|private[_-]?key)",
    re.IGNORECASE,
)

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_SECRET_ASSIGN_RE = re.compile(
    r"""(\b[A-Za-z0-9_]*(?:WIFI_PASS(?:WORD)?|WIFI_SSID|API_?KEY|SECRET_?KEY|CLIENT_SECRET|"""
    r"""AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|BEARER_TOKEN|PRIVATE_KEY|MQTT_PASS(?:WORD)?|"""
    r"""DB_PASS(?:WORD)?|PASSWD|PASSWORD|SECRET)[A-Za-z0-9_]*\b\s*(?:=|:)\s*)"""
    r"""("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;#\r\n]+)""",
    re.IGNORECASE,
)
_DEFINE_SECRET_RE = re.compile(
    r"""(#\s*define\s+[A-Za-z0-9_]*(?:WIFI_PASS(?:WORD)?|API_?KEY|AUTH_TOKEN|SECRET|PASSWORD)[A-Za-z0-9_]*\s+)"""
    r"""("[^"\r\n]*"|'[^'\r\n]*'|[^\r\n]+)""",
    re.IGNORECASE,
)
_STANDALONE_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b", re.IGNORECASE), f"Bearer {REDACTED_SECRET}"),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b"), REDACTED_SECRET),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), REDACTED_SECRET),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[0-9A-Za-z]{20,}\b"), REDACTED_SECRET),
)


@dataclass(frozen=True)
class RedactionResult:
    text: str
    redacted_count: int
    warnings: tuple[str, ...]


def redact_sensitive_text(raw: str) -> RedactionResult:
    """Mask sensitive credentials while keeping line numbers and surrounding syntax intact."""
    if not isinstance(raw, str) or not raw:
        return RedactionResult(text="", redacted_count=0, warnings=())

    text = raw
    count = 0
    warnings: list[str] = []

    def _mask_pem(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        line_count = match.group(0).count("\n")
        return "\n".join([REDACTED_PEM] * (line_count + 1))

    new_text = _PEM_BLOCK_RE.sub(_mask_pem, text)
    if new_text != text:
        warnings.append("Redacted embedded PEM private key block.")
        text = new_text

    def _mask_assign(match: re.Match[str]) -> str:
        nonlocal count
        prefix, val = match.group(1), match.group(2)
        if REDACTED_SECRET in val or val in ('""', "''", "null", "None", "nullptr"):
            return match.group(0)
        count += 1
        if val.startswith('"') and val.endswith('"'):
            return f'{prefix}"{REDACTED_SECRET}"'
        if val.startswith("'") and val.endswith("'"):
            return f"{prefix}'{REDACTED_SECRET}'"
        return f"{prefix}{REDACTED_SECRET}"

    text = _SECRET_ASSIGN_RE.sub(_mask_assign, text)
    text = _DEFINE_SECRET_RE.sub(_mask_assign, text)

    for label, pattern, replacement in _STANDALONE_PATTERNS:
        new_text, hits = pattern.subn(replacement, text)
        if hits:
            count += hits
            warnings.append(f"Redacted {hits} {label} credential(s).")
            text = new_text

    if count > 0 and not warnings:
        warnings.append(f"Redacted {count} sensitive credential assignment(s).")

    return RedactionResult(text=text, redacted_count=count, warnings=tuple(warnings))


def redact_json_object(obj: Any) -> tuple[Any, int, list[str]]:
    """Recursively redact sensitive values in structured JSON by BOTH key name and value patterns."""
    redacted_count = 0
    warnings: list[str] = []

    def _walk(node: Any) -> Any:
        nonlocal redacted_count
        if isinstance(node, str):
            res = redact_sensitive_text(node)
            redacted_count += res.redacted_count
            warnings.extend(res.warnings)
            return res.text
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                key_str = str(k)
                if _SENSITIVE_KEY_RE.search(key_str) and v not in (None, "", REDACTED_SECRET):
                    redacted_count += 1
                    warnings.append(f"Redacted sensitive JSON field '{key_str}'.")
                    out[key_str] = REDACTED_SECRET
                else:
                    out[key_str] = _walk(v)
            return out
        return node

    return _walk(obj), redacted_count, warnings


def redact_json_text_or_object(raw: Any, *, strict_json: bool = False) -> tuple[Any, int, list[str]]:
    """Redact credentials in a JSON object OR JSON string (stripping UTF-8 BOM first; rejecting invalid JSON when strict)."""
    if isinstance(raw, str):
        normalized = raw.lstrip("\ufeff")
        stripped = normalized.strip()
        if strict_json or stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(normalized)
            except json.JSONDecodeError as exc:
                if strict_json:
                    raise ValueError("Invalid JSON netlist payload") from exc
                res = redact_sensitive_text(normalized)
                return res.text, res.redacted_count, list(res.warnings)
            if strict_json and not isinstance(parsed, dict):
                raise ValueError("JSON netlist payload must be a JSON object")
            cleaned_obj, count, warns = redact_json_object(parsed)
            return json.dumps(cleaned_obj, ensure_ascii=False), count, warns
        res = redact_sensitive_text(normalized)
        return res.text, res.redacted_count, list(res.warnings)
    return redact_json_object(raw)
