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
REDACTED_PATH = "[REDACTED_PATH]"
_ABS_PATH_ROOT_RE = re.compile(
    r"""(?:(?<![A-Za-z0-9])[A-Za-z]:[\\/]|\\\\[^\s"'`<>|;,()\[\]{}/\\]+[\\/]|(?<![A-Za-z0-9/])/(?:Users|home|root|opt|var|etc|tmp|mnt|srv|usr|Volumes|private|proc|sys)/)"""
)
_FULL_ABS_PATH_PREFIX_RE = re.compile(
    r"""\A(?:[A-Za-z]:[\\/]|\\\\[^\s"'`<>|;,()\[\]{}/\\]+[\\/]|/(?:Users|home|root|opt|var|etc|tmp|mnt|srv|usr|Volumes|private|proc|sys)/)"""
)
_PATH_OPEN_TO_CLOSE: dict[str, str] = {
    "(": ")",
    "[": "]",
    "{": "}",
    "\uFF08": "\uFF09",  # （ ）
    "\uFF3B": "\uFF3D",  # ［ ］
    "\uFF5B": "\uFF5D",  # ｛ ｝
    "\u3010": "\u3011",  # 【 】
    "\u3014": "\u3015",  # 〔 〕
    "\u300C": "\u300D",  # 「 」
    "\u300E": "\u300F",  # 『 』
    "\u300A": "\u300B",  # 《 》
    "\u3008": "\u3009",  # 〈 〉
}
_PATH_CLOSERS = frozenset(_PATH_OPEN_TO_CLOSE.values())
# Unconditional hard stops ALWAYS terminate an embedded path (even inside brackets) because they cannot span a path token.
_PATH_UNCONDITIONAL_STOPS = frozenset("\r\n\"'`<>|")
# Outer prose separators terminate an embedded path ONLY at bracket depth 0, preserving folder names like `Team（Board，2026）`!
_PATH_OUTER_STOPS = frozenset(
    ";,"
    "\u3001\u3002\uFF0C\uFF1B\uFF1A\uFF01\uFF1F\uFF02\uFF07\uFF5C"
    "\u201C\u201D\u2018\u2019"
)
_REDACTED_TAG_STRIP_RE = re.compile(r"\[REDACTED_(?:SECRET|PATH)(?:_[0-9a-f]{8})?\]")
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
    ("openai_key", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_-]{16,}\b"), REDACTED_SECRET),
    ("google_key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}\b"), REDACTED_SECRET),
    ("github_pat", re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs)_[0-9A-Za-z]{20,}\b"), REDACTED_SECRET),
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


def _redact_embedded_abs_paths(text: str) -> tuple[str, int]:
    """Scan and mask embedded POSIX/Windows/UNC paths in O(n), tracking balanced ASCII & full-width pairs cleanly.

    Preserves balanced directory punctuation (e.g. `Program Files (x86)`, `Team [2026]`, `Team （2026）`,
    `Team 【2026】`, `/opt/[REDACTED_SECRET]/tail`) while stopping cleanly BEFORE unmatched outer closers
    (`)`, `]`, `）`, `】`, `}`, etc.) or prose separators so surrounding text stays intact!
    """
    out: list[str] = []
    pos = 0
    n = len(text)
    hits = 0
    while pos < n:
        m = _ABS_PATH_ROOT_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        start = m.start()
        out.append(text[pos:start])
        i = m.end()
        close_stack: list[str] = []
        while i < n:
            ch = text[i]
            if ch in _PATH_UNCONDITIONAL_STOPS:
                break
            if not close_stack and ch in _PATH_OUTER_STOPS:
                break
            expected_close = _PATH_OPEN_TO_CLOSE.get(ch)
            if expected_close is not None:
                close_stack.append(expected_close)
            elif ch in _PATH_CLOSERS:
                if not close_stack or close_stack[-1] != ch:
                    break
                close_stack.pop()
            i += 1
        # Keep any trailing spaces outside the redacted path span
        end = i
        while end > m.end() and text[end - 1] in (" ", "\t", "\u3000"):
            end -= 1
        out.append(REDACTED_PATH)
        hits += 1
        pos = end
    return "".join(out), hits


def redact_local_paths_and_secrets(raw: str) -> RedactionResult:
    """Mask embedded secrets AND local filesystem absolute paths (including spaces, parens, and brackets)."""
    if not isinstance(raw, str) or not raw:
        return RedactionResult(text="", redacted_count=0, warnings=())
    sec = redact_sensitive_text(raw)
    text = sec.text
    count = sec.redacted_count
    warnings = list(sec.warnings)
    stripped = text.strip()
    if stripped and "\n" not in stripped and "\r" not in stripped and _FULL_ABS_PATH_PREFIX_RE.match(stripped):
        # Single-line field whose value IS an absolute filesystem path (may contain spaces, parens, or brackets)
        return RedactionResult(
            text=REDACTED_PATH,
            redacted_count=count + 1,
            warnings=tuple(warnings + ["Redacted 1 local filesystem path(s)."]),
        )
    new_text, path_hits = _redact_embedded_abs_paths(text)
    if path_hits:
        count += path_hits
        warnings.append(f"Redacted {path_hits} local filesystem path(s).")
        text = new_text
    return RedactionResult(text=text, redacted_count=count, warnings=tuple(warnings))


def sanitize_identifier_for_storage(raw: str) -> tuple[str, int, list[str]]:
    """Redact secrets/local paths inside identifiers (e.g. net names/refs) with collision-safe deterministic tags."""
    if not isinstance(raw, str) or not raw:
        return "", 0, []
    import hashlib

    res = redact_local_paths_and_secrets(raw)
    if res.redacted_count == 0:
        return raw, 0, []
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
    safe = res.text.replace(REDACTED_SECRET, f"[REDACTED_SECRET_{digest}]").replace(
        REDACTED_PATH, f"[REDACTED_PATH_{digest}]"
    )
    return safe, res.redacted_count, list(res.warnings)


def sanitize_upload_filename(raw_name: str, *, fallback: str = "upload.dat") -> str:
    """Redact local paths & secrets from uploaded filenames while keeping extension & collision-free identity within 240 chars."""
    import hashlib

    cleaned = (raw_name or "").strip()
    if not cleaned:
        return fallback
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:8]

    def _split_safe_ext(name: str) -> tuple[str, str]:
        dot_idx = name.rfind(".")
        if 0 < dot_idx < len(name) - 1 and re.fullmatch(r"\.[A-Za-z0-9_]{1,16}", name[dot_idx:]):
            return name[:dot_idx], name[dot_idx:]
        return name, ""

    if _FULL_ABS_PATH_PREFIX_RE.match(cleaned) or _ABS_PATH_ROOT_RE.search(cleaned):
        parts = re.split(r"[\\/]+", cleaned)
        base = parts[-1] if parts and parts[-1] else fallback
        base_stem, base_ext = _split_safe_ext(base)
        stem_res = redact_local_paths_and_secrets(base_stem)
        base_clean_stem = (
            stem_res.text.replace(REDACTED_SECRET, f"[REDACTED_SECRET_{digest}]").replace(
                REDACTED_PATH, f"[REDACTED_PATH_{digest}]"
            )
            if stem_res.redacted_count
            else base_stem
        )
        prefix = f"[REDACTED_PATH_{digest}]/"
        if len(prefix) + len(base_clean_stem) + len(base_ext) > 240:
            budget = max(1, 240 - len(prefix) - len(base_ext))
            base_clean_stem = base_clean_stem[:budget]
        return f"{prefix}{base_clean_stem}{base_ext}" or fallback

    stem, ext = _split_safe_ext(cleaned)
    stem_res = redact_local_paths_and_secrets(stem)
    safe_stem = (
        stem_res.text.replace(REDACTED_SECRET, f"[REDACTED_SECRET_{digest}]").replace(
            REDACTED_PATH, f"[REDACTED_PATH_{digest}]"
        )
        if stem_res.redacted_count
        else stem
    )
    candidate = f"{safe_stem}{ext}"
    if len(candidate) > 240:
        # Preserve BOTH deterministic full-name hash AND original extension so distinct >240-char files NEVER collide or lose `.net`/`.csv`!
        suffix = f"_{digest}{ext}"
        budget = max(1, 240 - len(suffix))
        candidate = f"{safe_stem[:budget]}{suffix}"
    return candidate or fallback


def _redact_embedded_secret_key(key_str: str) -> tuple[str, int, list[str]]:
    """Redact dict keys ONLY when the key itself embeds an actual credential value or local path."""
    res = redact_local_paths_and_secrets(key_str)
    if res.redacted_count == 0:
        return key_str, 0, []
    import hashlib

    digest = hashlib.sha256(key_str.encode("utf-8")).hexdigest()[:8]
    safe = res.text.replace(REDACTED_SECRET, f"[REDACTED_SECRET_{digest}]").replace(
        REDACTED_PATH, f"[REDACTED_PATH_{digest}]"
    )
    return safe, res.redacted_count, list(res.warnings)


def redact_json_object(obj: Any) -> tuple[Any, int, list[str]]:
    """Recursively redact sensitive values in structured JSON while preserving root netlist `nets` pin lists intact."""
    redacted_count = 0
    warnings: list[str] = []

    def _walk(node: Any, *, depth: int = 0, in_nets_map: bool = False) -> Any:
        nonlocal redacted_count
        if isinstance(node, str):
            res = redact_sensitive_text(node)
            redacted_count += res.redacted_count
            warnings.extend(res.warnings)
            return res.text
        if isinstance(node, list):
            return [_walk(item, depth=depth + 1, in_nets_map=False) for item in node]
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            is_root_netlist = depth == 0 and (
                isinstance(node.get("components"), list) or node.get("source_format") == "kicad_net"
            )
            for k, v in node.items():
                key_str = str(k)
                safe_key, k_cnt, k_warns = _redact_embedded_secret_key(key_str)
                if k_cnt:
                    redacted_count += k_cnt
                    warnings.extend(k_warns)
                # Strictly scope pin-list preservation to the ROOT netlist `nets` map (never nested `metadata.nets.api_tokens`!)
                if in_nets_map and isinstance(v, list) and all(isinstance(p, str) for p in v):
                    out[safe_key] = _walk(v, depth=depth + 1, in_nets_map=False)
                    continue
                key_for_field_check = _REDACTED_TAG_STRIP_RE.sub("", safe_key)
                if _SENSITIVE_KEY_RE.search(key_for_field_check) and v not in (None, "", REDACTED_SECRET):
                    redacted_count += 1
                    warnings.append(f"Redacted sensitive JSON field '{safe_key}'.")
                    out[safe_key] = REDACTED_SECRET
                else:
                    out[safe_key] = _walk(
                        v,
                        depth=depth + 1,
                        in_nets_map=(is_root_netlist and key_str == "nets" and isinstance(v, dict)),
                    )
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
