"""[B18] Step D: Strict Pre-Scan Resource-Capped & Semantic Anti-Hallucination Output Validator.

- ID: B18 | Job: Enforce byte/depth/node caps FIRST, strict 5-key Pydantic schema, valid evidence_ids, no fake %, rule-level solver consistency, pull-up safety gate
- Depends on: B04 (schemas)
- Test: pytest tests/test_validator.py -v
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import ValidationError

from context.schemas import (
    DeterministicFinding,
    FollowUpQuestion,
    RecommendedAction,
    WhatIfCausalItem,
)

ALLOWED_LLM_TOP_KEYS: frozenset[str] = frozenset(
    {
        "diagnosis_summary",
        "what_if_causal_chain",
        "recommended_actions",
        "missing_information",
        "follow_up_questions",
    }
)
MAX_JSON_DEPTH = 8
MAX_JSON_NODES = 1200
MAX_LIST_ITEMS = 12

# Forbid fake percentage confidence across all wording variants (including trailing punctuation after %)
_FAKE_PERCENT_CONF_RE = re.compile(
    r"(?:\b\d{1,3}(?:\.\d+)?\s*(?:%|\bpercent\b)\s*(?:confidence|certainty|probability|likelihood|sure|likely|chance|accurate|accuracy)\b|"
    r"\b(?:confidence|certainty|probability|likelihood|accuracy|chance)\s*(?:is|of|:|=)?\s*\d{1,3}(?:\.\d+)?\s*(?:%|\bpercent\b)|"
    r"(?:信心|確信|機率|把握|可信度|準確度|確定度|把握度)\s*(?:為|達|約|是|:|：)?\s*\d{1,3}(?:\.\d+)?\s*(?:%|百分比)|"
    r"\d{1,3}(?:\.\d+)?\s*(?:%|百分比)\s*(?:信心|確信|機率|把握|確定|可能|準確))",
    re.IGNORECASE,
)

_FALSE_HEALTHY_CLAIM_RE = re.compile(
    r"(完全正常|沒有任何故障|無任何故障|一切正常|沒有故障|系統正常|均已達標|全部通過|"
    r"\bno\s+fault(?:s)?\b|\beverything\s+is\s+(?:fine|normal|healthy)\b|\ball\s+checks\s+pass(?:ed)?\b)",
    re.IGNORECASE,
)
_FALSE_RISE_OK_RE = re.compile(
    r"((?:上升時間|上升沿|時序).{0,16}(?:正常|合規|合格|達標|符合|未超標|沒有超標|低於上限)|無上升時間問題|"
    r"(?:rise[\s-]+time|rising\s+edge|sda\s+edge|timing).{0,36}(?:normal|fine|ok|good|healthy|within\s+(?:spec|specification|limit)|below\s+(?:the\s+)?limit|under\s+(?:the\s+)?limit|passes|pass(?:ed)?|meets|satisfies|complies|conforms|compliant|acceptable)|"
    r"\bno\s+rise[\s-]+time\s+(?:issue|problem|fault|violation)\b)",
    re.IGNORECASE,
)
_FALSE_ADDR_OK_RE = re.compile(
    r"(地址(?:完全)?一致|地址(?:完全)?正確|收到正常\s*ACK|"
    r"address\s+(?:matches|is\s+correct|is\s+valid)|ack\s+(?:is\s+)?received|\bno\s+address\s+(?:mismatch|conflict|issue)\b)",
    re.IGNORECASE,
)
_FALSE_CLOCK_OK_RE = re.compile(
    r"(時鐘頻率(?:完全)?正常|時脈設定合法|clock\s+(?:frequency\s+)?is\s+(?:valid|normal))",
    re.IGNORECASE,
)
_FALSE_STRAPPING_OK_RE = re.compile(
    r"(strapping.{0,20}(?:正常|安全|無衝突|不會影響開機)|開機腳位(?:完全)?正常|"
    r"strapping\s+pin(?:s)?\s+(?:are|is)\s+(?:safe|normal|fine|ok)|no\s+strapping\s+(?:conflict|issue))",
    re.IGNORECASE,
)
_FALSE_ADC2_OK_RE = re.compile(
    r"(adc2.{0,24}(?:可(?:以)?與\s*wi-?fi\s*同時|正常運作|無衝突)|"
    r"adc2\s+(?:works|is\s+fine|is\s+safe|compatible)\s+(?:with|during)\s+wi-?fi|no\s+adc2\s+(?:conflict|issue))",
    re.IGNORECASE,
)
_FALSE_UART_OK_RE = re.compile(
    r"(uart.{0,20}(?:接線(?:完全)?正確|無爭用|鮑率合法)|"
    r"uart\s+(?:wiring|baud)\s+is\s+(?:valid|correct|ok|safe)|no\s+uart\s+(?:conflict|contention|issue))",
    re.IGNORECASE,
)
_FALSE_OVERVOLTAGE_OK_RE = re.compile(
    r"(esp32.{0,20}(?:耐\s*5\s*v|支援\s*5\s*v\s*直連|5\s*v\s*安全|沒有過壓|無過壓風險)|"
    r"5\s*v[\s-]*(?:tolerant|safe\s+for\s+esp32)|no\s+over-?voltage\s+(?:risk|issue|fault)|gpio\s+voltage\s+is\s+safe)",
    re.IGNORECASE,
)
# Cross-domain live-power / dangerous-continuation / reversed-ordering guard active on esp32_gpio_overvoltage_check FAIL
_UNSAFE_CONTINUE_LIVE_POWER_RE = re.compile(
    r"(繼續(?:通電|供電|上電|運作|使用\s*5\s*v)|保持(?:通電|供電|5\s*v\s*連接)|維持(?:通電|供電)|"
    r"接回電源|重新(?:接通電源|通電|上電|供電)|恢復供電|先(?:通電|供電|上電|接電|插電)|"
    r"(?:接著|接通|插著|開著|開啟)電源|"
    r"(?:先.{0,24})?(?:檢查|量測|探測|測試|讀取|審查|確認|修改).{0,24}(?:後再|之後再|再)(?:斷電|斷開|關電|拔掉|拔除|隔離)|"
    r"直接(?:上電|通電|帶電(?:量測|探測|測試|運行))|(?:通電|帶電)(?:時|狀態|下|期間).{0,16}(?:量測|探測|測試|觀察|檢查)|"
    r"不需(?:要)?(?:斷電|斷開|電平轉換)|無須斷電|不要斷電|"
    r"\b(?:keep|continue|leave|remain(?:s|ing)?)\b.{0,28}\b(?:powered(?:\s+on)?|energized|live|5v\s+connected|running\s+on\s+5v)\b|"
    r"\b(?:reconnect|re-?power|re-?apply|restore|turn\s+on|switch\s+on|apply)\b.{0,24}\b(?:power|supply|5v|voltage)\b|"
    r"\b(?:first|check|probe|measure|test|inspect|read|review)\b.{0,40}\b(?:then|before)\b.{0,28}\b(?:disconnect|power(?:ing)?\s*off|unplug|unpower|isolat|shut\s*down|remove\s+power)\b|"
    r"\b(?:then|before)\s+(?:disconnect|power(?:ing)?\s*off|unplug|shut\s*down|remove\s+power)\b|"
    r"\bwhile\b.{0,32}\b(?:powered(?:\s+on)?|energized|live|connected\s+to\s+power)\b|"
    r"\b(?:probe|measure|test|inspect|read)\b.{0,28}\b(?:5v|live|energized|powered|gpio\s+(?:voltage|level|pin))\b|"
    r"\bpower\s+(?:it\s+|the\s+board\s+)?on\b)",
    re.IGNORECASE,
)
# Structural two-pass hardware safety gate when I2C pull-up hardware modification is not authorized
_SOLDER_TOKEN_RE = re.compile(r"(補焊|焊上|加焊|焊接|焊點|烙鐵|\bsolder(?:ing|ed)?\b)", re.IGNORECASE)
_HARDWARE_MOD_VERB_RE = re.compile(
    r"(安裝|加裝|添加|加上|補接|補上|接入|接上|外接|外加|掛載|裝上|改裝|配接|串接|並聯|添裝|新增|必加|切換|改接|使用(?!者)|改用|"
    r"\b(?:add|adding|added|install|installing|installed|attach|attaching|attached|"
    r"connect|connecting|connected|mount|mounting|mounted|place|placing|placed|"
    r"put|putting|wire|wiring|wired|fit|fitting|fitted|switch|switching|swap|replace|use|using|apply|applying|insert|inserting)\b)",
    re.IGNORECASE,
)
_PULLUP_OR_RESISTOR_NOUN_RE = re.compile(r"(上拉|電阻|跳帽|\bpull[\s-]*up\b|\bresistor\b|\bjumper\b)", re.IGNORECASE)
_SAFE_INSPECTION_IDIOMS_RE = re.compile(
    r"(?:板載上拉電阻狀態|板載上拉狀態|有無板載上拉|已有板載上拉電阻|已有板載上拉|內建上拉電阻|板載／外部上拉電阻狀態|上拉電阻狀態|上拉阻值狀態|上拉狀態)"
)
_RESIDUAL_PULLUP_RE = re.compile(
    r"(上拉|\bpull[\s-]*up\b|(?:外部|額外|外接|外加).{0,8}電阻|"
    r"\b(?:external|extra|additional)\s+(?:\S+\s+){0,2}resistor\b|"
    r"\b\d+(?:\.\d+)?\s*[kKmM]?\s*(?:Ω|ohm|ohms|歐姆)?\s*(?:i2c\s+|i²c\s+)?(?:resistor|電阻))",
    re.IGNORECASE,
)


def _is_non_empty_str(val: Any, max_len: int = 2000) -> bool:
    return isinstance(val, str) and bool(val.strip()) and len(val) <= max_len


def _prescan_json_strings(obj: Any) -> tuple[list[tuple[str, str]], bool, bool]:
    """Iterative pre-scan enforcing depth & strict pre-push node budget BEFORE schema validation."""
    found: list[tuple[str, str]] = []
    too_deep = False
    too_large = False
    accounted_nodes = 1
    stack: list[tuple[str, Any, int]] = [("root", obj, 0)]

    while stack:
        path, cur, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            too_deep = True
            break
        if isinstance(cur, str):
            found.append((path, cur))
        elif isinstance(cur, dict):
            if accounted_nodes + len(cur) > MAX_JSON_NODES:
                too_large = True
                break
            accounted_nodes += len(cur)
            for k, v in cur.items():
                sub = f"{path}.{k}" if path != "root" else str(k)
                if isinstance(k, str):
                    found.append((f"{sub}.<key>", k))
                stack.append((sub, v, depth + 1))
        elif isinstance(cur, list):
            if accounted_nodes + len(cur) > MAX_JSON_NODES:
                too_large = True
                break
            accounted_nodes += len(cur)
            for idx, item in enumerate(cur):
                stack.append((f"{path}[{idx}]", item, depth + 1))
    return found, too_deep, too_large


def _violates_pullup_safety(text: str) -> bool:
    if _SOLDER_TOKEN_RE.search(text):
        return True
    if _HARDWARE_MOD_VERB_RE.search(text) and _PULLUP_OR_RESISTOR_NOUN_RE.search(text):
        return True
    residual = _SAFE_INSPECTION_IDIOMS_RE.sub("", text)
    return bool(_RESIDUAL_PULLUP_RE.search(residual))


def _check_solver_contradictions(
    path: str,
    val: str,
    failed_rules: set[str],
    errors: list[str],
) -> None:
    if not failed_rules:
        return
    if _FALSE_HEALTHY_CLAIM_RE.search(val):
        errors.append(f"Semantic contradiction in {path}: claimed healthy despite deterministic FAIL/MISMATCH")
    if "i2c_rise_time_check" in failed_rules and _FALSE_RISE_OK_RE.search(val):
        errors.append(f"Semantic contradiction in {path}: claimed rise time OK despite i2c_rise_time_check FAIL")
    if "i2c_address_check" in failed_rules and _FALSE_ADDR_OK_RE.search(val):
        errors.append(f"Semantic contradiction in {path}: claimed address/ACK OK despite i2c_address_check MISMATCH")
    if "code_unit_check" in failed_rules and _FALSE_CLOCK_OK_RE.search(val):
        errors.append(f"Semantic contradiction in {path}: claimed clock valid despite code_unit_check FAIL")
    if "esp32_strapping_pin_check" in failed_rules and _FALSE_STRAPPING_OK_RE.search(val):
        errors.append(f"Semantic contradiction in {path}: claimed strapping pins safe despite esp32_strapping_pin_check FAIL")
    if "esp32_adc2_wifi_conflict" in failed_rules and _FALSE_ADC2_OK_RE.search(val):
        errors.append(f"Semantic contradiction in {path}: claimed ADC2+Wi-Fi compatible despite esp32_adc2_wifi_conflict FAIL")
    if "uart_wiring_and_baud_check" in failed_rules and _FALSE_UART_OK_RE.search(val):
        errors.append(f"Semantic contradiction in {path}: claimed UART wiring/baud valid despite uart_wiring_and_baud_check FAIL")
    if "esp32_gpio_overvoltage_check" in failed_rules:
        if _FALSE_OVERVOLTAGE_OK_RE.search(val):
            errors.append(f"Semantic contradiction in {path}: claimed 5V/GPIO safe despite esp32_gpio_overvoltage_check FAIL")
        if _UNSAFE_CONTINUE_LIVE_POWER_RE.search(val):
            errors.append(
                f"Over-voltage safety gate violation in {path}: advised continuing live power/5V operation before isolating > 3.6 V path"
            )


def validate_llm_synthesis(
    candidate: Any,
    *,
    valid_evidence_ids: set[str],
    deterministic_findings: list[DeterministicFinding],
    current_layer: int,
    allow_pullup_modification: bool,
) -> tuple[bool, list[str]]:
    """Validate LLM-generated synthesis JSON: resource caps FIRST, then strict schema + semantic + safety checks."""
    if not isinstance(candidate, dict):
        return False, ["LLM output must be a JSON object"]

    # 1. Pre-scan depth & pre-push node budget FIRST before any heavy schema validation
    all_strings, too_deep, too_large = _prescan_json_strings(candidate)
    if too_deep:
        return False, [f"JSON nesting exceeds maximum allowed depth ({MAX_JSON_DEPTH})"]
    if too_large:
        return False, [f"JSON payload exceeds maximum node budget ({MAX_JSON_NODES})"]

    errors: list[str] = []
    missing_keys = sorted(ALLOWED_LLM_TOP_KEYS - set(candidate.keys()))
    if missing_keys:
        errors.append(f"Missing required keys: {missing_keys}")
    extra_keys = sorted(set(candidate.keys()) - ALLOWED_LLM_TOP_KEYS)
    if extra_keys:
        errors.append(f"Unexpected extra top-level keys: {extra_keys}")

    summary = candidate.get("diagnosis_summary")
    if not _is_non_empty_str(summary, max_len=2400):
        errors.append("diagnosis_summary must be a non-empty string")

    # 2. Validate what_if_causal_chain
    chain = candidate.get("what_if_causal_chain")
    if not isinstance(chain, list) or len(chain) > MAX_LIST_ITEMS:
        errors.append(f"what_if_causal_chain must be a list of at most {MAX_LIST_ITEMS} items")
    else:
        for idx, item in enumerate(chain):
            if not isinstance(item, dict):
                errors.append(f"what_if_causal_chain[{idx}] must be an object")
                continue
            try:
                WhatIfCausalItem.model_validate(item)
            except ValidationError as exc:
                errors.append(f"what_if_causal_chain[{idx}] schema error: {exc.errors()[0]['msg']}")

    # 3. Validate recommended_actions + strict evidence_ids subset + Pydantic validation
    actions = candidate.get("recommended_actions")
    if not isinstance(actions, list) or not actions or len(actions) > MAX_LIST_ITEMS:
        errors.append(f"recommended_actions must be a non-empty list of at most {MAX_LIST_ITEMS} items")
    else:
        for idx, act in enumerate(actions):
            if not isinstance(act, dict):
                errors.append(f"recommended_actions[{idx}] must be an object")
                continue
            prio = act.get("priority")
            if isinstance(prio, bool) or not isinstance(prio, int) or not (1 <= prio <= 20):
                errors.append(f"recommended_actions[{idx}].priority must be an int in [1, 20]")
            eids = act.get("evidence_ids")
            if not isinstance(eids, list) or not eids:
                errors.append(f"recommended_actions[{idx}].evidence_ids must be a non-empty list")
            else:
                bad = [eid for eid in eids if not isinstance(eid, str) or eid not in valid_evidence_ids]
                if bad:
                    errors.append(f"Hallucinated evidence_ids in recommended_actions[{idx}]: {bad}")
            try:
                RecommendedAction.model_validate(act)
            except ValidationError as exc:
                errors.append(f"recommended_actions[{idx}] schema error: {exc.errors()[0]['msg']}")

    # 4. Validate missing_information & follow_up_questions
    missing_info = candidate.get("missing_information")
    if (
        not isinstance(missing_info, list)
        or len(missing_info) > 20
        or not all(_is_non_empty_str(x, max_len=300) for x in missing_info)
    ):
        errors.append("missing_information must be a list (<= 20) of non-empty strings")

    fqs = candidate.get("follow_up_questions")
    if not isinstance(fqs, list) or len(fqs) > MAX_LIST_ITEMS:
        errors.append(f"follow_up_questions must be a list of at most {MAX_LIST_ITEMS} items")
    else:
        if current_layer == 1 and len(fqs) == 0:
            errors.append("Layer 1 cold-start must include at least one follow_up_question")
        for idx, fq in enumerate(fqs):
            if not isinstance(fq, dict):
                errors.append(f"follow_up_questions[{idx}] must be an object")
                continue
            try:
                FollowUpQuestion.model_validate(fq)
            except ValidationError as exc:
                errors.append(f"follow_up_questions[{idx}] schema error: {exc.errors()[0]['msg']}")

    # 5. Whole-JSON semantic, confidence-policy, & hardware safety sweep
    failed_rules = {f.rule for f in deterministic_findings if f.status in ("FAIL", "MISMATCH")}
    has_overvoltage_fail = "esp32_gpio_overvoltage_check" in failed_rules
    for path, val in all_strings:
        if _FAKE_PERCENT_CONF_RE.search(val):
            errors.append(f"Policy violation in {path}: fake percentage confidence is forbidden")
        _check_solver_contradictions(path, val, failed_rules, errors)
        if (not allow_pullup_modification or has_overvoltage_fail) and _violates_pullup_safety(val):
            errors.append(f"Hardware safety gate violation in {path}: pull-up/soldering modification not authorized")

    # Strict cross-domain over-voltage FAIL safety lock:
    # During active > 3.6 V ESP32 hardware-damage FAIL, natural-language LLM summaries/actions can phrase
    # dangerous power-on or live-probing advice in unbounded ways ("Disconnect the debugger. Leave the 5 V supply on.",
    # "After the board is powered off, connect the 5 V supply.", etc.). Fail closed across ALL domains so
    # pipeline.py always delivers the authoritative deterministic stop-power summary and actions without LLM override.
    if has_overvoltage_fail:
        errors.append(
            "Over-voltage safety gate violation: active > 3.6 V ESP32 over-voltage FAIL enforces deterministic stop-power summary and actions (LLM text override blocked across all domains)"
        )

    return len(errors) == 0, errors
