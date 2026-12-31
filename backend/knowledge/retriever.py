"""[B15] Step B: Lightweight Official Datasheet RAG Retriever (with validated source_tier & page numbers).

- ID: B15 | Job: Retrieve ranked official datasheet excerpts (BME280, UM10204, ESP32, SN65HVD230, IRF540N, AO3400A) + safe optional index.json
- Depends on: none (pure stdlib; merges validated knowledge/index.json built by knowledge/build_index.py when present)
- Test: pytest tests/test_i2c_pipeline.py -v
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

_TOKEN_RE = re.compile(r"[a-z0-9_.-]{2,}|[\u4e00-\u9fff]{2,}")
_ALLOWED_INDEX_TIERS: frozenset[str] = frozenset(
    {"official_datasheet", "lab_measurement", "project_source", "user_report"}
)

CURATED_OFFICIAL_DATASHEETS: tuple[dict[str, Any], ...] = (
    {
        "doc_id": "DS-BME280-P32",
        "doc_name": "BME280_datasheet.pdf",
        "page": 32,
        "source_tier": "official_datasheet",
        "domain": "i2c",
        "keywords": ("bme280", "bmp280", "0x76", "0x77", "sdo", "0x60", "chip_id", "i2c"),
        "title": "Bosch BME280 — I2C Address & Chip ID Register",
        "excerpt": "7-bit I2C address is 0x76 when SDO is connected to GND, and 0x77 when SDO is connected to VDDIO. Register 0xD0 returns fixed Chip ID 0x60. VDD/VDDIO max 3.6 V.",
    },
    {
        "doc_id": "DS-UM10204-P48",
        "doc_name": "UM10204_I2C_spec.pdf",
        "page": 48,
        "source_tier": "official_datasheet",
        "domain": "i2c",
        "keywords": ("i2c", "um10204", "sda", "scl", "rise", "100k", "400k", "pullup", "上拉", "上升"),
        "title": "NXP UM10204 Table 10 & §7.1 — I2C Rise Time & Pull-Up Limits",
        "excerpt": "Standard Mode (100 kHz) max rise time t_r <= 1000 ns; Fast Mode (400 kHz) max t_r <= 300 ns (0.3-0.7 VDD). t_r = ln(0.7/0.3) * R_p * C_b ≈ 0.8473 * R_p * C_b; max sink current I_OL <= 3 mA.",
    },
    {
        "doc_id": "DS-ESP32-P10",
        "doc_name": "ESP32-WROOM-32_datasheet.pdf",
        "page": 10,
        "source_tier": "official_datasheet",
        "domain": "generic",
        "keywords": ("esp32", "gpio34", "gpio35", "gpio36", "gpio39", "input-only", "pinmap", "gpio21", "gpio22", "pullup"),
        "title": "Espressif ESP32-WROOM-32 — GPIO Matrix & Input-Only Pins",
        "excerpt": "GPIO34, GPIO35, GPIO36, and GPIO39 are strictly Input-Only (no output driver, no internal pull-up/pull-down). Internal weak pull-up on bidirectional GPIOs is ~45 kOhm. GPIO max voltage is 3.6 V (not 5V-tolerant).",
    },
    {
        "doc_id": "DS-SN65HVD230-P18",
        "doc_name": "SN65HVD230_datasheet.pdf",
        "page": 18,
        "source_tier": "official_datasheet",
        "domain": "can",
        "keywords": ("can", "canh", "canl", "twai", "sn65hvd230", "120", "60", "bus-off", "終端"),
        "title": "TI SN65HVD230 — ISO 11898 CAN Bus 120 Ohm Dual-End Termination",
        "excerpt": "3.3V CAN transceiver. ISO 11898 requires 120 Ohm termination resistors at both physical ends of the twisted-pair bus (60 Ohm equivalent resistance measured power-off between CANH and CANL).",
    },
    {
        "doc_id": "DS-IRF540N-P2",
        "doc_name": "IRF540N_datasheet.pdf",
        "page": 2,
        "source_tier": "official_datasheet",
        "domain": "mosfet",
        "keywords": ("irf540n", "irf540", "mosfet", "vgs", "rds", "發熱", "半導通"),
        "title": "Infineon IRF540N — V_GS Gate Drive & R_DS(on) Test Conditions",
        "excerpt": "Static R_DS(on) = 44 mOhm is guaranteed ONLY at V_GS = 10 V. Gate threshold V_GS(th) = 2.0-4.0 V is measured at I_D = 250 uA and does NOT indicate full turn-on at 3.3 V.",
    },
    {
        "doc_id": "DS-AO3400A-P1",
        "doc_name": "AO3400A_datasheet.pdf",
        "page": 1,
        "source_tier": "official_datasheet",
        "domain": "mosfet",
        "keywords": ("ao3400a", "ao3400", "mosfet", "logic", "3.3v", "vgs"),
        "title": "Alpha & Omega AO3400A — Logic-Level NMOS (3.3V Compatible)",
        "excerpt": "Logic-level N-channel MOSFET guaranteeing R_DS(on) < 40 mOhm at V_GS = 2.5 V and < 28 mOhm at V_GS = 4.5 V; suitable for direct 3.3 V MCU GPIO drive.",
    },
    {
        "doc_id": "DS-ESP32-STRAPPING",
        "doc_name": "ESP32_Series_Datasheet_v5.3.pdf",
        "page": 22,
        "citation_location": "ESP32_Series_Datasheet_v5.3.pdf §3 Table 3-1 p.22",
        "source_tier": "official_datasheet",
        "domain": "generic",
        "keywords": ("esp32", "strapping", "gpio0", "gpio2", "gpio5", "gpio12", "gpio15", "mtdi", "vdd_sdio", "efuse", "boot"),
        "title": "Espressif ESP32 Series Datasheet v5.3 §3 Table 3-1 (p.22) — Strapping Pins (GPIO0/2/5/12/15)",
        "excerpt": "Classic ESP32 has 5 strapping pins: GPIO0, GPIO2, GPIO5, GPIO12 (MTDI), and GPIO15 (MTDO) (Datasheet v5.3 §3 Table 3-1 p.22). GPIO0 low at reset enters Download Boot; GPIO12 high selects 1.8 V VDD_SDIO unless overridden by eFuse.",
    },
    {
        "doc_id": "DS-ESP32-ADC2-WIFI",
        "doc_name": "https://docs.espressif.com/projects/esp-idf/en/v4.4/esp32/api-reference/peripherals/adc.html#adc-limitations",
        "page": 1,
        "citation_location": "https://docs.espressif.com/projects/esp-idf/en/v4.4/esp32/api-reference/peripherals/adc.html#adc-limitations",
        "source_tier": "official_datasheet",
        "domain": "generic",
        "keywords": ("esp32", "adc2", "adc1", "wifi", "analogread", "adc2_get_raw", "gpio32", "gpio39"),
        "title": "Espressif ESP-IDF v4.4 ESP32 ADC API — ADC Limitations (ADC2 Shared with Wi-Fi)",
        "excerpt": "Per https://docs.espressif.com/projects/esp-idf/en/v4.4/esp32/api-reference/peripherals/adc.html#adc-limitations, on classic ESP32 the Wi-Fi driver uses ADC2; once Wi-Fi radio is active (WiFi.begin / esp_wifi_start), application ADC2 reads fail—migrate analog sensors to ADC1 (GPIO32-GPIO39).",
    },
    {
        "doc_id": "DS-ESP32-ABS-MAX",
        "doc_name": "ESP32_Series_Datasheet_v5.3.pdf",
        "page": 52,
        "citation_location": "ESP32_Series_Datasheet_v5.3.pdf §5.1 Table 5-1 p.51 & §5.3 Table 5-3 p.52",
        "source_tier": "official_datasheet",
        "domain": "generic",
        "keywords": ("esp32", "overvoltage", "3.6v", "5v", "abs", "max", "level_shifter", "divider", "gpio", "過壓"),
        "title": "Espressif ESP32 Series Datasheet v5.3 §5.1 (p.51) & §5.3 Table 5-3 (p.52) — Max 3.6 V / VDD + 0.3 V",
        "excerpt": "Classic ESP32 pins are NOT 5 V tolerant: power-domain absolute max is 3.6 V (§5.1 Table 5-1 p.51) and GPIO high-level input V_IH max is VDD + 0.3 V (§5.3 Table 5-3 p.52). Isolate > 3.6 V paths via an LV-side level shifter or verified divider <= 3.6 V.",
    },
    {
        "doc_id": "DS-UART-WIRING",
        "doc_name": "https://docs.espressif.com/projects/esp-idf/en/v5.3/esp32/api-reference/peripherals/uart.html",
        "page": 1,
        "citation_location": "https://docs.espressif.com/projects/esp-idf/en/v5.3/esp32/api-reference/peripherals/uart.html",
        "source_tier": "official_datasheet",
        "domain": "generic",
        "keywords": ("uart", "serial", "tx", "rx", "baud", "gnd", "crossover", "contention", "鮑率", "共地"),
        "title": "Espressif ESP-IDF v5.3 ESP32 UART API — TX/RX Crossover, Common GND & Baud",
        "excerpt": "Per https://docs.espressif.com/projects/esp-idf/en/v5.3/esp32/api-reference/peripherals/uart.html, asynchronous UART requires TX-to-RX crossover wiring, a shared GND reference (unless galvanically isolated), and matching baud rates; two active push-pull TX outputs contend.",
    },
)

# Single-source-of-truth official citation table shared by BOTH RAG retriever and deterministic EvidenceLedger!
OFFICIAL_CITATIONS_BY_DOC_ID: dict[str, dict[str, Any]] = {
    entry["doc_id"]: {
        "location": str(entry.get("citation_location") or f"{entry['doc_name']} p.{entry['page']}"),
        "title": entry["title"],
        "doc_name": entry["doc_name"],
        "page": entry["page"],
    }
    for entry in CURATED_OFFICIAL_DATASHEETS
}

# Deterministic rule-to-official-RAG priority mapping ensuring mixed-domain (e.g. I2C + beginner) cases ALWAYS hit!
RULE_TO_RAG_DOC_IDS: dict[str, tuple[str, ...]] = {
    "esp32_strapping_pin_check": ("DS-ESP32-STRAPPING",),
    "esp32_adc2_wifi_conflict": ("DS-ESP32-ADC2-WIFI",),
    "esp32_gpio_overvoltage_check": ("DS-ESP32-ABS-MAX",),
    "uart_wiring_and_baud_check": ("DS-UART-WIRING",),
}
_RULE_RAG_ORDER: tuple[str, ...] = tuple(RULE_TO_RAG_DOC_IDS.keys())

INDEX_FILE = Path(__file__).resolve().parent / "index.json"


def _tokenize(text: str) -> set[str]:
    low = text.lower()
    raw = set(_TOKEN_RE.findall(low))
    expanded = set(raw)
    for tok in raw:
        if len(tok) > 2 and any("\u4e00" <= ch <= "\u9fff" for ch in tok):
            for i in range(len(tok) - 1):
                expanded.add(tok[i : i + 2])
    return expanded


def _safe_page_num(raw: Any) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if 1 <= raw <= 10_000 else None
    if isinstance(raw, str) and raw.strip().isdigit():
        val = int(raw.strip())
        return val if 1 <= val <= 10_000 else None
    return None


def _load_optional_index() -> list[dict[str, Any]]:
    """Safely merge pre-indexed PDF pages from knowledge/index.json with strict per-row error isolation."""
    if not INDEX_FILE.is_file():
        return []
    try:
        data = json.loads(INDEX_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return []
    if not isinstance(data, list):
        return []

    valid: list[dict[str, Any]] = []
    for item in data:
        try:
            if not isinstance(item, dict):
                continue
            doc_name = item.get("doc_name")
            excerpt = item.get("excerpt")
            page = _safe_page_num(item.get("page"))
            if not isinstance(doc_name, str) or not doc_name.strip():
                continue
            if not isinstance(excerpt, str) or not excerpt.strip():
                continue
            if page is None:
                continue
            raw_tier = item.get("source_tier")
            tier = raw_tier if isinstance(raw_tier, str) and raw_tier in _ALLOWED_INDEX_TIERS else "project_source"
            kws = item.get("keywords")
            safe_kws = tuple(str(k) for k in kws[:30]) if isinstance(kws, list) else ()
            valid.append(
                {
                    "doc_id": str(item.get("doc_id") or f"IDX-{doc_name[:20]}-P{page}"),
                    "doc_name": doc_name.strip()[:120],
                    "page": page,
                    "source_tier": tier,
                    "domain": str(item.get("domain") or "generic"),
                    "keywords": safe_kws,
                    "title": str(item.get("title") or doc_name.strip())[:160],
                    "excerpt": excerpt.strip()[:450],
                }
            )
        except (ValueError, TypeError, KeyError):
            continue
    return valid


def retrieve_datasheet_chunks(
    *,
    domain: str,
    query_text: str,
    top_k: int = 4,
    triggered_rules: list[str] | set[str] | None = None,
) -> list[dict[str, Any]]:
    """Score and return top-k datasheet excerpts, deterministically pinning official entries for triggered rules."""
    q_low = query_text.lower()
    q_tokens = _tokenize(query_text)
    pool = list(CURATED_OFFICIAL_DATASHEETS) + _load_optional_index()

    ordered_rules: list[str]
    if isinstance(triggered_rules, set):
        ordered_rules = sorted(
            triggered_rules,
            key=lambda r: (_RULE_RAG_ORDER.index(r) if r in _RULE_RAG_ORDER else 999, r),
        )
    else:
        ordered_rules = list(triggered_rules or ())

    pinned_doc_ids: list[str] = []
    for rule_id in ordered_rules:
        for doc_id in RULE_TO_RAG_DOC_IDS.get(rule_id, ()):
            if doc_id not in pinned_doc_ids:
                pinned_doc_ids.append(doc_id)

    pinned_set = set(pinned_doc_ids)
    pinned_chunks_by_id: dict[str, dict[str, Any]] = {}
    scored: list[dict[str, Any]] = []

    for entry in pool:
        page = _safe_page_num(entry.get("page"))
        if page is None:
            continue
        doc_id = str(entry.get("doc_id", "DS-CUSTOM"))
        score = 0
        if entry.get("domain") == domain:
            score += 4
        if entry.get("source_tier") == "official_datasheet":
            score += 1
        for kw in entry.get("keywords", ()):
            if str(kw).lower() in q_low:
                score += 3
        hay = f"{entry.get('title', '')} {entry.get('excerpt', '')}"
        score += min(5, len(q_tokens & _tokenize(hay)))
        chunk = {
            "doc_id": doc_id,
            "doc_name": str(entry["doc_name"]),
            "page": page,
            "source_tier": str(entry.get("source_tier", "project_source")),
            "title": str(entry.get("title", entry["doc_name"])),
            "excerpt": str(entry["excerpt"])[:450],
            "score": score,
        }
        if doc_id in pinned_set and doc_id not in pinned_chunks_by_id:
            chunk["score"] = max(score, 100)
            pinned_chunks_by_id[doc_id] = chunk
        elif score > 0:
            scored.append(chunk)

    scored.sort(key=lambda item: (item["score"], item["doc_id"]), reverse=True)
    pinned_ordered = [pinned_chunks_by_id[did] for did in pinned_doc_ids if did in pinned_chunks_by_id]
    # Keep <= 6 chunks total (strictly inside llm_client's 8-chunk cap) while ensuring BOTH domain & pinned rules fit
    effective_limit = min(6, max(top_k, len(pinned_ordered) + 2)) if pinned_ordered else top_k
    combined = list(pinned_ordered)
    seen = {c["doc_id"] for c in combined}
    for item in scored:
        if len(combined) >= effective_limit:
            break
        if item["doc_id"] not in seen:
            seen.add(item["doc_id"])
            combined.append(item)
    return combined[:effective_limit]
