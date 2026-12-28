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
)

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
) -> list[dict[str, Any]]:
    """Score and return top-k datasheet excerpts with validated source_tier and integer page numbers."""
    q_low = query_text.lower()
    q_tokens = _tokenize(query_text)
    pool = list(CURATED_OFFICIAL_DATASHEETS) + _load_optional_index()
    scored: list[dict[str, Any]] = []

    for entry in pool:
        page = _safe_page_num(entry.get("page"))
        if page is None:
            continue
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
        if score > 0:
            scored.append(
                {
                    "doc_id": str(entry.get("doc_id", "DS-CUSTOM")),
                    "doc_name": str(entry["doc_name"]),
                    "page": page,
                    "source_tier": str(entry.get("source_tier", "project_source")),
                    "title": str(entry.get("title", entry["doc_name"])),
                    "excerpt": str(entry["excerpt"])[:450],
                    "score": score,
                }
            )

    scored.sort(key=lambda item: (item["score"], item["doc_id"]), reverse=True)
    return scored[:top_k]
