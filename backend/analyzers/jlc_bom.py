"""[B22] Deterministic JLCPCB / EasyEDA BOM CSV Parser & Netlist Conflict Checker.

- ID: B22 | Job: Parse standard JLCPCB/EasyEDA BOM CSV safely (bounded rows/cols/designators, no lossy decode),
  enrich informational component metadata (LCSC/footprint), and detect BOM-vs-netlist contradictions without EVER
  unlocking hardware pull-up authorization.
- Depends on: B04 (schemas), B07 (units)
- Test: pytest tests/test_pr2_extensions.py -v
"""

from __future__ import annotations

import csv
import io
import math
import re
from typing import Any

from analyzers.units import parse_capacitance_farad, parse_resistance_ohm
from context.schemas import HardwareFilePayload

MAX_BOM_FILES = 4
MAX_BOM_ROWS = 500
MAX_BOM_COLS = 32
MAX_BOM_DESIGNATORS = 1000
JSON_BOM_TRUNCATION_WARN_CHARS = 11_900

_DESIGNATOR_SPLIT_RE = re.compile(r"[\s,;]+")

_DESIGNATOR_HEADERS = frozenset(
    {"designator", "designators", "ref", "refs", "reference", "references", "part reference", "位號", "位号"}
)
_VALUE_HEADERS = frozenset(
    {
        "comment",
        "value",
        "part",
        "part value",
        "val",
        "component",
        "designation",
        "cmp name",
        "component name",
        "元件值",
        "值",
        "規格",
        "规格",
    }
)
_FOOTPRINT_HEADERS = frozenset(
    {"footprint", "package", "encapsulation", "case", "封裝", "封装"}
)
_LCSC_HEADERS = frozenset(
    {
        "lcsc",
        "lcsc part",
        "lcsc part #",
        "lcsc part number",
        "supplier part",
        "supplier part #",
        "jlcpcb part",
        "jlcpcb part #",
        "立創編號",
        "立创编号",
    }
)
_POPULATED_POS_HEADERS = frozenset(
    {"populated", "populate", "fitted", "mounted", "install", "installed", "assembly", "貼片", "贴片"}
)
_DNP_NEG_HEADERS = frozenset(
    {"dnp", "dni", "do not populate", "do not install", "not fitted", "nf", "unpopulated", "不貼片", "不贴片"}
)

_TRUE_TOKENS = frozenset({"yes", "y", "true", "1", "fitted", "populated", "mounted", "install", "installed", "on", "是"})
_FALSE_TOKENS = frozenset(
    {"no", "n", "false", "0", "dnp", "dni", "nf", "not fitted", "do not populate", "do not install", "unpopulated", "off", "否"}
)
_DNP_MARK_TOKENS = frozenset(
    {"yes", "y", "true", "1", "dnp", "dni", "nf", "x", "do not populate", "do not install", "not fitted", "unpopulated", "是"}
)
_NOT_DNP_TOKENS = frozenset({"no", "n", "false", "0", "fitted", "populated", "mounted", "install", "installed", "否"})


def _norm_header(cell: str) -> str:
    cleaned = cell.lstrip("\ufeff").strip().lower()
    cleaned = re.sub(r"[_-]+", " ", cleaned)
    return re.sub(r"\s+", " ", cleaned)


def _match_header_indices(header_row: list[str]) -> dict[str, int]:
    """Identify recognized JLCPCB/EasyEDA BOM column indices from the first CSV row."""
    indices: dict[str, int] = {}
    for idx, raw_cell in enumerate(header_row):
        h = _norm_header(raw_cell)
        if not h:
            continue
        if "designator" not in indices and h in _DESIGNATOR_HEADERS:
            indices["designator"] = idx
        elif "value" not in indices and h in _VALUE_HEADERS:
            indices["value"] = idx
        elif "footprint" not in indices and h in _FOOTPRINT_HEADERS:
            indices["footprint"] = idx
        elif "lcsc" not in indices and h in _LCSC_HEADERS:
            indices["lcsc"] = idx
        elif "populated_pos" not in indices and h in _POPULATED_POS_HEADERS:
            indices["populated_pos"] = idx
        elif "dnp_neg" not in indices and h in _DNP_NEG_HEADERS:
            indices["dnp_neg"] = idx
    return indices


def _has_unclosed_csv_quote(text: str, delimiter: str = ",") -> bool:
    """Detect unclosed double-quoted CSV fields strictly (Python csv.reader allows EOF-unclosed quotes)."""
    in_quote = False
    at_field_start = True
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote:
            if ch == '"':
                if i + 1 < n and text[i + 1] == '"':
                    i += 2
                    continue
                in_quote = False
                at_field_start = False
            i += 1
            continue
        if ch == '"' and at_field_start:
            in_quote = True
            at_field_start = False
        elif ch in (delimiter, "\n", "\r"):
            at_field_start = True
        else:
            at_field_start = False
        i += 1
    return in_quote


def _skip_leading_blank_csv_records(cleaned: str) -> tuple[int, bool, set[str]]:
    """Advance past leading valid all-blank CSV records (including multiline quoted whitespace rows like `" \\r\\n ",` and `"",""`).

    Returns (char_offset_of_first_substantive_or_malformed_record_or_len, exceeded_blank_limit, quoted_preamble_delims).
    Enforces strict RFC 4180 / `csv.reader(strict=True)` quote syntax on every skipped blank record and records the
    delimiter used by any skipped quoted blank record (even when the quote is in column 2+ like `;" "` or `,""`),
    so mismatched quoted preambles NEVER get silently accepted under the opposite header delimiter!
    """
    n = len(cleaned)
    pos = 0
    blank_records = 0
    quoted_preamble_delims: set[str] = set()
    while pos < n:
        rec_start = pos
        i = pos
        in_quote = False
        saw_quote = False
        at_field_start = True
        just_closed_quote = False
        has_substantive = False
        syntax_invalid = False
        rec_delim: str | None = None
        while i < n:
            ch = cleaned[i]
            if in_quote:
                if ch == '"':
                    if i + 1 < n and cleaned[i + 1] == '"':
                        has_substantive = True
                        i += 2
                        continue
                    in_quote = False
                    just_closed_quote = True
                    at_field_start = False
                elif not ch.isspace():
                    has_substantive = True
                i += 1
                continue
            if ch in ("\r", "\n"):
                if ch == "\r" and i + 1 < n and cleaned[i + 1] == "\n":
                    i += 2
                else:
                    i += 1
                break
            if just_closed_quote:
                # Under strict CSV syntax, ONLY the active field delimiter (`,` or `;`) or EOL may follow a closing `"`!
                if ch in (",", ";"):
                    if rec_delim is not None and rec_delim != ch:
                        syntax_invalid = True
                        break
                    rec_delim = ch
                    just_closed_quote = False
                    at_field_start = True
                    i += 1
                    continue
                syntax_invalid = True
                break
            if ch == '"' and at_field_start:
                in_quote = True
                saw_quote = True
                at_field_start = False
            elif ch in (",", ";"):
                if rec_delim is not None and rec_delim != ch:
                    syntax_invalid = True
                    break
                rec_delim = ch
                at_field_start = True
            elif not ch.isspace():
                has_substantive = True
                at_field_start = False
            else:
                # Leading unquoted space disqualifies a subsequent `"` from opening a quoted field (matches strict csv.reader!)
                at_field_start = False
            i += 1
        if in_quote or has_substantive or syntax_invalid:
            return rec_start, False, quoted_preamble_delims
        if saw_quote and rec_delim is not None:
            quoted_preamble_delims.add(rec_delim)
        blank_records += 1
        pos = i
        if blank_records >= MAX_BOM_ROWS:
            return pos, pos < n, quoted_preamble_delims
    return n, False, quoted_preamble_delims


def _locate_bom_header_and_delimiter(cleaned: str) -> tuple[str | None, int, bool, bool]:
    """Single source of truth locating the first substantive logical CSV BOM header record and its UNIQUE delimiter (',' or ';').

    Returns (delimiter_or_None, header_char_offset, is_ambiguous, exceeded_blank_limit).
    Checks header-record ambiguity across BOTH `,` and `;` BEFORE full-file unclosed-quote rejection so an ambiguous
    dual-delimiter header with a broken quote in the body NEVER silently falls back to the other delimiter!
    """
    header_offset, exceeded_blank_limit, quoted_preamble_delims = _skip_leading_blank_csv_records(cleaned)
    if exceeded_blank_limit or header_offset >= len(cleaned):
        return None, -1, False, exceeded_blank_limit

    body = cleaned[header_offset:]
    matched: list[str] = []
    for delim in (",", ";"):
        try:
            reader = csv.reader(io.StringIO(body, newline=""), delimiter=delim, strict=True)
            row = next(reader, None)
        except csv.Error:
            continue
        if row and len(row) <= MAX_BOM_COLS:
            cols = _match_header_indices(row)
            if "designator" in cols and "value" in cols:
                matched.append(delim)

    if len(matched) > 1:
        return None, header_offset, True, False
    if len(matched) == 1:
        unique_delim = matched[0]
        if _has_unclosed_csv_quote(cleaned, unique_delim):
            return None, header_offset, False, False
        # Reject any skipped quoted blank preamble whose delimiter contradicts the header's selected delimiter
        # (catches column-2+ quotes like `;" "` before `,` header or `,""` before `;` header while keeping unquoted `,,` + `;` valid!)
        if any(d != unique_delim for d in quoted_preamble_delims):
            return None, header_offset, False, False
        # Validate every skipped leading preamble record under the header's selected delimiter (strict RFC 4180 parity with `main`)!
        if header_offset > 0:
            try:
                for _pre_row in csv.reader(
                    io.StringIO(cleaned[:header_offset], newline=""),
                    delimiter=unique_delim,
                    strict=True,
                ):
                    pass
            except csv.Error:
                return None, header_offset, False, False
        return unique_delim, header_offset, False, False
    return None, header_offset, False, False


def looks_like_bom_csv(text: str) -> bool:
    """Return True iff the first substantive logical CSV record uniquely matches Designator + Value/Comment headers without unclosed quotes."""
    if not text or "\x00" in text or "\ufffd" in text:
        return False
    cleaned = text.lstrip("\ufeff")
    delim, header_offset, is_ambiguous, exceeded_blank_limit = _locate_bom_header_and_delimiter(cleaned)
    return (not is_ambiguous) and (not exceeded_blank_limit) and (delim is not None) and (header_offset >= 0)


def _parse_populated_columns(
    pos_raw: str | None,
    neg_raw: str | None,
) -> tuple[bool | None, bool]:
    """Resolve opposite-semantics Populated/Fitted vs DNP/Do-Not-Populate columns.

    Returns (populated_bool_or_None, has_internal_contradiction). Blank/unknown cells stay None.
    """
    pos_val: bool | None = None
    if pos_raw is not None and pos_raw.strip():
        tok = pos_raw.strip().lower()
        if tok in _TRUE_TOKENS:
            pos_val = True
        elif tok in _FALSE_TOKENS:
            pos_val = False

    neg_val: bool | None = None
    if neg_raw is not None and neg_raw.strip():
        tok = neg_raw.strip().lower()
        if tok in _DNP_MARK_TOKENS:
            neg_val = False
        elif tok in _NOT_DNP_TOKENS:
            neg_val = True

    if pos_val is not None and neg_val is not None and pos_val != neg_val:
        return None, True
    if pos_val is not None:
        return pos_val, False
    if neg_val is not None:
        return neg_val, False
    return None, False


def _electrical_values_agree(ref_u: str, val_a: str, val_b: str) -> bool:
    """Compare two BOM component value strings using SI/BS1852 equivalence for resistors/capacitors."""
    a = val_a.strip()
    b = val_b.strip()
    if not a or not b:
        return True
    if ref_u.startswith("R"):
        ra = parse_resistance_ohm(a)
        rb = parse_resistance_ohm(b)
        if ra is not None and rb is not None:
            return math.isclose(ra, rb, rel_tol=1e-6, abs_tol=1e-9)
        if (ra is None) != (rb is None):
            return False
    elif ref_u.startswith("C"):
        ca = parse_capacitance_farad(a)
        cb = parse_capacitance_farad(b)
        if ca is not None and cb is not None:
            return math.isclose(ca, cb, rel_tol=1e-6, abs_tol=1e-18)
        if (ca is None) != (cb is None):
            return False
    return re.sub(r"\s+", " ", a).lower() == re.sub(r"\s+", " ", b).lower()


def parse_jlc_bom_csv(
    text: str,
    *,
    filename: str = "bom.csv",
    provenance: str | None = None,
) -> dict[str, Any]:
    """Strictly parse one JLCPCB/EasyEDA BOM CSV with row/col/designator caps and contradiction tracking."""
    warnings: list[str] = []
    if not isinstance(text, str) or not text.strip():
        return {
            "valid": False,
            "source_name": filename,
            "provenance": provenance,
            "entries": {},
            "row_count": 0,
            "designator_count": 0,
            "duplicate_conflicts": [],
            "warnings": [f"BOM 檔案 {filename} 內容為空，無法解析。"],
        }
    if "\x00" in text or "\ufffd" in text:
        return {
            "valid": False,
            "source_name": filename,
            "provenance": provenance,
            "entries": {},
            "row_count": 0,
            "designator_count": 0,
            "duplicate_conflicts": [],
            "warnings": [f"BOM 檔案 {filename} 含 NUL 或 U+FFFD 字元，已拒絕解析。"],
        }

    if provenance == "json_hardware_file" and len(text) >= JSON_BOM_TRUNCATION_WARN_CHARS:
        warnings.append(
            f"JSON BOM 檔案 {filename} 長度接近前端 12,000 字元上限（{len(text)} 字元），尾端可能已被截斷；建議改以 multipart bom_file 上傳完整檔案。"
        )

    cleaned = text.lstrip("\ufeff")
    detected_delim, header_offset, is_ambiguous, exceeded_blank_limit = _locate_bom_header_and_delimiter(cleaned)
    if is_ambiguous:
        return {
            "valid": False,
            "source_name": filename,
            "provenance": provenance,
            "entries": {},
            "row_count": 0,
            "designator_count": 0,
            "duplicate_conflicts": [],
            "warnings": [f"BOM 檔案 {filename} 表頭同時符合逗號與分號分隔格式（格式歧義），已標記為 unparsed 並拒絕解析。"],
        }
    if exceeded_blank_limit:
        return {
            "valid": False,
            "source_name": filename,
            "provenance": provenance,
            "entries": {},
            "row_count": 0,
            "designator_count": 0,
            "duplicate_conflicts": [],
            "warnings": [f"BOM 檔案 {filename} 前導空白列超過上限（{MAX_BOM_ROWS} 列），已標記為 unparsed 並拒絕解析。"],
        }
    if detected_delim is None or header_offset < 0:
        # Distinguish unclosed quotes vs missing headers cleanly without ever silently falling back to a wrong delimiter!
        if _has_unclosed_csv_quote(cleaned, ",") or _has_unclosed_csv_quote(cleaned, ";"):
            return {
                "valid": False,
                "source_name": filename,
                "provenance": provenance,
                "entries": {},
                "row_count": 0,
                "designator_count": 0,
                "duplicate_conflicts": [],
                "warnings": [f"BOM 檔案 {filename} 含未閉合的 CSV 引號，已標記為 unparsed 並拒絕解析。"],
            }
        return {
            "valid": False,
            "source_name": filename,
            "provenance": provenance,
            "entries": {},
            "row_count": 0,
            "designator_count": 0,
            "duplicate_conflicts": [],
            "warnings": [f"BOM 檔案 {filename} 缺少可辨識的 Designator／Comment(Value) 表頭，已標記為 unparsed。"],
        }
    delim = detected_delim
    body_from_header = cleaned[header_offset:]
    try:
        reader = csv.reader(io.StringIO(body_from_header, newline=""), delimiter=delim, strict=True)
        header: list[str] | None = None
        cols: dict[str, int] = {}
        entries: dict[str, dict[str, Any]] = {}
        duplicate_conflicts: list[str] = []
        row_count = 0
        designator_count = 0

        for line_idx, row in enumerate(reader, start=1):
            if not any(cell.strip() for cell in row):
                continue
            if len(row) > MAX_BOM_COLS:
                return {
                    "valid": False,
                    "source_name": filename,
                    "provenance": provenance,
                    "entries": {},
                    "row_count": row_count,
                    "designator_count": designator_count,
                    "duplicate_conflicts": [],
                    "warnings": [f"BOM 檔案 {filename} 第 {line_idx} 列超過欄數上限（{MAX_BOM_COLS} 欄），已拒絕解析。"],
                }
            if header is None:
                header = row
                cols = _match_header_indices(header)
                if "designator" not in cols or "value" not in cols:
                    return {
                        "valid": False,
                        "source_name": filename,
                        "provenance": provenance,
                        "entries": {},
                        "row_count": 0,
                        "designator_count": 0,
                        "duplicate_conflicts": [],
                        "warnings": [
                            f"BOM 檔案 {filename} 缺少可辨識的 Designator／Comment(Value) 表頭，已標記為 unparsed。"
                        ],
                    }
                continue

            row_count += 1
            if row_count > MAX_BOM_ROWS:
                return {
                    "valid": False,
                    "source_name": filename,
                    "provenance": provenance,
                    "entries": {},
                    "row_count": row_count,
                    "designator_count": designator_count,
                    "duplicate_conflicts": [],
                    "warnings": [f"BOM 檔案 {filename} 超過列數上限（{MAX_BOM_ROWS} 列），已拒絕解析。"],
                }

            des_raw = row[cols["designator"]].strip() if cols["designator"] < len(row) else ""
            val_raw = row[cols["value"]].strip() if cols["value"] < len(row) else ""
            fp_raw = row[cols["footprint"]].strip() if ("footprint" in cols and cols["footprint"] < len(row)) else ""
            lcsc_raw = row[cols["lcsc"]].strip() if ("lcsc" in cols and cols["lcsc"] < len(row)) else ""
            pos_raw = row[cols["populated_pos"]].strip() if ("populated_pos" in cols and cols["populated_pos"] < len(row)) else None
            neg_raw = row[cols["dnp_neg"]].strip() if ("dnp_neg" in cols and cols["dnp_neg"] < len(row)) else None

            if not des_raw:
                continue

            pop_val, pop_conflict = _parse_populated_columns(pos_raw, neg_raw)
            refs = [tok.strip().upper() for tok in _DESIGNATOR_SPLIT_RE.split(des_raw) if tok.strip()]
            for ref_u in refs:
                designator_count += 1
                if designator_count > MAX_BOM_DESIGNATORS:
                    return {
                        "valid": False,
                        "source_name": filename,
                        "provenance": provenance,
                        "entries": {},
                        "row_count": row_count,
                        "designator_count": designator_count,
                        "duplicate_conflicts": [],
                        "warnings": [
                            f"BOM 檔案 {filename} 展開位號總數超過上限（{MAX_BOM_DESIGNATORS} 個），已拒絕解析。"
                        ],
                    }

                new_entry: dict[str, Any] = {
                    "ref": ref_u,
                    "value": val_raw,
                    "footprint": fp_raw or None,
                    "lcsc": lcsc_raw or None,
                    "populated": pop_val,
                    "resistance_ohm": parse_resistance_ohm(val_raw) if val_raw else None,
                    "capacitance_f": parse_capacitance_farad(val_raw) if val_raw else None,
                    "source_file": filename,
                    "provenance": provenance,
                    "row_index": line_idx,
                    "has_duplicate_conflict": bool(pop_conflict),
                }
                if pop_conflict:
                    duplicate_conflicts.append(
                        f"{ref_u} 在 {filename} 第 {line_idx} 列同時出現互相矛盾的 Populated 與 DNP 欄位"
                    )

                if ref_u in entries:
                    prev = entries[ref_u]
                    val_disagrees = not _electrical_values_agree(ref_u, prev["value"], val_raw)
                    pop_disagrees = (
                        prev["populated"] is not None
                        and pop_val is not None
                        and prev["populated"] != pop_val
                    )
                    if val_disagrees or pop_disagrees or pop_conflict:
                        prev["has_duplicate_conflict"] = True
                        duplicate_conflicts.append(
                            f"{ref_u} 在 {filename} 出現重複且互相矛盾的 BOM 列（'{prev['value']}' vs '{val_raw}'）"
                        )
                    else:
                        if not prev["value"] and val_raw:
                            prev["value"] = val_raw
                            prev["resistance_ohm"] = new_entry["resistance_ohm"]
                            prev["capacitance_f"] = new_entry["capacitance_f"]
                        if not prev["footprint"] and fp_raw:
                            prev["footprint"] = fp_raw
                        if not prev["lcsc"] and lcsc_raw:
                            prev["lcsc"] = lcsc_raw
                        if prev["populated"] is None and pop_val is not None:
                            prev["populated"] = pop_val
                else:
                    entries[ref_u] = new_entry
    except csv.Error as exc:
        return {
            "valid": False,
            "source_name": filename,
            "provenance": provenance,
            "entries": {},
            "row_count": 0,
            "designator_count": 0,
            "duplicate_conflicts": [],
            "warnings": [f"BOM CSV 語法解析失敗（{filename}）：{exc}"],
        }

    if not entries:
        return {
            "valid": False,
            "source_name": filename,
            "provenance": provenance,
            "entries": {},
            "row_count": row_count,
            "designator_count": 0,
            "duplicate_conflicts": [],
            "warnings": [f"BOM 檔案 {filename} 未包含任何有效元件位號列，已標記為 unparsed。"],
        }

    if duplicate_conflicts:
        warnings.append(f"BOM 檔案 {filename} 偵測到重複／矛盾元件列（{'; '.join(duplicate_conflicts[:3])}）。")

    return {
        "valid": True,
        "source_name": filename,
        "provenance": provenance,
        "entries": entries,
        "row_count": row_count,
        "designator_count": designator_count,
        "duplicate_conflicts": duplicate_conflicts,
        "warnings": warnings,
    }


def extract_parsed_bom(hardware_files: list[HardwareFilePayload]) -> dict[str, Any]:
    """Single-source-of-truth BOM extraction across parsed BOM hardware files (bounded by MAX_BOM_FILES)."""
    merged_entries: dict[str, dict[str, Any]] = {}
    source_names: list[str] = []
    duplicate_conflicts: list[str] = []
    warnings: list[str] = []
    total_designators = 0
    processed = 0

    for hf in hardware_files:
        if hf.parse_status in ("unsupported", "unparsed"):
            continue
        is_bom = hf.kind == "bom" or (
            hf.name.lower().endswith(".csv") and bool(hf.content) and looks_like_bom_csv(hf.content or "")
        )
        if not is_bom or not hf.content or not hf.content.strip():
            continue
        if processed >= MAX_BOM_FILES:
            warnings.append(f"BOM 檔案數量超過上限（{MAX_BOM_FILES} 份），已略過額外 BOM：{hf.name}。")
            continue
        processed += 1
        parsed = parse_jlc_bom_csv(hf.content, filename=hf.name, provenance=hf.provenance)
        warnings.extend(parsed["warnings"])
        if not parsed["valid"]:
            continue
        source_names.append(hf.name)
        total_designators += parsed["designator_count"]
        duplicate_conflicts.extend(parsed["duplicate_conflicts"])

        for ref_u, entry in parsed["entries"].items():
            if ref_u in merged_entries:
                prev = merged_entries[ref_u]
                val_disagrees = not _electrical_values_agree(ref_u, prev["value"], entry["value"])
                pop_disagrees = (
                    prev["populated"] is not None
                    and entry["populated"] is not None
                    and prev["populated"] != entry["populated"]
                )
                if val_disagrees or pop_disagrees or entry["has_duplicate_conflict"]:
                    prev["has_duplicate_conflict"] = True
                    duplicate_conflicts.append(
                        f"{ref_u} 在多份 BOM 間互相矛盾（{prev['source_file']} vs {entry['source_file']}）"
                    )
                else:
                    # Never let an earlier blank value/populated cell shadow a later explicit BOM value!
                    if not prev["value"] and entry["value"]:
                        prev["value"] = entry["value"]
                        prev["resistance_ohm"] = entry["resistance_ohm"]
                        prev["capacitance_f"] = entry["capacitance_f"]
                        prev["source_file"] = entry["source_file"]
                    if not prev["footprint"] and entry["footprint"]:
                        prev["footprint"] = entry["footprint"]
                    if not prev["lcsc"] and entry["lcsc"]:
                        prev["lcsc"] = entry["lcsc"]
                    if prev["populated"] is None and entry["populated"] is not None:
                        prev["populated"] = entry["populated"]
            else:
                merged_entries[ref_u] = dict(entry)

    return {
        "has_bom": bool(source_names and merged_entries),
        "source_names": source_names,
        "entries": merged_entries,
        "duplicate_conflicts": duplicate_conflicts,
        "warnings": warnings,
        "designator_count": total_designators,
    }


def evaluate_bom_against_netlist(
    *,
    netlist_components: list[dict[str, Any]],
    pullup_refs: set[str],
    bom_info: dict[str, Any],
    source_label: str = "BOM",
) -> dict[str, Any]:
    """Compare parsed BOM/schematic entries against original netlist components (STRICT read-only; NEVER unlocks safety gates).

    Returns informational `bom_enrichment` side-metadata plus `has_bom_netlist_conflict` & conflict descriptions.
    """
    bom_entries: dict[str, dict[str, Any]] = bom_info.get("entries") or {}
    enrichment: dict[str, dict[str, Any]] = {}
    conflicts: list[str] = []

    if not bom_entries:
        return {"bom_enrichment": enrichment, "has_bom_netlist_conflict": False, "conflicts": conflicts}

    # Any duplicate contradiction on a pull-up ref blocks authorization even before component loop
    for ref_u in sorted(pullup_refs):
        be = bom_entries.get(ref_u)
        if be and be.get("has_duplicate_conflict"):
            conflicts.append(f"上拉電阻 {ref_u} 在 {source_label} 內含重複矛盾列，已封鎖硬體上拉修改授權")

    for comp in netlist_components:
        if not isinstance(comp, dict):
            continue
        ref = str(comp.get("ref", "")).strip()
        ref_u = ref.upper()
        if not ref_u or ref_u not in bom_entries:
            continue

        be = bom_entries[ref_u]
        enrichment[ref_u] = {
            "bom_value": be["value"],
            "footprint": be["footprint"],
            "lcsc": be["lcsc"],
            "bom_populated": be["populated"],
            "source_file": be["source_file"],
            "provenance": be["provenance"],
        }

        if be.get("has_duplicate_conflict"):
            conflicts.append(f"元件 {ref_u} 在 {source_label} 出現重複且矛盾的規格／貼片狀態")

        part = str(comp.get("part", "")).strip()
        ctype = str(comp.get("type", "")).strip().lower()
        raw_pop = comp.get("populated")
        nl_pop_unknown = bool(comp.get("populated_conflict")) or ("populated" in comp and raw_pop is None)
        # Preserve existing netlist.json semantics: omitted `populated` key means default populated (True),
        # while explicit KiCad `populated: None` or `populated_conflict: True` stays unknown!
        nl_pop: bool | None = None if nl_pop_unknown else (raw_pop if isinstance(raw_pop, bool) else True)

        if comp.get("populated_conflict"):
            conflicts.append(f"元件 {ref_u} 在網表本身即含互相矛盾的 Populated／DNP 標記")
        elif nl_pop is not None and be["populated"] is not None and be["populated"] != nl_pop:
            conflicts.append(
                f"元件 {ref_u} 貼片狀態衝突：網表為 {'已裝配' if nl_pop else '未裝配(DNP)'}，"
                f"但 {source_label} ({be['source_file']}) 標記為 {'已裝配' if be['populated'] else 'DNP/未裝配'}"
            )

        # Check electrical value equivalence using analyzers/units.py
        bom_val = be["value"]
        is_res = ctype == "resistor" or ref_u.startswith("R")
        is_cap = ctype == "capacitor" or ref_u.startswith("C")
        if is_res:
            nl_ohm = parse_resistance_ohm(part) if part else None
            bom_ohm = be["resistance_ohm"]
            if nl_ohm is not None and bom_ohm is not None:
                if not math.isclose(nl_ohm, bom_ohm, rel_tol=1e-6, abs_tol=1e-9):
                    conflicts.append(
                        f"電阻 {ref_u} 阻值衝突：網表為 {part}（{nl_ohm:g} Ω），{source_label} ({be['source_file']}) 為 {bom_val}（{bom_ohm:g} Ω）"
                    )
            elif bom_val and bom_ohm is None and (ref_u in pullup_refs or nl_ohm is not None):
                conflicts.append(
                    f"電阻 {ref_u} 在 {source_label} ({be['source_file']}) 的阻值 '{bom_val}' 無法解析為合法歐姆值"
                )
        elif is_cap:
            nl_cap = parse_capacitance_farad(part) if part else None
            bom_cap = be["capacitance_f"]
            if nl_cap is not None and bom_cap is not None:
                if not math.isclose(nl_cap, bom_cap, rel_tol=1e-6, abs_tol=1e-18):
                    conflicts.append(
                        f"電容 {ref_u} 容值衝突：網表為 {part}，{source_label} ({be['source_file']}) 為 {bom_val}"
                    )
            elif nl_cap is not None and bom_val and bom_cap is None:
                conflicts.append(f"電容 {ref_u} 在 {source_label} ({be['source_file']}) 的容值 '{bom_val}' 無法解析")

    # Deduplicate conflict strings deterministically
    unique_conflicts = list(dict.fromkeys(conflicts))
    return {
        "bom_enrichment": enrichment,
        "has_bom_netlist_conflict": bool(unique_conflicts),
        "conflicts": unique_conflicts,
    }
