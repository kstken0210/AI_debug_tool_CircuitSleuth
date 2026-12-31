"""[B21] Round 1 Upload Guard: Pre-Decode Raw Multipart Byte Inspection & Structured JSON Intake Validation.

- ID: B21 | Job: Separate byte-validated multipart uploads (no UTF-8 errors='replace') from structured JSON /evidence validation; honestly reject or flag unsupported formats (.vcd, .kicad_sch, .kicad_pcb, .net, .pdf)
- Depends on: B04 (schemas)
- Test: pytest tests/test_round1_upgrades.py tests/test_api.py -v
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Literal

from analyzers.jlc_bom import looks_like_bom_csv
from context.schemas import FollowUpQuestion, HardwareFilePayload, HardwareParseStatus, UniversalWaveform

_JLC_RAW_EXTS: frozenset[str] = frozenset({".epro", ".epro2", ".esch", ".epcb", ".eprj"})

UNSUPPORTED_FORMAT_EXTS: dict[str, str] = {
    ".epro": "嘉立創 EDA 專業版專案檔 .epro（尚未支援直接解析專案封裝，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json）",
    ".epro2": "嘉立創 EDA 專業版專案檔 .epro2（尚未支援直接解析專案封裝，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json）",
    ".esch": "嘉立創 EDA 原理圖原始檔 .esch（尚未支援直接解析，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json）",
    ".epcb": "嘉立創 EDA PCB 原始檔 .epcb（尚未支援直接解析，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json）",
    ".eprj": "嘉立創 EDA 工程檔 .eprj（尚未支援直接解析，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json）",
    ".vcd": "VCD 邏輯分析儀檔（規劃於 Phase 2 支援，Round 1 僅接受 3 欄類比示波器 CSV）",
    ".kicad_sch": "KiCad 原理圖原始檔 .kicad_sch（規劃於 Phase 2 支援，Round 1 請上傳結構化 netlist.json）",
    ".kicad_pcb": "KiCad PCB 版圖檔 .kicad_pcb（規劃於 Phase 2 支援，Round 1 請上傳結構化 netlist.json）",
    ".sch": "EDA 原理圖原始檔 .sch（規劃於 Phase 2 支援，Round 1 請上傳結構化 netlist.json）",
    ".pcb": "EDA PCB 版圖檔 .pcb（規劃於 Phase 2 支援，Round 1 請上傳結構化 netlist.json）",
    ".net": "KiCad S-Expression 網表 .net（規劃於 Phase 2 支援，Round 1 請上傳結構化 netlist.json）",
    ".pdf": "PDF 規格書／原理圖檔（規劃於 Phase 2 二進位抽取支援，Round 1 僅使用內建已驗證 Datasheet 索引）",
    ".zip": "壓縮封存檔 .zip（不支援直接解析）",
    ".bin": "二進位檔 .bin（不支援直接解析）",
    ".png": "圖片檔（Round 1 不進行影像文字解析）",
    ".jpg": "圖片檔（Round 1 不進行影像文字解析）",
    ".jpeg": "圖片檔（Round 1 不進行影像文字解析）",
}

# Treat application/octet-stream as unspecified MIME so valid .csv/.json files still go through extension + raw-byte + strict UTF-8 checks
_UNSUPPORTED_MIME_PREFIXES = ("application/pdf", "application/zip", "image/", "audio/", "video/")

_VCD_TEXT_MARKER_RE = re.compile(r"\A\s*(?:\$date\b|\$version\b|\$timescale\b|\$scope\b|\$var\b)", re.IGNORECASE)
_KICAD_TEXT_MARKER_RE = re.compile(r"\A\s*\((?:kicad_sch|kicad_pcb|export)\b", re.IGNORECASE)
_PDF_TEXT_MARKER_RE = re.compile(r"\A\s*%PDF-")


@dataclass
class UploadRejectedError(Exception):
    """Structured rejection raised by multipart or JSON waveform guards (HTTP 415 or 422)."""

    status_code: Literal[415, 422]
    parse_status: Literal["unsupported", "unparsed"]
    filename: str
    reason: str
    supported_formats: list[str]
    follow_up_question: str

    def to_http_detail(self) -> dict[str, Any]:
        return {
            "code": "UNSUPPORTED_UPLOAD_FORMAT" if self.status_code == 415 else "UNPARSABLE_UPLOAD_ENCODING",
            "parse_status": self.parse_status,
            "filename": self.filename,
            "reason": self.reason,
            "supported_formats": self.supported_formats,
            "follow_up_question": self.follow_up_question,
        }


def _ext_of(filename: str) -> str:
    return Path(filename.strip()).suffix.lower() if filename else ""


def _detect_magic_bytes(raw_bytes: bytes) -> str | None:
    """Inspect leading raw bytes BEFORE any text decoding."""
    head = raw_bytes[:512]
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped.startswith(b"%PDF-"):
        return UNSUPPORTED_FORMAT_EXTS[".pdf"]
    if stripped.startswith(b"PK\x03\x04"):
        return UNSUPPORTED_FORMAT_EXTS[".zip"]
    if stripped.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff")):
        return "二進位圖片檔（Round 1 不支援）"
    low_ascii = stripped[:128].lower()
    if any(low_ascii.startswith(tok) for tok in (b"$date", b"$version", b"$timescale", b"$scope", b"$var")):
        return UNSUPPORTED_FORMAT_EXTS[".vcd"]
    if low_ascii.startswith((b"(kicad_sch", b"(kicad_pcb")):
        return UNSUPPORTED_FORMAT_EXTS[".kicad_sch"]
    if low_ascii.startswith(b"(export"):
        return UNSUPPORTED_FORMAT_EXTS[".net"]
    return None


def _detect_text_marker(text: str) -> str | None:
    head = text.lstrip("\ufeff")[:512]
    if _PDF_TEXT_MARKER_RE.match(head):
        return UNSUPPORTED_FORMAT_EXTS[".pdf"]
    if _VCD_TEXT_MARKER_RE.match(head):
        return UNSUPPORTED_FORMAT_EXTS[".vcd"]
    if _KICAD_TEXT_MARKER_RE.match(head):
        if head.lstrip().lower().startswith("(export"):
            return UNSUPPORTED_FORMAT_EXTS[".net"]
        return UNSUPPORTED_FORMAT_EXTS[".kicad_sch"]
    return None


def validate_raw_multipart_upload(
    raw_bytes: bytes,
    *,
    filename: str,
    content_type: str,
    field_kind: Literal["waveform", "hardware", "bom"],
) -> str:
    """Inspect raw bytes BEFORE text decoding; forbid UTF-8 errors='replace' lossy decode.

    Checks known EasyEDA/unsupported extensions BEFORE generic ZIP magic bytes or text markers.
    """
    default_name = "waveform.csv" if field_kind == "waveform" else ("bom.csv" if field_kind == "bom" else "netlist.json")
    safe_name = (filename or default_name).strip()
    ext = _ext_of(safe_name)
    mime = (content_type or "").strip().lower()
    if field_kind == "waveform":
        supported = ["3 欄類比示波器 CSV (.csv)"]
        follow_up = "請改上傳標準 3 欄類比示波器波形 CSV（時間, SDA, SCL，UTF-8 純文字）。"
    elif field_kind == "bom":
        supported = ["嘉立創／EasyEDA BOM CSV (.csv)"]
        follow_up = "請於嘉立創 EDA 匯出標準 UTF-8 格式 BOM CSV（含 Designator 與 Comment／Value 欄位）。"
    else:
        supported = ["結構化網表 JSON (netlist.json)", "嘉立創／EasyEDA BOM CSV (.csv)"]
        follow_up = "請改上傳結構化 netlist.json 或嘉立創 BOM CSV，或直接於問答欄補充上拉電阻與 SDO 接法。"

    if ext in _JLC_RAW_EXTS:
        follow_up = "請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json 後再上傳。"

    if ext in UNSUPPORTED_FORMAT_EXTS:
        raise UploadRejectedError(
            status_code=415,
            parse_status="unsupported",
            filename=safe_name,
            reason=f"不支援上傳 {safe_name}：{UNSUPPORTED_FORMAT_EXTS[ext]}。",
            supported_formats=supported,
            follow_up_question=follow_up,
        )

    if any(mime.startswith(prefix) for prefix in _UNSUPPORTED_MIME_PREFIXES):
        raise UploadRejectedError(
            status_code=415,
            parse_status="unsupported",
            filename=safe_name,
            reason=f"不支援的檔案 MIME 類型 '{mime}'（檔案：{safe_name}）。",
            supported_formats=supported,
            follow_up_question=follow_up,
        )

    magic_reason = _detect_magic_bytes(raw_bytes)
    if magic_reason is not None:
        raise UploadRejectedError(
            status_code=415,
            parse_status="unsupported",
            filename=safe_name,
            reason=f"檔案內容標頭不符合 Round 1 支援格式（{safe_name}）：{magic_reason}。",
            supported_formats=supported,
            follow_up_question=follow_up,
        )

    if b"\x00" in raw_bytes:
        raise UploadRejectedError(
            status_code=422,
            parse_status="unparsed",
            filename=safe_name,
            reason=f"檔案 {safe_name} 含二進位 NUL 位元組，已拒絕有損解碼且未進入分析。",
            supported_formats=supported,
            follow_up_question=follow_up,
        )

    try:
        decoded = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise UploadRejectedError(
            status_code=422,
            parse_status="unparsed",
            filename=safe_name,
            reason=f"檔案 {safe_name} 非有效 UTF-8 文字（禁止使用 errors='replace' 強行解碼）：{exc.reason}。",
            supported_formats=supported,
            follow_up_question=follow_up,
        ) from exc

    if "\ufffd" in decoded:
        raise UploadRejectedError(
            status_code=422,
            parse_status="unparsed",
            filename=safe_name,
            reason=f"檔案 {safe_name} 含 UTF-8 取代字元 (U+FFFD)，疑似先前已發生有損解碼，已拒絕分析。",
            supported_formats=supported,
            follow_up_question=follow_up,
        )

    marker_reason = _detect_text_marker(decoded)
    if marker_reason is not None:
        raise UploadRejectedError(
            status_code=415,
            parse_status="unsupported",
            filename=safe_name,
            reason=f"檔案 {safe_name} 內容為 Round 1 尚未支援格式：{marker_reason}。",
            supported_formats=supported,
            follow_up_question=follow_up,
        )

    return decoded


MAX_LOSSY_SCAN_ITEMS = 500_000


def contains_lossy_or_nul(obj: Any, *, max_items: int = MAX_LOSSY_SCAN_ITEMS) -> bool:
    """Fail-closed iterative scan detecting NUL or U+FFFD in any nested string key or value.

    Skips pushing numeric/bool/None scalars onto the stack (so large waveform float arrays remain fast)
    and fails closed (returns True) if a pathological payload exceeds max_items instead of skipping tail data.
    """
    if isinstance(obj, str):
        return "\x00" in obj or "\ufffd" in obj
    if not isinstance(obj, (dict, list, tuple)):
        return False

    stack: list[Any] = [obj]
    scanned = 0
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                scanned += 1
                if scanned > max_items:
                    return True
                if isinstance(k, str):
                    if "\x00" in k or "\ufffd" in k:
                        return True
                elif isinstance(k, (dict, list, tuple)):
                    stack.append(k)
                if isinstance(v, str):
                    if "\x00" in v or "\ufffd" in v:
                        return True
                elif isinstance(v, (dict, list, tuple)):
                    stack.append(v)
        elif isinstance(cur, (list, tuple)):
            for item in cur:
                if isinstance(item, str):
                    scanned += 1
                    if scanned > max_items or "\x00" in item or "\ufffd" in item:
                        return True
                elif isinstance(item, (dict, list, tuple)):
                    scanned += 1
                    if scanned > max_items:
                        return True
                    stack.append(item)
    return False


def validate_json_waveform_payload(
    *,
    filename: str,
    waveform_csv: str | None,
    waveform_summary: UniversalWaveform | None,
) -> None:
    """Validate structured JSON waveform payloads (cannot inspect pre-decode client bytes; blocks markers & U+FFFD)."""
    supported = ["3 欄類比示波器 CSV (.csv)", "結構化 waveform_summary（UM10204 樣本陣列）"]
    follow_up = "請透過 multipart 上傳原始 3 欄類比示波器 CSV，或提供有效電壓取樣陣列。"

    for candidate_name in filter(None, [filename, waveform_summary.filename if waveform_summary is not None else None]):
        ext = _ext_of(candidate_name)
        if ext in UNSUPPORTED_FORMAT_EXTS:
            raise UploadRejectedError(
                status_code=415,
                parse_status="unsupported",
                filename=candidate_name,
                reason=f"波形上傳檔名 {candidate_name} 屬不支援格式：{UNSUPPORTED_FORMAT_EXTS[ext]}。",
                supported_formats=supported,
                follow_up_question=follow_up,
            )

    if waveform_csv is not None:
        if "\x00" in waveform_csv or "\ufffd" in waveform_csv:
            raise UploadRejectedError(
                status_code=422,
                parse_status="unparsed",
                filename=filename or "waveform.csv",
                reason="JSON waveform_csv 含 NUL 或 U+FFFD 取代字元（疑似前端對非文字檔有損解碼），已拒絕進入 CSV 上升時間計算。",
                supported_formats=supported,
                follow_up_question=follow_up,
            )
        marker = _detect_text_marker(waveform_csv)
        if marker is not None:
            raise UploadRejectedError(
                status_code=415,
                parse_status="unsupported",
                filename=filename or "waveform.csv",
                reason=f"JSON waveform_csv 內容標頭為 Round 1 尚未支援格式：{marker}。",
                supported_formats=supported,
                follow_up_question=follow_up,
            )


def classify_json_hardware_file(hf: HardwareFilePayload) -> dict[str, Any]:
    """Classify a JSON hardware_files item without letting unsupported or lossy-decoded payloads enter analyzers."""
    name = hf.name.strip()
    ext = _ext_of(name)
    content = hf.content

    # Check known JLC/EasyEDA raw extensions FIRST (even if client text decoding introduced NUL/U+FFFD!)
    if ext in _JLC_RAW_EXTS:
        detail = UNSUPPORTED_FORMAT_EXTS[ext]
        return {
            "name": name,
            "kind": hf.kind,
            "parse_status": "unsupported",
            "allow_parse": False,
            "allow_bom_parse": False,
            "warning": f"檔案 {name}（{detail}）已誠實標記為 unsupported，未進行解析或索引，亦不作為電氣判定依據。",
            "follow_up": FollowUpQuestion(
                id="q_upload_hw_format",
                question=f"尚未支援直接解析嘉立創 EDA 原始檔 {name}，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json 後再上傳。",
                why_needed="防止未支援的原始 EDA 封裝檔被誤判為已解析或已索引。",
                suggested_options=["於嘉立創 EDA 匯出 BOM CSV 上傳", "上傳結構化 netlist.json", "改於問答區填寫 SDO 與上拉電阻值"],
                target_layer=2,
            ),
        }

    if content is not None and ("\x00" in content or "\ufffd" in content):
        return {
            "name": name,
            "kind": hf.kind,
            "parse_status": "unparsed",
            "allow_parse": False,
            "allow_bom_parse": False,
            "warning": f"硬體檔 {name} 含 NUL 或 U+FFFD（疑似前端有損解碼），已標記為 unparsed 且未納入電路分析。",
            "follow_up": FollowUpQuestion(
                id="q_upload_hw_format",
                question=f"檔案 {name} 無法安全解析，請改以 multipart 上傳有效 UTF-8 結構化 netlist.json 或 BOM CSV，或直接回覆硬體接線。",
                why_needed="避免有損文字解碼產生錯誤的網表或電氣結論（物理判定將維持 PENDING）。",
                suggested_options=["改傳 netlist.json", "改以 multipart 上傳 BOM CSV", "直接回覆 SDO 與上拉電阻阻值"],
                target_layer=2,
            ),
        }

    # Check other known unsupported extensions BEFORE text markers
    if ext in UNSUPPORTED_FORMAT_EXTS:
        detail = UNSUPPORTED_FORMAT_EXTS[ext]
        return {
            "name": name,
            "kind": hf.kind,
            "parse_status": "unsupported",
            "allow_parse": False,
            "allow_bom_parse": False,
            "warning": f"檔案 {name}（{detail}）已誠實標記為 unsupported，未進行解析或索引，亦不作為電氣判定依據。",
            "follow_up": FollowUpQuestion(
                id="q_upload_hw_format",
                question=f"Round 1 尚未自動解析 {name}，請上傳結構化 netlist.json 或於問答區確認硬體 SDO／上拉電阻配置。",
                why_needed="防止未支援的原始 EDA／PDF／VCD 檔案被誤判為已解析或已索引。",
                suggested_options=["上傳結構化 netlist.json", "改於問答區填寫 SDO=GND 與上拉電阻值"],
                target_layer=2,
            ),
        }

    marker = _detect_text_marker(content) if content else None
    if hf.kind == "datasheet" or marker is not None:
        detail = marker or "PDF／非結構化規格書於 Round 1 尚未支援自動解析"
        return {
            "name": name,
            "kind": hf.kind,
            "parse_status": "unsupported",
            "allow_parse": False,
            "allow_bom_parse": False,
            "warning": f"檔案 {name}（{detail}）已誠實標記為 unsupported，未進行解析或索引，亦不作為電氣判定依據。",
            "follow_up": FollowUpQuestion(
                id="q_upload_hw_format",
                question=f"Round 1 尚未自動解析 {name}，請上傳結構化 netlist.json 或於問答區確認硬體 SDO／上拉電阻配置。",
                why_needed="防止未支援的 KiCad / PDF / VCD 檔案被誤判為已解析或已索引。",
                suggested_options=["上傳結構化 netlist.json", "改於問答區填寫 SDO=GND 與上拉電阻值"],
                target_layer=2,
            ),
        }

    # Dedicated BOM CSV intake branch (NEVER enters JSON netlist decode and preserves valid CSV text)
    is_bom_candidate = hf.kind == "bom" or (ext == ".csv" and bool(content) and looks_like_bom_csv(content or ""))
    if is_bom_candidate:
        if content and content.strip():
            return {
                "name": name,
                "kind": "bom",
                "parse_status": "parsed",
                "allow_parse": False,
                "allow_bom_parse": True,
                "warning": None,
                "follow_up": None,
            }
        return {
            "name": name,
            "kind": "bom",
            "parse_status": "unparsed",
            "allow_parse": False,
            "allow_bom_parse": False,
            "warning": f"BOM 檔案 {name} 缺少 CSV 內容，已標記為 unparsed。",
            "follow_up": None,
        }

    is_json_netlist = hf.kind == "netlist" or ext == ".json"
    if is_json_netlist and content and content.strip():
        return {
            "name": name,
            "kind": hf.kind,
            "parse_status": "parsed",
            "allow_parse": True,
            "allow_bom_parse": False,
            "warning": None,
            "follow_up": None,
        }

    # Metadata-only or empty non-JSON entry: explicitly unparsed (never fake "parsed" / "indexed")
    status: HardwareParseStatus = "unparsed"
    return {
        "name": name,
        "kind": hf.kind,
        "parse_status": status,
        "allow_parse": False,
        "allow_bom_parse": False,
        "warning": None,
        "follow_up": None,
    }
