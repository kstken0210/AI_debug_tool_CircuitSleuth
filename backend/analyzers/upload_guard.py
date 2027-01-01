"""[B21] Upload Guard: Pre-Decode Raw Multipart Byte Inspection & Structured JSON Intake Validation.

- ID: B21 | Job: Separate byte-validated multipart uploads (no UTF-8 errors='replace') from structured JSON /evidence validation;
  allow KiCad .net / .kicad_sch on hardware intake while strictly rejecting unsupported formats (.vcd, .kicad_pcb, .epro*, .pdf)
- Depends on: B04 (schemas), B22 (jlc_bom), B24 (kicad_parser)
- Test: pytest tests/test_round1_upgrades.py tests/test_kicad_parser.py tests/test_api.py -v
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Literal

from analyzers.jlc_bom import looks_like_bom_csv
from analyzers.kicad_parser import looks_like_kicad_netlist, looks_like_kicad_schematic
from analyzers.redactor import redact_local_paths_and_secrets, sanitize_upload_filename
from context.schemas import FollowUpQuestion, HardwareFilePayload, HardwareParseStatus, UniversalWaveform

_JLC_RAW_EXTS: frozenset[str] = frozenset({".epro", ".epro2", ".esch", ".epcb", ".eprj"})


def _is_jlc_raw_ext(ext: str) -> bool:
    """Match all EasyEDA/JLC raw project extensions including the entire `.epro*` version family (.epro, .epro2, .epro3...)."""
    return ext in _JLC_RAW_EXTS or (ext.startswith(".epro") and len(ext) > 5 and ext[5:].isdigit())


def _jlc_ext_detail(ext: str) -> str:
    return UNSUPPORTED_FORMAT_EXTS.get(
        ext,
        f"嘉立創 EDA 專業版專案檔 {ext}（尚未支援直接解析專案封裝，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json）",
    )

_KICAD_HW_ONLY_EXTS: dict[str, str] = {
    ".kicad_sch": "KiCad 6+ 原理圖檔 .kicad_sch（僅限於硬體檔欄位上傳，不支援作為波形或 BOM 欄位）",
    ".net": "KiCad S-Expression 網表 .net（僅限於硬體／網表欄位上傳，不支援作為波形或 BOM 欄位）",
}

UNSUPPORTED_FORMAT_EXTS: dict[str, str] = {
    ".epro": "嘉立創 EDA 專業版專案檔 .epro（尚未支援直接解析專案封裝，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json）",
    ".epro2": "嘉立創 EDA 專業版專案檔 .epro2（尚未支援直接解析專案封裝，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json）",
    ".esch": "嘉立創 EDA 原理圖原始檔 .esch（尚未支援直接解析，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json）",
    ".epcb": "嘉立創 EDA PCB 原始檔 .epcb（尚未支援直接解析，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json）",
    ".eprj": "嘉立創 EDA 工程檔 .eprj（尚未支援直接解析，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json）",
    ".vcd": "VCD 邏輯分析儀檔（尚未支援直接解析，請改傳 3 欄類比示波器 CSV）",
    ".kicad_pcb": "KiCad PCB 版圖檔 .kicad_pcb（尚未支援 PCB 幾何佈線解析，請改於 KiCad 匯出 .net 網表或 .kicad_sch 原理圖）",
    ".sch": "舊版非 S-Expression EDA 原理圖檔 .sch（請改用 KiCad 6+ .kicad_sch、匯出 .net 網表或結構化 netlist.json）",
    ".pcb": "EDA PCB 版圖檔 .pcb（尚未支援直接解析，請改上傳 KiCad .net 或結構化 netlist.json）",
    ".pdf": "PDF 規格書／原理圖檔（尚未支援二進位 PDF 自動抽取，目前使用內建已驗證 Datasheet 索引）",
    ".zip": "壓縮封存檔 .zip（不支援直接解析）",
    ".bin": "二進位檔 .bin（不支援直接解析）",
    ".png": "圖片檔（目前不進行影像文字解析）",
    ".jpg": "圖片檔（目前不進行影像文字解析）",
    ".jpeg": "圖片檔（目前不進行影像文字解析）",
}

# Treat application/octet-stream as unspecified MIME so valid .csv/.json/.net/.kicad_sch files still go through strict checks
_UNSUPPORTED_MIME_PREFIXES = ("application/pdf", "application/zip", "image/", "audio/", "video/")

_VCD_TEXT_MARKER_RE = re.compile(r"\A\s*(?:\$date\b|\$version\b|\$timescale\b|\$scope\b|\$var\b)", re.IGNORECASE)
_KICAD_PCB_TEXT_MARKER_RE = re.compile(r"\A\s*\(\s*kicad_pcb\b", re.IGNORECASE)
_KICAD_HW_TEXT_MARKER_RE = re.compile(r"\A\s*\(\s*(?:kicad_sch|export)\b", re.IGNORECASE)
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
            "filename": sanitize_upload_filename(self.filename),
            "reason": redact_local_paths_and_secrets(self.reason).text,
            "supported_formats": self.supported_formats,
            "follow_up_question": redact_local_paths_and_secrets(self.follow_up_question).text,
        }


def _ext_of(filename: str) -> str:
    return Path(filename.strip()).suffix.lower() if filename else ""


def _detect_magic_bytes(raw_bytes: bytes, *, allow_kicad_hardware: bool = False) -> str | None:
    """Inspect leading raw bytes BEFORE any text decoding."""
    head = raw_bytes[:512]
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped.startswith(b"%PDF-"):
        return UNSUPPORTED_FORMAT_EXTS[".pdf"]
    if stripped.startswith(b"PK\x03\x04"):
        return UNSUPPORTED_FORMAT_EXTS[".zip"]
    if stripped.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff")):
        return "二進位圖片檔（目前不支援）"
    low_ascii = stripped[:128].lower()
    if any(low_ascii.startswith(tok) for tok in (b"$date", b"$version", b"$timescale", b"$scope", b"$var")):
        return UNSUPPORTED_FORMAT_EXTS[".vcd"]
    if low_ascii.startswith(b"(kicad_pcb"):
        return UNSUPPORTED_FORMAT_EXTS[".kicad_pcb"]
    if not allow_kicad_hardware:
        if low_ascii.startswith(b"(kicad_sch"):
            return _KICAD_HW_ONLY_EXTS[".kicad_sch"]
        if low_ascii.startswith(b"(export"):
            return _KICAD_HW_ONLY_EXTS[".net"]
    return None


def _detect_text_marker(text: str, *, allow_kicad_hardware: bool = False) -> str | None:
    head = text.lstrip("\ufeff")[:512]
    if _PDF_TEXT_MARKER_RE.match(head):
        return UNSUPPORTED_FORMAT_EXTS[".pdf"]
    if _VCD_TEXT_MARKER_RE.match(head):
        return UNSUPPORTED_FORMAT_EXTS[".vcd"]
    if _KICAD_PCB_TEXT_MARKER_RE.match(head):
        return UNSUPPORTED_FORMAT_EXTS[".kicad_pcb"]
    if not allow_kicad_hardware and _KICAD_HW_TEXT_MARKER_RE.match(head):
        if head.lstrip().lower().startswith("(export"):
            return _KICAD_HW_ONLY_EXTS[".net"]
        return _KICAD_HW_ONLY_EXTS[".kicad_sch"]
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
    raw_name = (filename or default_name).strip()
    ext = _ext_of(raw_name)
    safe_name = sanitize_upload_filename(raw_name, fallback=default_name)
    mime = (content_type or "").strip().lower()
    allow_kicad_hw = field_kind == "hardware"
    if field_kind == "waveform":
        supported = ["3 欄類比示波器 CSV (.csv)"]
        follow_up = "請改上傳標準 3 欄類比示波器波形 CSV（時間, SDA, SCL，UTF-8 純文字）。"
    elif field_kind == "bom":
        supported = ["嘉立創／EasyEDA／KiCad BOM CSV (.csv)"]
        follow_up = "請匯出標準 UTF-8 格式 BOM CSV（含 Designator/Reference 與 Comment/Value/Designation 欄位）。"
    else:
        supported = [
            "KiCad S-Expression 網表 (.net)",
            "KiCad 6+ 原理圖 (.kicad_sch)",
            "結構化網表 JSON (netlist.json)",
            "嘉立創／EasyEDA／KiCad BOM CSV (.csv)",
        ]
        follow_up = "請上傳 KiCad .net 網表、KiCad .kicad_sch 原理圖、結構化 netlist.json 或 BOM CSV，或直接於問答欄補充上拉電阻與 SDO 接法。"

    if _is_jlc_raw_ext(ext):
        follow_up = "請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json 後再上傳。"
        raise UploadRejectedError(
            status_code=415,
            parse_status="unsupported",
            filename=safe_name,
            reason=f"不支援上傳 {safe_name}：{_jlc_ext_detail(ext)}。",
            supported_formats=supported,
            follow_up_question=follow_up,
        )

    if not allow_kicad_hw and ext in _KICAD_HW_ONLY_EXTS:
        raise UploadRejectedError(
            status_code=415,
            parse_status="unsupported",
            filename=safe_name,
            reason=f"不支援於此欄位上傳 {safe_name}：{_KICAD_HW_ONLY_EXTS[ext]}。",
            supported_formats=supported,
            follow_up_question=follow_up,
        )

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

    magic_reason = _detect_magic_bytes(raw_bytes, allow_kicad_hardware=allow_kicad_hw)
    if magic_reason is not None:
        raise UploadRejectedError(
            status_code=415,
            parse_status="unsupported",
            filename=safe_name,
            reason=f"檔案內容標頭不符合支援格式（{safe_name}）：{magic_reason}。",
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

    marker_reason = _detect_text_marker(decoded, allow_kicad_hardware=allow_kicad_hw)
    if marker_reason is not None:
        raise UploadRejectedError(
            status_code=415,
            parse_status="unsupported",
            filename=safe_name,
            reason=f"檔案 {safe_name} 內容為不支援格式：{marker_reason}。",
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
        if _is_jlc_raw_ext(ext) or ext in UNSUPPORTED_FORMAT_EXTS or ext in _KICAD_HW_ONLY_EXTS:
            detail_msg = UNSUPPORTED_FORMAT_EXTS.get(ext) or _KICAD_HW_ONLY_EXTS.get(ext) or _jlc_ext_detail(ext)
            raise UploadRejectedError(
                status_code=415,
                parse_status="unsupported",
                filename=candidate_name,
                reason=f"波形上傳檔名 {candidate_name} 屬不支援格式：{detail_msg}。",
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
        marker = _detect_text_marker(waveform_csv, allow_kicad_hardware=False)
        if marker is not None:
            raise UploadRejectedError(
                status_code=415,
                parse_status="unsupported",
                filename=filename or "waveform.csv",
                reason=f"JSON waveform_csv 內容標頭為不支援格式：{marker}。",
                supported_formats=supported,
                follow_up_question=follow_up,
            )


def classify_json_hardware_file(hf: HardwareFilePayload) -> dict[str, Any]:
    """Classify a JSON hardware_files item without letting unsupported or lossy-decoded payloads enter analyzers."""
    raw_name = hf.name.strip()
    ext = _ext_of(raw_name)
    name = sanitize_upload_filename(raw_name, fallback="hardware_file")
    content = hf.content

    def _result(
        *,
        kind: str,
        parse_status: HardwareParseStatus,
        allow_parse: bool = False,
        allow_bom_parse: bool = False,
        allow_kicad_net_parse: bool = False,
        allow_kicad_sch_parse: bool = False,
        warning: str | None = None,
        follow_up: FollowUpQuestion | None = None,
    ) -> dict[str, Any]:
        return {
            "name": name,
            "kind": kind,
            "parse_status": parse_status,
            "allow_parse": allow_parse,
            "allow_bom_parse": allow_bom_parse,
            "allow_kicad_net_parse": allow_kicad_net_parse,
            "allow_kicad_sch_parse": allow_kicad_sch_parse,
            "warning": warning,
            "follow_up": follow_up,
        }

    # Check known JLC/EasyEDA raw extensions FIRST (including .epro* version family, even if text decoding introduced NUL/U+FFFD!)
    if _is_jlc_raw_ext(ext):
        detail = _jlc_ext_detail(ext)
        return _result(
            kind=hf.kind,
            parse_status="unsupported",
            warning=f"檔案 {name}（{detail}）已誠實標記為 unsupported，未進行解析或索引，亦不作為電氣判定依據。",
            follow_up=FollowUpQuestion(
                id="q_upload_hw_format",
                question=f"尚未支援直接解析嘉立創 EDA 原始檔 {name}，請於嘉立創 EDA 匯出 Netlist／BOM CSV 或結構化 netlist.json 後再上傳。",
                why_needed="防止未支援的原始 EDA 封裝檔被誤判為已解析或已索引。",
                suggested_options=["於嘉立創 EDA 匯出 BOM CSV 上傳", "上傳結構化 netlist.json", "改於問答區填寫 SDO 與上拉電阻值"],
                target_layer=2,
            ),
        )

    if content is not None and ("\x00" in content or "\ufffd" in content):
        return _result(
            kind=hf.kind,
            parse_status="unparsed",
            warning=f"硬體檔 {name} 含 NUL 或 U+FFFD（疑似前端有損解碼），已標記為 unparsed 且未納入電路分析。",
            follow_up=FollowUpQuestion(
                id="q_upload_hw_format",
                question=f"檔案 {name} 無法安全解析，請改以 multipart 上傳有效 UTF-8 KiCad .net／.kicad_sch、netlist.json 或 BOM CSV，或直接回覆硬體接線。",
                why_needed="避免有損文字解碼產生錯誤的網表或電氣結論（物理判定將維持 PENDING）。",
                suggested_options=["改傳 KiCad .net 或 netlist.json", "改以 multipart 上傳 BOM CSV", "直接回覆 SDO 與上拉電阻阻值"],
                target_layer=2,
            ),
        )

    # Check other known unsupported extensions BEFORE text markers
    if ext in UNSUPPORTED_FORMAT_EXTS:
        detail = UNSUPPORTED_FORMAT_EXTS[ext]
        return _result(
            kind=hf.kind,
            parse_status="unsupported",
            warning=f"檔案 {name}（{detail}）已誠實標記為 unsupported，未進行解析或索引，亦不作為電氣判定依據。",
            follow_up=FollowUpQuestion(
                id="q_upload_hw_format",
                question=f"尚未自動解析 {name}，請上傳 KiCad .net／.kicad_sch、結構化 netlist.json 或於問答區確認硬體 SDO／上拉電阻配置。",
                why_needed="防止未支援的原始 PCB／PDF／VCD 檔案被誤判為已解析或已索引。",
                suggested_options=["於 KiCad 匯出 .net 網表上傳", "上傳結構化 netlist.json", "改於問答區填寫 SDO=GND 與上拉電阻值"],
                target_layer=2,
            ),
        )

    marker = _detect_text_marker(content, allow_kicad_hardware=True) if content else None
    if hf.kind == "datasheet" or marker is not None:
        detail = marker or "PDF／非結構化規格書尚未支援自動解析"
        return _result(
            kind=hf.kind,
            parse_status="unsupported",
            warning=f"檔案 {name}（{detail}）已誠實標記為 unsupported，未進行解析或索引，亦不作為電氣判定依據。",
            follow_up=FollowUpQuestion(
                id="q_upload_hw_format",
                question=f"尚未自動解析 {name}，請上傳 KiCad .net／.kicad_sch、結構化 netlist.json 或於問答區確認硬體 SDO／上拉電阻配置。",
                why_needed="防止未支援的 PCB / PDF / VCD 檔案被誤判為已解析或已索引。",
                suggested_options=["於 KiCad 匯出 .net 網表上傳", "上傳結構化 netlist.json", "改於問答區填寫 SDO=GND 與上拉電阻值"],
                target_layer=2,
            ),
        )

    # Explicit file extension & explicit schematic kind ALWAYS take precedence over content headers!
    # Never let a `.kicad_sch` file OR `kind='kicad_sch'` (e.g. schematic_file) get reclassified as a netlist!
    if ext == ".kicad_sch" or hf.kind == "kicad_sch":
        if content and content.strip():
            return _result(kind="kicad_sch", parse_status="parsed", allow_kicad_sch_parse=True)
        return _result(
            kind="kicad_sch" if ext == ".kicad_sch" else hf.kind,
            parse_status="unparsed",
            warning=f"KiCad 原理圖 {name} 缺少內容，已標記為 unparsed。" if content is not None else None,
        )

    if ext == ".net":
        if content and content.strip():
            return _result(kind="netlist", parse_status="parsed", allow_kicad_net_parse=True)
        return _result(
            kind="netlist",
            parse_status="unparsed",
            warning=f"KiCad 網表 {name} 缺少內容，已標記為 unparsed。" if content is not None else None,
        )

    if ext == ".json":
        if content and content.strip():
            return _result(kind=hf.kind, parse_status="parsed", allow_parse=True)
        return _result(kind=hf.kind, parse_status="unparsed")

    if ext == ".csv" or hf.kind == "bom":
        is_bom_candidate = hf.kind == "bom" or (bool(content) and looks_like_bom_csv(content or ""))
        if is_bom_candidate:
            if content and content.strip():
                return _result(kind="bom", parse_status="parsed", allow_bom_parse=True)
            return _result(
                kind="bom",
                parse_status="unparsed",
                warning=f"BOM 檔案 {name} 缺少 CSV 內容，已標記為 unparsed。",
            )
        return _result(kind=hf.kind, parse_status="unparsed")

    # Extensionless / generic extension fallback: content sniffing only when extension does not dictate a different format
    if content and content.strip():
        if looks_like_kicad_netlist(content):
            return _result(kind="netlist", parse_status="parsed", allow_kicad_net_parse=True)
        if looks_like_kicad_schematic(content):
            return _result(kind="kicad_sch", parse_status="parsed", allow_kicad_sch_parse=True)
        if hf.kind == "netlist":
            return _result(kind=hf.kind, parse_status="parsed", allow_parse=True)

    # Metadata-only or empty non-JSON entry: explicitly unparsed (never fake "parsed" / "indexed")
    return _result(kind=hf.kind, parse_status="unparsed")
