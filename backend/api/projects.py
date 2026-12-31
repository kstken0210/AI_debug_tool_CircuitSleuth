"""[B02] FastAPI Project Lifecycle, Progressive Evidence Patch (JSON + Multipart), Analysis, & Waveform Endpoints.

- ID: B02 | Job: Implement /api/projects, /evidence (JSON + multipart/form-data), /analyze, /waveform, and /pipeline-debug matching frontend/src/services/apiClient.ts
- Depends on: B04, B05, B08, B11, B19
- Test: pytest tests/test_api.py -v
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import ValidationError

from analyzers.circuit_analyzer import (
    analyze_circuit,
    extract_parsed_netlist,
    filter_valid_manual_measurements,
    has_layer2_evidence,
    has_netlist_topology,
    is_parsed_netlist_entry,
    normalize_hardware_files,
)
from analyzers.code_analyzer import analyze_firmware
from analyzers.jlc_bom import MAX_BOM_FILES, parse_jlc_bom_csv
from analyzers.measurement_analyzer import (
    analyze_waveform_metrics,
    downsample_waveform,
    parse_waveform_csv,
    refresh_waveform_i2c_badges,
)
from analyzers.redactor import redact_json_object, redact_json_text_or_object, redact_sensitive_text
from analyzers.upload_guard import (
    UploadRejectedError,
    classify_json_hardware_file,
    contains_lossy_or_nul,
    validate_json_waveform_payload,
    validate_raw_multipart_upload,
)
from context.schemas import (
    DiagnosisReport,
    EvidenceUpdateRequest,
    FirmwareFileInput,
    FollowUpQuestion,
    HardwareFilePayload,
    ProjectCreateRequest,
    ProjectCreateResponse,
    UniversalWaveform,
)
from context.store import ProjectStore
from engineering.circuit_graph import sanitize_confirmed_hotspots, sanitize_hotspot_map
from engineering.physics import I2C_FAST_MAX_TR_NS, I2C_STANDARD_MAX_TR_NS
from orchestrator.pipeline import run_project_analysis

MAX_UPLOAD_BYTES = 2_000_000


def _waveform_has_raw_samples(wf: UniversalWaveform) -> bool:
    return bool(len(wf.time_us) >= 4 and wf.channels and len(wf.channels[0].values) == len(wf.time_us))


def _decode_strict_json_object(raw: dict[str, Any] | str) -> dict[str, Any]:
    """Decode a JSON object or BOM-stripped JSON string strictly into a dict for post-decode checks."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw.lstrip("\ufeff"))
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON netlist payload") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON netlist payload must be a JSON object")
        return parsed
    raise ValueError("JSON netlist payload must be a JSON object")


def _merge_hardware_files(
    existing: list[dict[str, Any]],
    incoming: list[dict[str, Any]] | None,
) -> tuple[list[dict[str, Any]], list[str], dict[tuple[str, str], str]]:
    """Merge hardware_files sequentially by (kind, name) with strict non-downgrade safety precedence & BOM file cap.

    1. Incoming unparsed/unsupported files NEVER overwrite an existing parsed entry of the same (kind, name).
    2. Lower-trust JSON BOM (`json_hardware_file`) NEVER overwrites an existing verified multipart BOM
       (`multipart_upload`), so a safety conflict on a verified BOM cannot be cleared by a truncated/JSON BOM.
    3. Distinct valid BOM files are capped at MAX_BOM_FILES at intake (extra BOMs stay unparsed, never silently parsed+dropped).
    4. Uploading a BOM never wipes an existing netlist.json and vice versa.
    """
    if incoming is None:
        return list(existing), [], {}

    merged = [dict(item) for item in existing if isinstance(item, dict)]
    merge_warnings: list[str] = []
    status_overrides: dict[tuple[str, str], str] = {}
    index_by_key: dict[tuple[str, str], int] = {
        (str(item.get("kind", "")).strip().lower(), str(item.get("name", "")).strip().lower()): idx
        for idx, item in enumerate(merged)
    }

    def _parsed_bom_count() -> int:
        return sum(
            1
            for item in merged
            if str(item.get("kind", "")).strip().lower() == "bom" and item.get("parse_status") == "parsed"
        )

    for inc in incoming:
        key = (str(inc.get("kind", "")).strip().lower(), str(inc.get("name", "")).strip().lower())
        existing_pos = index_by_key.get(key)
        existing_is_parsed = existing_pos is not None and merged[existing_pos].get("parse_status") == "parsed"

        # A newly validated JSON netlist (even with a different filename or kind='schematic' .json)
        # becomes the single active parsed netlist while keeping all BOMs and invalid-upload protections intact!
        if is_parsed_netlist_entry(inc):
            merged = [item for item in merged if not is_parsed_netlist_entry(item)]
            merged.append(dict(inc))
            index_by_key = {
                (str(item.get("kind", "")).strip().lower(), str(item.get("name", "")).strip().lower()): idx
                for idx, item in enumerate(merged)
            }
            continue

        # Enforce MAX_BOM_FILES on EVERY operation that would increase the parsed BOM count
        # (both new BOM filenames AND re-uploading an earlier unparsed/capped BOM filename as parsed!)
        if key[0] == "bom" and inc.get("parse_status") == "parsed" and not existing_is_parsed:
            if _parsed_bom_count() >= MAX_BOM_FILES:
                msg = f"BOM 檔案數量已達上限（{MAX_BOM_FILES} 份），額外檔案 {inc.get('name')} 已標記為 unparsed 並拒絕靜默納管。"
                merge_warnings.append(msg)
                status_overrides[key] = msg
                capped_entry = dict(inc)
                capped_entry["parse_status"] = "unparsed"
                capped_entry["content"] = None
                if existing_pos is not None:
                    merged[existing_pos] = capped_entry
                else:
                    index_by_key[key] = len(merged)
                    merged.append(capped_entry)
                continue

        if existing_pos is not None:
            prev = merged[existing_pos]
            prev_parsed = prev.get("parse_status") == "parsed"
            inc_invalid = inc.get("parse_status") in ("unparsed", "unsupported")
            if prev_parsed and inc_invalid:
                merge_warnings.append(
                    f"已保留先前已驗證的 {prev.get('name')}（同名無效／未解析上傳不得覆蓋既有安全證據）。"
                )
                continue
            if (
                prev_parsed
                and str(prev.get("kind", "")).lower() == "bom"
                and prev.get("provenance") == "multipart_upload"
                and inc.get("provenance") != "multipart_upload"
            ):
                merge_warnings.append(
                    f"已保留先前經 multipart 驗證的 BOM {prev.get('name')}（JSON BOM 僅供參考，不得覆蓋已驗證 multipart BOM）。"
                )
                continue
            merged[existing_pos] = dict(inc)
        else:
            index_by_key[key] = len(merged)
            merged.append(dict(inc))

    return merged, merge_warnings, status_overrides


def _derive_project_waveform_context(
    *,
    firmware_files: list[dict[str, Any]],
    symptom: str,
    hardware_files: list[dict[str, Any]],
    netlist_json: dict[str, Any] | str | None,
    qa_answers: dict[str, str],
) -> tuple[float, float, str]:
    """Single source of truth deriving (vdd_v, i2c_spec_limit_ns, domain_hint) matching pipeline.py."""
    fw_models = [FirmwareFileInput.model_validate(f) for f in firmware_files]
    fw_info = analyze_firmware(fw_models, symptom=symptom)
    clk_hz = fw_info.get("i2c_clock_hz")
    spec_limit_ns = (
        I2C_FAST_MAX_TR_NS
        if (isinstance(clk_hz, int) and clk_hz > 100_000 and not fw_info.get("clock_unit_invalid"))
        else I2C_STANDARD_MAX_TR_NS
    )
    hw_models = normalize_hardware_files(hardware_files)
    circuit_info = analyze_circuit(hardware_files=hw_models, netlist_json=netlist_json, qa_answers=qa_answers)
    return float(circuit_info.get("vcc_v") or 3.3), spec_limit_ns, fw_info["domain"]


async def _parse_evidence_payload(request: Request) -> EvidenceUpdateRequest:
    """Accept BOTH application/json (frontend apiClient) and multipart/form-data (CSV/netlist file uploads)."""
    content_type = (request.headers.get("content-type") or "").lower()
    if "multipart/form-data" in content_type:
        form = await request.form()
        data: dict[str, Any] = {}
        hw_files: list[dict[str, Any]] = []

        for key in ("qa_answers", "manual_measurements", "netlist_json", "waveform_summary", "hotspot_map", "confirmed_hotspots"):
            raw_field = form.get(key)
            if isinstance(raw_field, str) and raw_field.strip():
                try:
                    data[key] = json.loads(raw_field)
                except json.JSONDecodeError as exc:
                    raise HTTPException(status_code=422, detail=f"Invalid JSON in form field '{key}'") from exc

        onboard = form.get("onboard_pullup_confirmed")
        if isinstance(onboard, str) and onboard.strip():
            data["onboard_pullup_confirmed"] = onboard.strip()

        wf_name_field = form.get("waveform_filename")
        if isinstance(wf_name_field, str) and wf_name_field.strip():
            data["waveform_filename"] = wf_name_field.strip()

        # Raw multipart file uploads MUST pass UploadFile byte validation BEFORE text decoding
        for raw_wf_key in ("waveform_file", "waveform_csv"):
            raw_wf_val = form.get(raw_wf_key)
            if raw_wf_val is not None and not hasattr(raw_wf_val, "read"):
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "RAW_FILE_MUST_BE_MULTIPART_UPLOAD",
                        "parse_status": "unparsed",
                        "filename": data.get("waveform_filename") or "waveform.csv",
                        "reason": f"multipart {raw_wf_key} 欄位必須以原始檔案上傳以便解碼前驗證位元組。",
                        "supported_formats": ["3 欄類比示波器 CSV (.csv) multipart UploadFile"],
                        "follow_up_question": "請以 multipart 檔案欄位上傳原始 3 欄示波器 CSV。",
                    },
                )
        wf_field = form.get("waveform_csv") or form.get("waveform_file")
        if wf_field is not None and hasattr(wf_field, "read"):
            raw_bytes = await wf_field.read(MAX_UPLOAD_BYTES + 1)
            if len(raw_bytes) > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Uploaded waveform CSV exceeds 2 MB limit")
            fname = getattr(wf_field, "filename", None) or "waveform.csv"
            mime = getattr(wf_field, "content_type", None) or ""
            try:
                decoded_csv = validate_raw_multipart_upload(
                    raw_bytes,
                    filename=fname,
                    content_type=mime,
                    field_kind="waveform",
                )
            except UploadRejectedError as err:
                raise HTTPException(status_code=err.status_code, detail=err.to_http_detail()) from err
            data["waveform_csv"] = decoded_csv
            data["waveform_filename"] = fname

        # Handle uploaded netlist.json / hardware files (byte-validated BEFORE text decode; never errors='replace')
        for raw_nl_key in ("netlist_file", "hardware_file"):
            raw_nl_val = form.get(raw_nl_key)
            if raw_nl_val is not None and not hasattr(raw_nl_val, "read"):
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "RAW_FILE_MUST_BE_MULTIPART_UPLOAD",
                        "parse_status": "unparsed",
                        "filename": "netlist.json",
                        "reason": f"multipart {raw_nl_key} 欄位必須以原始檔案上傳以便解碼前驗證位元組。",
                        "supported_formats": ["結構化網表 JSON (netlist.json) multipart UploadFile"],
                        "follow_up_question": "請以 multipart 檔案欄位上傳原始 UTF-8 netlist.json。",
                    },
                )
        nl_field = form.get("netlist_file") or form.get("hardware_file")
        if nl_field is not None and hasattr(nl_field, "read"):
            raw_bytes = await nl_field.read(MAX_UPLOAD_BYTES + 1)
            if len(raw_bytes) > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Uploaded hardware file exceeds 2 MB limit")
            fname = getattr(nl_field, "filename", None) or "netlist.json"
            mime = (getattr(nl_field, "content_type", None) or "").lower()
            try:
                text = validate_raw_multipart_upload(
                    raw_bytes,
                    filename=fname,
                    content_type=mime,
                    field_kind="hardware",
                )
            except UploadRejectedError as err:
                raise HTTPException(status_code=err.status_code, detail=err.to_http_detail()) from err
            is_json_upload = (
                form.get("netlist_file") is not None
                or fname.lower().endswith(".json")
                or "json" in mime
            )
            hw_files.append(
                {
                    "name": fname,
                    "kind": "netlist" if is_json_upload else "schematic",
                    "content": text,
                    "parse_status": "parsed" if is_json_upload else "unparsed",
                    "provenance": "multipart_upload",
                }
            )

        # Handle uploaded JLCPCB / EasyEDA BOM CSV (strict UploadFile, reject duplicates & plain-text)
        bom_fields = form.getlist("bom_file")
        if len(bom_fields) > 1:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "DUPLICATE_BOM_FILE_FIELD",
                    "parse_status": "unparsed",
                    "filename": "bom.csv",
                    "reason": "單次 multipart 請求不允許重複的 bom_file 欄位。",
                    "supported_formats": ["嘉立創／EasyEDA BOM CSV (.csv) multipart UploadFile"],
                    "follow_up_question": "請每次上傳單一 bom_file 欄位。",
                },
            )
        if bom_fields:
            bom_field = bom_fields[0]
            if not hasattr(bom_field, "read"):
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "RAW_FILE_MUST_BE_MULTIPART_UPLOAD",
                        "parse_status": "unparsed",
                        "filename": "bom.csv",
                        "reason": "multipart bom_file 欄位必須以原始檔案上傳以便解碼前驗證位元組。",
                        "supported_formats": ["嘉立創／EasyEDA BOM CSV (.csv) multipart UploadFile"],
                        "follow_up_question": "請以 multipart 檔案欄位上傳原始 UTF-8 BOM CSV。",
                    },
                )
            raw_bom_bytes = await bom_field.read(MAX_UPLOAD_BYTES + 1)
            if len(raw_bom_bytes) > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Uploaded BOM CSV exceeds 2 MB limit")
            bom_fname = getattr(bom_field, "filename", None) or "bom.csv"
            bom_mime = (getattr(bom_field, "content_type", None) or "").lower()
            try:
                bom_text = validate_raw_multipart_upload(
                    raw_bom_bytes,
                    filename=bom_fname,
                    content_type=bom_mime,
                    field_kind="bom",
                )
            except UploadRejectedError as err:
                raise HTTPException(status_code=err.status_code, detail=err.to_http_detail()) from err
            hw_files.append(
                {
                    "name": bom_fname,
                    "kind": "bom",
                    "content": bom_text,
                    "parse_status": "parsed",
                    "provenance": "multipart_upload",
                }
            )

        if hw_files:
            data["hardware_files"] = hw_files

        try:
            return EvidenceUpdateRequest.model_validate(data)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors()) from exc

    try:
        raw_body = await request.json()
    except (ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=422, detail="Invalid JSON request body") from exc
    try:
        parsed_req = EvidenceUpdateRequest.model_validate(raw_body)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc
    # Security invariant: NEVER trust client-declared provenance on JSON requests!
    # Only genuine multipart UploadFile fields parsed above receive server-assigned "multipart_upload".
    if parsed_req.hardware_files:
        parsed_req = parsed_req.model_copy(
            update={
                "hardware_files": [
                    hf.model_copy(update={"provenance": "json_hardware_file"})
                    for hf in parsed_req.hardware_files
                ]
            }
        )
    return parsed_req


def build_projects_router(store: ProjectStore) -> APIRouter:
    router = APIRouter(prefix="/api/projects", tags=["projects"])

    @router.post("", response_model=ProjectCreateResponse, response_model_exclude_none=True)
    def create_project(payload: ProjectCreateRequest) -> ProjectCreateResponse:
        """Layer 1 intake: redact credentials, store firmware files & symptom, create project."""
        red_symptom = redact_sensitive_text(payload.symptom)
        total_redactions = red_symptom.redacted_count
        red_warnings = list(red_symptom.warnings)

        fw_list: list[dict[str, Any]] = []
        source_files = payload.firmware_files or [
            FirmwareFileInput(path=payload.code_filename, content=payload.code_content, language="cpp")
        ]
        for f in source_files:
            red_f = redact_sensitive_text(f.content)
            total_redactions += red_f.redacted_count
            red_warnings.extend(red_f.warnings)
            fw_list.append(
                {
                    "path": f.path,
                    "content": red_f.text,
                    "language": f.language,
                    "flagged_line": f.flagged_line,
                }
            )

        rec = store.create(
            {
                "title": payload.title,
                "board_type": payload.board_type,
                "symptom": red_symptom.text,
                "firmware_files": fw_list,
                "hardware_files": [],
                "netlist_json": None,
                "manual_measurements": [],
                "qa_answers": {},
                "waveform": None,
                "onboard_pullup_confirmed": "unknown",
                "redaction_count": total_redactions,
                "redaction_warnings": red_warnings,
                "waveform_warnings": [],
                "hardware_warnings": [],
                "hardware_follow_ups": [],
                "hotspot_map": None,
                "confirmed_hotspots": None,
                "evidence_version": 0,
                "current_layer": 1,
                "last_report": None,
                "last_pipeline_debug": None,
            }
        )
        return ProjectCreateResponse(
            project_id=rec["project_id"],
            id=rec["project_id"],
            title=rec["title"],
            current_layer=1,
            redaction_count=total_redactions,
        )

    @router.post("/{project_id}/evidence")
    async def append_evidence(project_id: str, request: Request) -> dict[str, Any]:
        """Layer 2 / 3 progressive evidence patch (atomic locked merge; supports JSON and multipart/form-data)."""
        payload = await _parse_evidence_payload(request)

        # Validate JSON waveform inputs & nested lossy/NUL characters before parsing
        try:
            validate_json_waveform_payload(
                filename=payload.waveform_filename,
                waveform_csv=payload.waveform_csv,
                waveform_summary=payload.waveform_summary,
            )
        except UploadRejectedError as err:
            raise HTTPException(status_code=err.status_code, detail=err.to_http_detail()) from err

        if payload.waveform_summary is not None and contains_lossy_or_nul(payload.waveform_summary.model_dump()):
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "UNPARSABLE_UPLOAD_ENCODING",
                    "parse_status": "unparsed",
                    "filename": payload.waveform_summary.filename,
                    "reason": "waveform_summary 含 NUL 或 U+FFFD 取代字元，已拒絕分析。",
                    "supported_formats": ["3 欄類比示波器 CSV (.csv)"],
                    "follow_up_question": "請以 multipart 上傳有效 UTF-8 類比示波器 CSV。",
                },
            )

        # Parse & redact incoming fields before acquiring the store lock
        incoming_qa_raw = {str(k)[:100]: str(v)[:1000] for k, v in list(payload.qa_answers.items())[:50]}
        incoming_qa, _, qa_red_warns = redact_json_object(incoming_qa_raw)

        incoming_hw: list[dict[str, Any]] | None = None
        hw_red_warns: list[str] = []
        hw_format_warns: list[str] = []
        hw_follow_ups: list[dict[str, Any]] = []
        hw_file_statuses: list[dict[str, Any]] = []
        if payload.hardware_files:
            incoming_hw = []
            seen_fq_ids: set[str] = set()
            for hf in payload.hardware_files:
                classified = classify_json_hardware_file(hf)
                eff_kind = classified["kind"]
                p_status = classified["parse_status"]
                prov = hf.provenance or "json_hardware_file"
                clean_content: str | None = None
                status_msg = classified["warning"] or ("結構化網表已驗證" if p_status == "parsed" else "未解析（無內容）")
                if classified.get("allow_bom_parse") and hf.content is not None:
                    parsed_bom = parse_jlc_bom_csv(hf.content, filename=hf.name, provenance=prov)
                    hw_format_warns.extend(parsed_bom["warnings"])
                    if parsed_bom["valid"]:
                        red_bom = redact_sensitive_text(hf.content)
                        clean_content = red_bom.text
                        hw_red_warns.extend(red_bom.warnings)
                        p_status = "parsed"
                        status_msg = f"嘉立創／EasyEDA BOM CSV 已驗證（{parsed_bom['designator_count']} 個位號）"
                    else:
                        p_status = "unparsed"
                        clean_content = None
                        status_msg = parsed_bom["warnings"][0] if parsed_bom["warnings"] else f"BOM 檔案 {hf.name} 無法解析。"
                        if "q_upload_hw_format" not in seen_fq_ids:
                            seen_fq_ids.add("q_upload_hw_format")
                            hw_follow_ups.append(
                                FollowUpQuestion(
                                    id="q_upload_hw_format",
                                    question=f"BOM 檔案 {hf.name} 格式或表頭無法安全解析，請於嘉立創 EDA 重新匯出含 Designator 與 Comment/Value 欄位的 UTF-8 BOM CSV。",
                                    why_needed="避免缺表頭或超限 CSV 產生誤導性的元件比對（維持 PENDING）。",
                                    suggested_options=["重新匯出嘉立創 BOM CSV", "上傳結構化 netlist.json"],
                                    target_layer=2,
                                ).model_dump()
                            )
                elif classified["allow_parse"] and hf.content is not None:
                    # Decode inner JSON first so escaped \uFFFD / \u0000 and empty/[null] topology are checked before redaction
                    try:
                        raw_parsed_obj = _decode_strict_json_object(hf.content)
                    except ValueError as exc:
                        raise HTTPException(status_code=422, detail=f"Invalid JSON hardware file '{hf.name}': {exc}") from exc
                    if contains_lossy_or_nul(raw_parsed_obj):
                        p_status = "unparsed"
                        clean_content = None
                        status_msg = f"硬體檔 {hf.name} 解碼後含 NUL 或 U+FFFD 取代字元，已標記為 unparsed 且未納入電路分析。"
                        hw_format_warns.append(status_msg)
                        if "q_upload_hw_format" not in seen_fq_ids:
                            seen_fq_ids.add("q_upload_hw_format")
                            hw_follow_ups.append(
                                FollowUpQuestion(
                                    id="q_upload_hw_format",
                                    question=f"檔案 {hf.name} 解碼後含異常取代字元，請重新上傳有效 UTF-8 結構化 netlist.json。",
                                    why_needed="避免有損解碼或跳脫 NUL／U+FFFD 字元產生錯誤的網表與電氣結論（維持 PENDING）。",
                                    suggested_options=["重新上傳有效 netlist.json", "於問答區填寫 SDO 與上拉阻值"],
                                    target_layer=2,
                                ).model_dump()
                            )
                    elif not has_netlist_topology(raw_parsed_obj):
                        # Valid JSON lacking valid components/nets topology MUST stay unparsed and never elevate Layer 2
                        p_status = "unparsed"
                        clean_content = None
                        status_msg = f"硬體檔 {hf.name} 缺少有效 components 或 nets 拓撲，已標記為 unparsed。"
                        hw_format_warns.append(status_msg)
                        if "q_upload_hw_format" not in seen_fq_ids:
                            seen_fq_ids.add("q_upload_hw_format")
                            hw_follow_ups.append(
                                FollowUpQuestion(
                                    id="q_upload_hw_format",
                                    question=f"檔案 {hf.name} 缺少 components／nets 拓撲，請上傳完整 netlist.json 或於問答區補充接線。",
                                    why_needed="未含有效拓撲的 JSON 不能支持電氣規則判定（維持 PENDING）。",
                                    suggested_options=["上傳完整 netlist.json", "於問答區填寫 SDO 與上拉阻值"],
                                    target_layer=2,
                                ).model_dump()
                            )
                    else:
                        cleaned_obj, _, rwarns = redact_json_object(raw_parsed_obj)
                        clean_content = json.dumps(cleaned_obj, ensure_ascii=False)
                        hw_red_warns.extend(rwarns)
                else:
                    if classified["warning"]:
                        hw_format_warns.append(classified["warning"])
                    if classified["follow_up"] is not None and classified["follow_up"].id not in seen_fq_ids:
                        seen_fq_ids.add(classified["follow_up"].id)
                        hw_follow_ups.append(classified["follow_up"].model_dump())

                incoming_hw.append(
                    {
                        "name": hf.name,
                        "kind": eff_kind,
                        "content": clean_content,
                        "parse_status": p_status,
                        "provenance": prov,
                    }
                )
                hw_file_statuses.append(
                    {
                        "name": hf.name,
                        "kind": eff_kind,
                        "parse_status": p_status,
                        "message": status_msg,
                    }
                )

        incoming_netlist: Any = None
        has_new_netlist = payload.netlist_json is not None
        has_valid_new_netlist = False
        nl_red_warns: list[str] = []
        nl_format_warns: list[str] = []
        if has_new_netlist:
            if contains_lossy_or_nul(payload.netlist_json):
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "UNPARSABLE_UPLOAD_ENCODING",
                        "parse_status": "unparsed",
                        "filename": "netlist.json",
                        "reason": "netlist_json（含巢狀欄位）偵測到 NUL 或 U+FFFD 取代字元，已拒絕有損解碼。",
                        "supported_formats": ["UTF-8 結構化 netlist.json"],
                        "follow_up_question": "請上傳有效 UTF-8 編碼的 netlist.json。",
                    },
                )
            try:
                raw_nl_obj = _decode_strict_json_object(payload.netlist_json)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=f"Invalid netlist_json: {exc}") from exc
            if contains_lossy_or_nul(raw_nl_obj):
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "UNPARSABLE_UPLOAD_ENCODING",
                        "parse_status": "unparsed",
                        "filename": "netlist.json",
                        "reason": "netlist_json 內層 JSON 解碼後偵測到 NUL 或 U+FFFD 取代字元，已拒絕分析。",
                        "supported_formats": ["UTF-8 結構化 netlist.json"],
                        "follow_up_question": "請上傳有效 UTF-8 編碼的 netlist.json。",
                    },
                )
            if has_netlist_topology(raw_nl_obj):
                incoming_netlist, _, nl_red_warns = redact_json_text_or_object(payload.netlist_json, strict_json=True)
                has_valid_new_netlist = True
            else:
                nl_format_warns.append(
                    "提供的 netlist_json 未包含有效 components 或 nets 拓撲，已忽略空網表並保留先前已驗證的網表證據。"
                )

        valid_incoming_meas = filter_valid_manual_measurements(payload.manual_measurements)
        incoming_meas = valid_incoming_meas if valid_incoming_meas else None

        # Derive current project's VDD & I2C clock mode via the EXACT same analyzers used by pipeline.py!
        try:
            snap = store.get(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        eff_qa = dict(snap.get("qa_answers", {}))
        eff_qa.update(incoming_qa)
        eff_hw_preview, _, _ = _merge_hardware_files(list(snap.get("hardware_files", [])), incoming_hw)
        has_new_valid_hw_netlist_preview = bool(incoming_hw and any(is_parsed_netlist_entry(h) for h in incoming_hw))
        if has_valid_new_netlist and not has_new_valid_hw_netlist_preview:
            eff_hw_preview = [item for item in eff_hw_preview if not is_parsed_netlist_entry(item)]
        preview_nl = (
            incoming_netlist
            if has_valid_new_netlist
            else (None if has_new_valid_hw_netlist_preview else snap.get("netlist_json"))
        )
        vdd_v, spec_limit_ns, project_domain_hint = _derive_project_waveform_context(
            firmware_files=list(snap.get("firmware_files", [])),
            symptom=str(snap.get("symptom", "")),
            hardware_files=eff_hw_preview,
            netlist_json=preview_nl,
            qa_answers=eff_qa,
        )

        new_wf_dict: dict[str, Any] | None = None
        has_new_wf_attempt = False
        new_wf_warns: list[str] = []
        if payload.waveform_csv is not None:
            has_new_wf_attempt = True
            parsed_wf, parse_warns = parse_waveform_csv(
                payload.waveform_csv,
                filename=payload.waveform_filename,
                vdd_v=vdd_v,
                i2c_spec_limit_ns=spec_limit_ns,
            )
            if parsed_wf is None:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "UNPARSABLE_WAVEFORM_CSV",
                        "parse_status": "unparsed",
                        "filename": payload.waveform_filename,
                        "reason": "; ".join(parse_warns) or "上傳的 CSV 無法解析為有效類比取樣波形。",
                        "supported_formats": ["3 欄類比示波器 CSV (.csv)"],
                        "follow_up_question": "請以 multipart 上傳包含至少 10 列數值取樣的 3 欄類比示波器 CSV。",
                    },
                )
            new_wf_warns = list(parse_warns)
            refreshed_csv = refresh_waveform_i2c_badges(
                parsed_wf,
                vdd_v=vdd_v,
                i2c_spec_limit_ns=spec_limit_ns,
                domain_hint=project_domain_hint,
            )
            new_wf_dict = refreshed_csv.model_dump(exclude_none=True)
        elif payload.waveform_summary is not None:
            has_new_wf_attempt = True
            wf_check = analyze_waveform_metrics(
                payload.waveform_summary,
                vdd_v=vdd_v,
                domain_hint=project_domain_hint,
            )
            new_wf_warns = list(wf_check.get("warnings", []))
            if wf_check.get("has_waveform"):
                if _waveform_has_raw_samples(payload.waveform_summary):
                    # Sampled waveform_summary: recompute UM10204 badges server-side (samples remain intact)
                    refreshed_summary = refresh_waveform_i2c_badges(
                        payload.waveform_summary,
                        vdd_v=vdd_v,
                        i2c_spec_limit_ns=spec_limit_ns,
                        domain_hint=project_domain_hint,
                    )
                    new_wf_dict = refreshed_summary.model_dump(exclude_none=True)
                else:
                    # Sample-less summary: keep original summary metrics intact for /analyze while GET /waveform computes honest warn badges dynamically
                    new_wf_dict = payload.waveform_summary.model_dump(exclude_none=True)

        merge_status_overrides: dict[tuple[str, str], str] = {}

        def _merge(cur: dict[str, Any]) -> dict[str, Any]:
            qa_merged = dict(cur.get("qa_answers", {}))
            qa_merged.update(incoming_qa)

            red_warnings = list(cur.get("redaction_warnings", [])) + qa_red_warns + hw_red_warns + nl_red_warns
            hw_files, merge_warns, overrides = _merge_hardware_files(list(cur.get("hardware_files", [])), incoming_hw)
            merge_status_overrides.clear()
            merge_status_overrides.update(overrides)
            hw_warnings = (
                list(hw_format_warns) + merge_warns + nl_format_warns
                if (incoming_hw is not None or nl_format_warns)
                else list(cur.get("hardware_warnings", []))
            )
            hw_fqs = list(hw_follow_ups) if incoming_hw is not None else list(cur.get("hardware_follow_ups", []))
            has_new_valid_hw_netlist = bool(incoming_hw and any(is_parsed_netlist_entry(h) for h in incoming_hw))
            if has_valid_new_netlist and not has_new_valid_hw_netlist:
                # Replace prior active hardware_files netlist cleanly when a newer valid netlist_json arrives
                hw_files = [item for item in hw_files if not is_parsed_netlist_entry(item)]
            netlist_val = (
                incoming_netlist
                if has_valid_new_netlist
                else (None if has_new_valid_hw_netlist else cur.get("netlist_json"))
            )
            manual_meas = incoming_meas if incoming_meas is not None else list(cur.get("manual_measurements", []))
            confirmed_hs_val = (
                sorted(sanitize_confirmed_hotspots(payload.confirmed_hotspots))
                if payload.confirmed_hotspots is not None
                else cur.get("confirmed_hotspots")
            )
            hotspot_map_val = (
                sanitize_hotspot_map(payload.hotspot_map) if payload.hotspot_map is not None else cur.get("hotspot_map")
            )

            wf_dict = cur.get("waveform")
            wf_warnings = list(cur.get("waveform_warnings", []))
            if has_new_wf_attempt:
                wf_warnings = list(new_wf_warns)
                if new_wf_dict is not None:
                    wf_dict = new_wf_dict
            has_valid_wf = False
            if isinstance(wf_dict, dict):
                merged_vdd, merged_spec_ns, merged_domain = _derive_project_waveform_context(
                    firmware_files=list(cur.get("firmware_files", [])),
                    symptom=str(cur.get("symptom", "")),
                    hardware_files=hw_files,
                    netlist_json=netlist_val,
                    qa_answers=qa_merged,
                )
                wf_model = UniversalWaveform.model_validate(wf_dict)
                if _waveform_has_raw_samples(wf_model):
                    # Sampled waveforms refresh badges under the locked FINAL merged VDD/spec context (closes concurrent VDD races!)
                    refreshed = refresh_waveform_i2c_badges(
                        wf_model,
                        vdd_v=merged_vdd,
                        i2c_spec_limit_ns=merged_spec_ns,
                        domain_hint=merged_domain,
                    )
                    wf_dict = refreshed.model_dump(exclude_none=True)
                    has_valid_wf = True
                else:
                    # Sample-less summaries stay intact in storage so /analyze never loses original summary evidence; GET /waveform computes warn badges dynamically
                    has_valid_wf = bool(
                        analyze_waveform_metrics(wf_model, vdd_v=merged_vdd, domain_hint=merged_domain).get("has_waveform")
                    )

            onboard = payload.onboard_pullup_confirmed or cur.get("onboard_pullup_confirmed", "unknown")
            # Single-source-of-truth Layer 2 check shared with /analyze (netlist OR valid BOM OR QA OR manual_measurements)
            has_l2 = has_layer2_evidence(
                hardware_files=hw_files,
                netlist_json=netlist_val,
                qa_answers=qa_merged,
                manual_measurements=manual_meas,
            )
            layer = 3 if has_valid_wf else (2 if has_l2 else 1)

            cur.update(
                {
                    "qa_answers": qa_merged,
                    "hardware_files": hw_files,
                    "hardware_warnings": hw_warnings,
                    "hardware_follow_ups": hw_fqs,
                    "netlist_json": netlist_val,
                    "hotspot_map": hotspot_map_val,
                    "confirmed_hotspots": confirmed_hs_val,
                    "manual_measurements": manual_meas,
                    "waveform": wf_dict,
                    "waveform_warnings": wf_warnings,
                    "redaction_warnings": red_warnings,
                    "onboard_pullup_confirmed": onboard,
                    "evidence_version": int(cur.get("evidence_version", 0)) + 1,
                    "current_layer": layer,
                }
            )
            return cur

        try:
            updated = store.mutate(project_id, _merge)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        resp_payload: dict[str, Any] = {
            "project_id": project_id,
            "current_layer": updated["current_layer"],
            "has_waveform": updated.get("waveform") is not None,
            "warnings": list(updated.get("waveform_warnings", [])) + list(updated.get("hardware_warnings", [])),
        }
        if hw_file_statuses:
            for st in hw_file_statuses:
                k = (str(st.get("kind", "")).strip().lower(), str(st.get("name", "")).strip().lower())
                if k in merge_status_overrides:
                    st["parse_status"] = "unparsed"
                    st["message"] = merge_status_overrides[k]
            resp_payload["hardware_file_statuses"] = hw_file_statuses
        return resp_payload

    @router.post("/{project_id}/analyze", response_model=DiagnosisReport, response_model_exclude_none=True)
    def analyze_project(project_id: str) -> DiagnosisReport:
        """Run deterministic Analyzers -> Solver -> Datasheet RAG -> Prompt+LLM -> Validator (stale-write protected)."""
        try:
            cur = store.get(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        snap_version = int(cur.get("evidence_version", 0))
        report, debug_trace = run_project_analysis(cur)

        def _commit_if_fresh(live: dict[str, Any]) -> dict[str, Any]:
            # Never let a stale /analyze overwrite newer Layer 2/3 evidence added concurrently
            if int(live.get("evidence_version", 0)) == snap_version:
                live["current_layer"] = report.current_layer
                live["last_report"] = report.model_dump(exclude_none=True)
                live["last_pipeline_debug"] = debug_trace
            return live

        store.mutate(project_id, _commit_if_fresh)
        return report

    @router.get("/{project_id}/waveform", response_model=UniversalWaveform, response_model_exclude_none=True)
    def get_project_waveform(
        project_id: str,
        max_points: int = Query(default=1000, ge=50, le=5000),
    ) -> UniversalWaveform:
        """Return downsampled waveform points (<= max_points) & fault annotations for frontend plotting."""
        try:
            cur = store.get(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        wf_raw = cur.get("waveform")
        if not isinstance(wf_raw, dict):
            raise HTTPException(status_code=404, detail="No waveform uploaded for this project yet")
        cur_vdd, cur_spec_ns, cur_domain = _derive_project_waveform_context(
            firmware_files=list(cur.get("firmware_files", [])),
            symptom=str(cur.get("symptom", "")),
            hardware_files=list(cur.get("hardware_files", [])),
            netlist_json=cur.get("netlist_json"),
            qa_answers=dict(cur.get("qa_answers", {})),
        )
        refreshed_wf = refresh_waveform_i2c_badges(
            UniversalWaveform.model_validate(wf_raw),
            vdd_v=cur_vdd,
            i2c_spec_limit_ns=cur_spec_ns,
            domain_hint=cur_domain,
        )
        return downsample_waveform(refreshed_wf, max_points=max_points)

    @router.get("/{project_id}/pipeline-debug")
    def get_pipeline_debug(project_id: str) -> dict[str, Any]:
        """Inspect Step A de-identified input, Step B RAG hits, Step C assembled Prompt, and Step D validator status."""
        try:
            cur = store.get(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        dbg = cur.get("last_pipeline_debug")
        if not isinstance(dbg, dict):
            raise HTTPException(status_code=404, detail="Project has not been analyzed yet")
        return dbg

    return router
