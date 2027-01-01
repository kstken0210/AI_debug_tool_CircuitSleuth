"""[B02] FastAPI Project Lifecycle, Progressive Evidence Patch (JSON + Multipart), Analysis, & Waveform Endpoints.

- ID: B02 | Job: Implement /api/projects, /evidence (JSON + multipart/form-data), /analyze, /waveform, and /pipeline-debug matching frontend/src/services/apiClient.ts
- Depends on: B04, B05, B08, B11, B19
- Test: pytest tests/test_api.py -v
"""

from __future__ import annotations

import hashlib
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
from analyzers.jlc_bom import MAX_BOM_FILES, looks_like_bom_csv, parse_jlc_bom_csv
from analyzers.kicad_parser import (
    MAX_KICAD_SCH_FILES,
    looks_like_kicad_netlist,
    looks_like_kicad_schematic,
    parse_kicad_netlist,
    parse_kicad_schematic,
)
from analyzers.measurement_analyzer import (
    analyze_waveform_metrics,
    downsample_waveform,
    parse_waveform_csv,
    refresh_waveform_i2c_badges,
)
from analyzers.redactor import (
    redact_json_object,
    redact_json_text_or_object,
    redact_local_paths_and_secrets,
    redact_sensitive_text,
    sanitize_upload_filename,
)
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


def _has_complete_kicad_net_topology(obj: Any) -> bool:
    """Require BOTH valid components AND valid pinned nets on compiled KiCad .net payloads (post-redaction guard)."""
    if not isinstance(obj, dict):
        return False
    comps = obj.get("components")
    nets = obj.get("nets")
    has_comp = isinstance(comps, list) and any(
        isinstance(c, dict) and isinstance(c.get("ref"), str) and bool(c["ref"].strip())
        for c in comps
    )
    has_net = isinstance(nets, dict) and any(
        isinstance(net_name, str)
        and bool(net_name.strip())
        and isinstance(pins, list)
        and any(isinstance(p, str) and bool(p.strip()) for p in pins)
        for net_name, pins in nets.items()
    )
    return has_comp and has_net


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


def _hw_file_identity(raw_name: str) -> str:
    """Compute a deterministic, exact server-side file identity from the raw uploaded filename BEFORE any normalization."""
    return hashlib.sha256((raw_name or "").encode("utf-8")).hexdigest()


def _hw_merge_key(item: dict[str, Any]) -> tuple[str, str]:
    """Key hardware_files by (kind, file_identity) so shortened/redacted display names can NEVER collide two distinct files."""
    kind_l = str(item.get("kind", "")).strip().lower()
    fid = item.get("file_identity")
    if isinstance(fid, str) and fid:
        return (kind_l, fid)
    return (kind_l, _hw_file_identity(str(item.get("name", ""))))


def _merge_hardware_files(
    existing: list[dict[str, Any]],
    incoming: list[dict[str, Any]] | None,
) -> tuple[list[dict[str, Any]], list[str], dict[tuple[str, str], str]]:
    """Merge hardware_files sequentially by (kind, file_identity) with strict non-downgrade safety precedence & BOM/sch caps.

    1. Incoming unparsed/unsupported files NEVER overwrite an existing parsed entry of the same (kind, file_identity).
    2. Lower-trust JSON BOM/schematic (`json_hardware_file`) NEVER overwrites an existing verified multipart entry
       (`multipart_upload`), so a safety conflict on a verified file cannot be cleared by a truncated/JSON upload.
    3. Distinct valid BOM/schematic files are capped at MAX_BOM_FILES / MAX_KICAD_SCH_FILES at intake.
    4. Distinct raw filenames NEVER collide even if a second upload's raw name matches an earlier truncated display name!
    """
    if incoming is None:
        return list(existing), [], {}

    merged = [dict(item) for item in existing if isinstance(item, dict)]
    merge_warnings: list[str] = []
    status_overrides: dict[tuple[str, str], str] = {}
    index_by_key: dict[tuple[str, str], int] = {
        _hw_merge_key(item): idx
        for idx, item in enumerate(merged)
    }

    def _parsed_bom_count() -> int:
        return sum(
            1
            for item in merged
            if str(item.get("kind", "")).strip().lower() == "bom" and item.get("parse_status") == "parsed"
        )

    def _parsed_kicad_sch_count() -> int:
        return sum(
            1
            for item in merged
            if str(item.get("kind", "")).strip().lower() == "kicad_sch" and item.get("parse_status") == "parsed"
        )

    for inc in incoming:
        key = _hw_merge_key(inc)
        existing_pos = index_by_key.get(key)
        existing_is_parsed = existing_pos is not None and merged[existing_pos].get("parse_status") == "parsed"

        # A newly validated netlist (netlist.json or KiCad .net) becomes the single active parsed netlist
        # while keeping all BOMs, KiCad schematics, and invalid-upload protections intact!
        if is_parsed_netlist_entry(inc):
            merged = [item for item in merged if not is_parsed_netlist_entry(item)]
            merged.append(dict(inc))
            index_by_key = {
                _hw_merge_key(item): idx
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

        # Enforce MAX_KICAD_SCH_FILES on parsed KiCad schematics identically to MAX_BOM_FILES
        if key[0] == "kicad_sch" and inc.get("parse_status") == "parsed" and not existing_is_parsed:
            if _parsed_kicad_sch_count() >= MAX_KICAD_SCH_FILES:
                msg = f"KiCad 原理圖檔案數量已達上限（{MAX_KICAD_SCH_FILES} 份），額外檔案 {inc.get('name')} 已標記為 unparsed 並拒絕靜默納管。"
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
                and str(prev.get("kind", "")).lower() in ("bom", "kicad_sch")
                and prev.get("provenance") == "multipart_upload"
                and inc.get("provenance") != "multipart_upload"
            ):
                label = "BOM" if str(prev.get("kind", "")).lower() == "bom" else "KiCad 原理圖"
                merge_warnings.append(
                    f"已保留先前經 multipart 驗證的{label} {prev.get('name')}（JSON 上傳僅供參考，不得覆蓋已驗證 multipart 檔案）。"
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


async def _parse_evidence_payload(request: Request) -> tuple[EvidenceUpdateRequest, list[str]]:
    """Accept BOTH application/json (frontend apiClient) and multipart/form-data (CSV/netlist file uploads).

    Returns (validated_payload, server_side_hw_file_identities_aligned_with_hardware_files).
    """
    content_type = (request.headers.get("content-type") or "").lower()
    if "multipart/form-data" in content_type:
        form = await request.form()
        data: dict[str, Any] = {}
        hw_files: list[dict[str, Any]] = []
        hw_identities: list[str] = []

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
            data["waveform_filename"] = sanitize_upload_filename(wf_name_field.strip(), fallback="waveform.csv")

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
            raw_wf_fname = getattr(wf_field, "filename", None) or "waveform.csv"
            fname = sanitize_upload_filename(raw_wf_fname, fallback="waveform.csv")
            mime = getattr(wf_field, "content_type", None) or ""
            try:
                decoded_csv = validate_raw_multipart_upload(
                    raw_bytes,
                    filename=raw_wf_fname,
                    content_type=mime,
                    field_kind="waveform",
                )
            except UploadRejectedError as err:
                raise HTTPException(status_code=err.status_code, detail=err.to_http_detail()) from err
            data["waveform_csv"] = decoded_csv
            data["waveform_filename"] = fname

        # Handle uploaded netlist (.json / KiCad .net) and hardware/schematic (.kicad_sch / BOM .csv) files
        # Each distinct field (netlist_file, hardware_file, schematic_file) is validated independently so one multipart request can carry both .net and .kicad_sch!
        for raw_hw_key in ("netlist_file", "hardware_file", "schematic_file"):
            raw_hw_vals = form.getlist(raw_hw_key)
            if len(raw_hw_vals) > 1:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "DUPLICATE_HARDWARE_FILE_FIELD",
                        "parse_status": "unparsed",
                        "filename": "netlist.json" if raw_hw_key == "netlist_file" else "board.kicad_sch",
                        "reason": f"單次 multipart 請求不允許重複的 {raw_hw_key} 欄位。",
                        "supported_formats": [
                            "KiCad S-Expression 網表 (.net)",
                            "KiCad 6+ 原理圖 (.kicad_sch)",
                            "結構化網表 JSON (netlist.json)",
                        ],
                        "follow_up_question": f"請每次上傳單一 {raw_hw_key} 欄位。",
                    },
                )
            if not raw_hw_vals:
                continue
            hw_field = raw_hw_vals[0]
            if not hasattr(hw_field, "read"):
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "RAW_FILE_MUST_BE_MULTIPART_UPLOAD",
                        "parse_status": "unparsed",
                        "filename": "netlist.json" if raw_hw_key == "netlist_file" else "board.kicad_sch",
                        "reason": f"multipart {raw_hw_key} 欄位必須以原始檔案上傳以便解碼前驗證位元組。",
                        "supported_formats": [
                            "KiCad S-Expression 網表 (.net)",
                            "KiCad 6+ 原理圖 (.kicad_sch)",
                            "結構化網表 JSON (netlist.json) multipart UploadFile",
                        ],
                        "follow_up_question": "請以 multipart 檔案欄位上傳原始 UTF-8 KiCad .net／.kicad_sch 或 netlist.json。",
                    },
                )
            raw_bytes = await hw_field.read(MAX_UPLOAD_BYTES + 1)
            if len(raw_bytes) > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Uploaded hardware file exceeds 2 MB limit")
            default_fname = "board.kicad_sch" if raw_hw_key == "schematic_file" else "netlist.json"
            raw_fname = getattr(hw_field, "filename", None) or default_fname
            fname = sanitize_upload_filename(raw_fname, fallback=default_fname)
            mime = (getattr(hw_field, "content_type", None) or "").lower()
            try:
                text = validate_raw_multipart_upload(
                    raw_bytes,
                    filename=raw_fname,
                    content_type=mime,
                    field_kind="hardware",
                )
            except UploadRejectedError as err:
                raise HTTPException(status_code=err.status_code, detail=err.to_http_detail()) from err

            fname_l = raw_fname.strip().lower()
            # Explicit extension & explicit schematic_file field ALWAYS win over content sniffing!
            if raw_hw_key == "schematic_file" or fname_l.endswith(".kicad_sch"):
                mp_kind, mp_status = "kicad_sch", "parsed"
            elif fname_l.endswith(".net"):
                mp_kind, mp_status = "netlist", "parsed"
            elif fname_l.endswith(".json"):
                mp_kind, mp_status = "netlist", "parsed"
            elif fname_l.endswith(".csv"):
                mp_kind, mp_status = ("bom", "parsed") if looks_like_bom_csv(text) else ("schematic", "unparsed")
            elif looks_like_kicad_netlist(text):
                mp_kind, mp_status = "netlist", "parsed"
            elif looks_like_kicad_schematic(text):
                mp_kind, mp_status = "kicad_sch", "parsed"
            elif raw_hw_key == "netlist_file" or "json" in mime:
                mp_kind, mp_status = "netlist", "parsed"
            else:
                mp_kind, mp_status = "schematic", "unparsed"

            hw_files.append(
                {
                    "name": fname,
                    "kind": mp_kind,
                    "content": text,
                    "parse_status": mp_status,
                    "provenance": "multipart_upload",
                }
            )
            hw_identities.append(_hw_file_identity(raw_fname))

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
            bom_raw_fname = getattr(bom_field, "filename", None) or "bom.csv"
            bom_fname = sanitize_upload_filename(bom_raw_fname, fallback="bom.csv")
            bom_mime = (getattr(bom_field, "content_type", None) or "").lower()
            try:
                bom_text = validate_raw_multipart_upload(
                    raw_bom_bytes,
                    filename=bom_raw_fname,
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
            hw_identities.append(_hw_file_identity(bom_raw_fname))

        if hw_files:
            data["hardware_files"] = hw_files

        try:
            return EvidenceUpdateRequest.model_validate(data), hw_identities
        except ValidationError as exc:
            # Never reflect raw over-length paths/tokens via Pydantic `input` field in HTTP 422 details!
            raise HTTPException(status_code=422, detail=exc.errors(include_input=False)) from exc

    try:
        raw_body = await request.json()
    except (ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=422, detail="Invalid JSON request body") from exc
    try:
        parsed_req = EvidenceUpdateRequest.model_validate(raw_body)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors(include_input=False)) from exc
    # Security invariant: NEVER trust client-declared provenance on JSON requests!
    # Only genuine multipart UploadFile fields parsed above receive server-assigned "multipart_upload".
    json_hw_identities = [_hw_file_identity(hf.name) for hf in parsed_req.hardware_files]
    if parsed_req.hardware_files:
        parsed_req = parsed_req.model_copy(
            update={
                "hardware_files": [
                    hf.model_copy(update={"provenance": "json_hardware_file"})
                    for hf in parsed_req.hardware_files
                ]
            }
        )
    return parsed_req, json_hw_identities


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
        payload, hw_identities = await _parse_evidence_payload(request)

        # Validate JSON waveform inputs & nested lossy/NUL characters before parsing
        try:
            validate_json_waveform_payload(
                filename=payload.waveform_filename,
                waveform_csv=payload.waveform_csv,
                waveform_summary=payload.waveform_summary,
            )
        except UploadRejectedError as err:
            raise HTTPException(status_code=err.status_code, detail=err.to_http_detail()) from err

        safe_wf_filename = sanitize_upload_filename(payload.waveform_filename, fallback="waveform.csv")
        sanitized_wf_summary = (
            payload.waveform_summary.model_copy(
                update={"filename": sanitize_upload_filename(payload.waveform_summary.filename, fallback="waveform.csv")}
            )
            if payload.waveform_summary is not None
            else None
        )

        if sanitized_wf_summary is not None and contains_lossy_or_nul(sanitized_wf_summary.model_dump()):
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "UNPARSABLE_UPLOAD_ENCODING",
                    "parse_status": "unparsed",
                    "filename": sanitized_wf_summary.filename,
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
            existing_sch_ids: set[str] = set()
            try:
                existing_snap = store.get(project_id)
                existing_sch_ids = {
                    _hw_merge_key(item)[1]
                    for item in existing_snap.get("hardware_files", [])
                    if isinstance(item, dict)
                    and str(item.get("kind", "")).strip().lower() == "kicad_sch"
                    and item.get("parse_status") == "parsed"
                }
            except KeyError:
                existing_sch_ids = set()
            parsed_sch_ids_live = set(existing_sch_ids)
            sch_parse_calls = 0
            hw_status_merge_keys: list[tuple[str, str]] = []
            for hf_idx, hf in enumerate(payload.hardware_files):
                file_id = hw_identities[hf_idx] if hf_idx < len(hw_identities) else _hw_file_identity(hf.name)
                classified = classify_json_hardware_file(hf)
                safe_hf_name = classified["name"]
                eff_kind = classified["kind"]
                p_status = classified["parse_status"]
                prov = hf.provenance or "json_hardware_file"
                clean_content: str | None = None
                status_msg = classified["warning"] or ("結構化網表已驗證" if p_status == "parsed" else "未解析（無內容）")
                if classified.get("allow_kicad_net_parse") and hf.content is not None:
                    parsed_knet = parse_kicad_netlist(hf.content, filename=safe_hf_name)
                    knet_obj = parsed_knet.get("netlist")
                    knet_warns = [redact_local_paths_and_secrets(w).text for w in parsed_knet.get("warnings", [])]
                    cleaned_obj: Any = None
                    rwarns: list[str] = []
                    if parsed_knet.get("valid") and isinstance(knet_obj, dict) and not contains_lossy_or_nul(knet_obj):
                        cleaned_obj, _, rwarns = redact_json_object(knet_obj)
                    if (
                        not parsed_knet.get("valid")
                        or not isinstance(cleaned_obj, dict)
                        or contains_lossy_or_nul(cleaned_obj)
                        or not _has_complete_kicad_net_topology(cleaned_obj)
                    ):
                        fail_reason = knet_warns[0] if knet_warns else f"KiCad 網表 {safe_hf_name} 缺少有效 components 或 nets 拓撲，已標記為 unparsed。"
                        if prov == "multipart_upload":
                            raise HTTPException(
                                status_code=422,
                                detail={
                                    "code": "UNPARSABLE_KICAD_NETLIST",
                                    "parse_status": "unparsed",
                                    "filename": safe_hf_name,
                                    "reason": redact_local_paths_and_secrets(fail_reason).text,
                                    "supported_formats": ["KiCad S-Expression 網表 (.net)", "結構化網表 JSON (netlist.json)"],
                                    "follow_up_question": "請確認於 KiCad Eeschema 透過 File -> Export -> Netlist 匯出完整 .net（含元件與連線網路），或改傳結構化 netlist.json。",
                                },
                            )
                        p_status = "unparsed"
                        clean_content = None
                        status_msg = fail_reason
                        hw_format_warns.append(fail_reason)
                        if "q_upload_hw_format" not in seen_fq_ids:
                            seen_fq_ids.add("q_upload_hw_format")
                            hw_follow_ups.append(
                                FollowUpQuestion(
                                    id="q_upload_hw_format",
                                    question=f"KiCad 網表 {safe_hf_name} 缺少有效元件或網路連線，請重新從 KiCad 匯出完整 .net 網表或改傳 netlist.json。",
                                    why_needed="未含有效拓撲的網表不能支持電氣規則判定（維持 PENDING）。",
                                    suggested_options=["重新於 KiCad 匯出 .net 網表", "上傳結構化 netlist.json", "於問答區填寫 SDO 與上拉阻值"],
                                    target_layer=2,
                                ).model_dump()
                            )
                    else:
                        hw_format_warns.extend(knet_warns)
                        clean_content = json.dumps(cleaned_obj, ensure_ascii=False)
                        hw_red_warns.extend(rwarns)
                        p_status = "parsed"
                        eff_kind = "netlist"
                        status_msg = (
                            f"KiCad 網表 .net 已驗證（{parsed_knet.get('components_count', 0)} 個元件、"
                            f"{parsed_knet.get('nets_count', 0)} 條網路）"
                        )
                elif classified.get("allow_kicad_sch_parse") and hf.content is not None:
                    # Enforce BOTH per-request parse call quota AND cumulative storage cap BEFORE invoking parse_kicad_schematic!
                    over_parse_quota = sch_parse_calls >= MAX_KICAD_SCH_FILES
                    over_storage_cap = file_id not in parsed_sch_ids_live and len(parsed_sch_ids_live) >= MAX_KICAD_SCH_FILES
                    if over_parse_quota or over_storage_cap:
                        p_status = "unparsed"
                        clean_content = None
                        status_msg = f"KiCad 原理圖檔案數量／單次解析次數已達上限（{MAX_KICAD_SCH_FILES} 份），額外檔案 {safe_hf_name} 已在解析前標記為 unparsed。"
                        hw_format_warns.append(status_msg)
                    else:
                        sch_parse_calls += 1
                        parsed_ksch = parse_kicad_schematic(hf.content, filename=safe_hf_name, provenance=prov)
                        ksch_warns = [redact_local_paths_and_secrets(w).text for w in parsed_ksch.get("warnings", [])]
                        if not parsed_ksch.get("valid") or contains_lossy_or_nul(parsed_ksch):
                            fail_reason = ksch_warns[0] if ksch_warns else f"KiCad 原理圖 {safe_hf_name} 未包含有效已編號元件，已標記為 unparsed。"
                            if prov == "multipart_upload":
                                raise HTTPException(
                                    status_code=422,
                                    detail={
                                        "code": "UNPARSABLE_KICAD_SCHEMATIC",
                                        "parse_status": "unparsed",
                                        "filename": safe_hf_name,
                                        "reason": redact_local_paths_and_secrets(fail_reason).text,
                                        "supported_formats": ["KiCad 6+ 原理圖 (.kicad_sch)", "KiCad S-Expression 網表 (.net)"],
                                        "follow_up_question": "請確認上傳有效的 KiCad 6+ .kicad_sch（已完成元件編號 Annotate），或於 KiCad 匯出 .net 網表取得完整連線拓撲。",
                                    },
                                )
                            p_status = "unparsed"
                            clean_content = None
                            status_msg = fail_reason
                            hw_format_warns.append(fail_reason)
                            if "q_upload_hw_format" not in seen_fq_ids:
                                seen_fq_ids.add("q_upload_hw_format")
                                hw_follow_ups.append(
                                    FollowUpQuestion(
                                        id="q_upload_hw_format",
                                        question=f"KiCad 原理圖 {safe_hf_name} 未含有效已編號元件，請上傳完整 KiCad 6+ .kicad_sch 或匯出 .net 網表。",
                                        why_needed="空白或未完成編號的原理圖無法提供可靠元件清單（物理判定維持 PENDING）。",
                                        suggested_options=["重新上傳已編號的 .kicad_sch", "於 KiCad 匯出 .net 網表", "上傳結構化 netlist.json"],
                                        target_layer=2,
                                    ).model_dump()
                                )
                        else:
                            parsed_sch_ids_live.add(file_id)
                            hw_format_warns.extend(ksch_warns)
                            canonical_sch = {
                                "source_format": "kicad_sch",
                                "source_name": safe_hf_name,
                                "entries": parsed_ksch["entries"],
                                "designator_count": parsed_ksch["designator_count"],
                                "power_rails": parsed_ksch["power_rails"],
                                "net_labels": parsed_ksch["net_labels"],
                                "duplicate_conflicts": parsed_ksch["duplicate_conflicts"],
                                "warnings": ksch_warns,
                            }
                            cleaned_sch, _, rwarns = redact_json_object(canonical_sch)
                            clean_content = json.dumps(cleaned_sch, ensure_ascii=False)
                            hw_red_warns.extend(rwarns)
                            p_status = "parsed"
                            eff_kind = "kicad_sch"
                            status_msg = (
                                f"KiCad 原理圖已驗證（{parsed_ksch['designator_count']} 個元件、"
                                f"{len(parsed_ksch['net_labels'])} 個網路標籤；不含腳位對網路連線拓撲，建議另匯出 .net）"
                            )
                elif classified.get("allow_bom_parse") and hf.content is not None:
                    parsed_bom = parse_jlc_bom_csv(hf.content, filename=safe_hf_name, provenance=prov)
                    hw_format_warns.extend([redact_local_paths_and_secrets(w).text for w in parsed_bom["warnings"]])
                    if parsed_bom["valid"]:
                        red_bom = redact_sensitive_text(hf.content)
                        clean_content = red_bom.text
                        hw_red_warns.extend(red_bom.warnings)
                        p_status = "parsed"
                        status_msg = f"嘉立創／EasyEDA／KiCad BOM CSV 已驗證（{parsed_bom['designator_count']} 個位號）"
                    else:
                        p_status = "unparsed"
                        clean_content = None
                        status_msg = parsed_bom["warnings"][0] if parsed_bom["warnings"] else f"BOM 檔案 {safe_hf_name} 無法解析。"
                        if "q_upload_hw_format" not in seen_fq_ids:
                            seen_fq_ids.add("q_upload_hw_format")
                            hw_follow_ups.append(
                                FollowUpQuestion(
                                    id="q_upload_hw_format",
                                    question=f"BOM 檔案 {safe_hf_name} 格式或表頭無法安全解析，請於嘉立創 EDA 重新匯出含 Designator 與 Comment/Value 欄位的 UTF-8 BOM CSV。",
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
                        raise HTTPException(status_code=422, detail=f"Invalid JSON hardware file '{safe_hf_name}': {exc}") from exc
                    if contains_lossy_or_nul(raw_parsed_obj):
                        p_status = "unparsed"
                        clean_content = None
                        status_msg = f"硬體檔 {safe_hf_name} 解碼後含 NUL 或 U+FFFD 取代字元，已標記為 unparsed 且未納入電路分析。"
                        hw_format_warns.append(status_msg)
                        if "q_upload_hw_format" not in seen_fq_ids:
                            seen_fq_ids.add("q_upload_hw_format")
                            hw_follow_ups.append(
                                FollowUpQuestion(
                                    id="q_upload_hw_format",
                                    question=f"檔案 {safe_hf_name} 解碼後含異常取代字元，請重新上傳有效 UTF-8 結構化 netlist.json。",
                                    why_needed="避免有損解碼或跳脫 NUL／U+FFFD 字元產生錯誤的網表與電氣結論（維持 PENDING）。",
                                    suggested_options=["重新上傳有效 netlist.json", "於問答區填寫 SDO 與上拉阻值"],
                                    target_layer=2,
                                ).model_dump()
                            )
                    elif not has_netlist_topology(raw_parsed_obj):
                        # Valid JSON lacking valid components/nets topology MUST stay unparsed and never elevate Layer 2
                        p_status = "unparsed"
                        clean_content = None
                        status_msg = f"硬體檔 {safe_hf_name} 缺少有效 components 或 nets 拓撲，已標記為 unparsed。"
                        hw_format_warns.append(status_msg)
                        if "q_upload_hw_format" not in seen_fq_ids:
                            seen_fq_ids.add("q_upload_hw_format")
                            hw_follow_ups.append(
                                FollowUpQuestion(
                                    id="q_upload_hw_format",
                                    question=f"檔案 {safe_hf_name} 缺少 components／nets 拓撲，請上傳完整 netlist.json 或於問答區補充接線。",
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
                    # Reject empty/whitespace-only multipart KiCad .net / .kicad_sch uploads consistently with HTTP 422!
                    if prov == "multipart_upload" and (
                        hf.name.lower().endswith((".net", ".kicad_sch")) or eff_kind == "kicad_sch"
                    ):
                        is_sch_empty = hf.name.lower().endswith(".kicad_sch") or eff_kind == "kicad_sch"
                        raise HTTPException(
                            status_code=422,
                            detail={
                                "code": "UNPARSABLE_KICAD_SCHEMATIC" if is_sch_empty else "UNPARSABLE_KICAD_NETLIST",
                                "parse_status": "unparsed",
                                "filename": safe_hf_name,
                                "reason": redact_local_paths_and_secrets(status_msg).text,
                                "supported_formats": (
                                    ["KiCad 6+ 原理圖 (.kicad_sch)", "KiCad S-Expression 網表 (.net)"]
                                    if is_sch_empty
                                    else ["KiCad S-Expression 網表 (.net)", "結構化網表 JSON (netlist.json)"]
                                ),
                                "follow_up_question": "請上傳非空白且包含有效元件／網路拓撲的 KiCad 檔案。",
                            },
                        )
                    if classified["warning"]:
                        hw_format_warns.append(redact_local_paths_and_secrets(classified["warning"]).text)
                    if classified["follow_up"] is not None and classified["follow_up"].id not in seen_fq_ids:
                        seen_fq_ids.add(classified["follow_up"].id)
                        hw_follow_ups.append(classified["follow_up"].model_dump())

                safe_status_msg = redact_local_paths_and_secrets(status_msg).text
                incoming_hw.append(
                    {
                        "name": safe_hf_name,
                        "file_identity": file_id,
                        "kind": eff_kind,
                        "content": clean_content,
                        "parse_status": p_status,
                        "provenance": prov,
                    }
                )
                hw_status_merge_keys.append((str(eff_kind).strip().lower(), file_id))
                hw_file_statuses.append(
                    {
                        "name": safe_hf_name,
                        "kind": eff_kind,
                        "parse_status": p_status,
                        "message": safe_status_msg,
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
                filename=safe_wf_filename,
                vdd_v=vdd_v,
                i2c_spec_limit_ns=spec_limit_ns,
            )
            if parsed_wf is None:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "UNPARSABLE_WAVEFORM_CSV",
                        "parse_status": "unparsed",
                        "filename": safe_wf_filename,
                        "reason": redact_local_paths_and_secrets("; ".join(parse_warns) or "上傳的 CSV 無法解析為有效類比取樣波形。").text,
                        "supported_formats": ["3 欄類比示波器 CSV (.csv)"],
                        "follow_up_question": "請以 multipart 上傳包含至少 10 列數值取樣的 3 欄類比示波器 CSV。",
                    },
                )
            new_wf_warns = [redact_local_paths_and_secrets(w).text for w in parse_warns]
            refreshed_csv = refresh_waveform_i2c_badges(
                parsed_wf,
                vdd_v=vdd_v,
                i2c_spec_limit_ns=spec_limit_ns,
                domain_hint=project_domain_hint,
            )
            new_wf_dict = refreshed_csv.model_dump(exclude_none=True)
        elif sanitized_wf_summary is not None:
            has_new_wf_attempt = True
            wf_check = analyze_waveform_metrics(
                sanitized_wf_summary,
                vdd_v=vdd_v,
                domain_hint=project_domain_hint,
            )
            new_wf_warns = [redact_local_paths_and_secrets(w).text for w in wf_check.get("warnings", [])]
            if wf_check.get("has_waveform"):
                if _waveform_has_raw_samples(sanitized_wf_summary):
                    # Sampled waveform_summary: recompute UM10204 badges server-side (samples remain intact)
                    refreshed_summary = refresh_waveform_i2c_badges(
                        sanitized_wf_summary,
                        vdd_v=vdd_v,
                        i2c_spec_limit_ns=spec_limit_ns,
                        domain_hint=project_domain_hint,
                    )
                    new_wf_dict = refreshed_summary.model_dump(exclude_none=True)
                else:
                    # Sample-less summary: keep original summary metrics intact for /analyze while GET /waveform computes honest warn badges dynamically
                    new_wf_dict = sanitized_wf_summary.model_dump(exclude_none=True)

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
            for st, mk in zip(hw_file_statuses, hw_status_merge_keys):
                if mk in merge_status_overrides:
                    st["parse_status"] = "unparsed"
                    st["message"] = merge_status_overrides[mk]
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
