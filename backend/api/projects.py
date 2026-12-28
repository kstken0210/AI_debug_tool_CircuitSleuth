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

from analyzers.circuit_analyzer import analyze_circuit
from analyzers.code_analyzer import analyze_firmware
from analyzers.measurement_analyzer import (
    analyze_waveform_metrics,
    downsample_waveform,
    parse_waveform_csv,
    refresh_waveform_i2c_badges,
)
from analyzers.redactor import redact_json_object, redact_json_text_or_object, redact_sensitive_text
from context.schemas import (
    DiagnosisReport,
    EvidenceUpdateRequest,
    FirmwareFileInput,
    HardwareFilePayload,
    ProjectCreateRequest,
    ProjectCreateResponse,
    UniversalWaveform,
)
from context.store import ProjectStore
from engineering.physics import I2C_FAST_MAX_TR_NS, I2C_STANDARD_MAX_TR_NS
from orchestrator.pipeline import run_project_analysis

MAX_UPLOAD_BYTES = 2_000_000


async def _parse_evidence_payload(request: Request) -> EvidenceUpdateRequest:
    """Accept BOTH application/json (frontend apiClient) and multipart/form-data (CSV/netlist file uploads)."""
    content_type = (request.headers.get("content-type") or "").lower()
    if "multipart/form-data" in content_type:
        form = await request.form()
        data: dict[str, Any] = {}
        hw_files: list[dict[str, Any]] = []

        for key in ("qa_answers", "manual_measurements", "netlist_json", "waveform_summary"):
            raw_field = form.get(key)
            if isinstance(raw_field, str) and raw_field.strip():
                try:
                    data[key] = json.loads(raw_field)
                except json.JSONDecodeError as exc:
                    raise HTTPException(status_code=422, detail=f"Invalid JSON in form field '{key}'") from exc

        onboard = form.get("onboard_pullup_confirmed")
        if isinstance(onboard, str) and onboard.strip():
            data["onboard_pullup_confirmed"] = onboard.strip()

        # Handle uploaded waveform CSV file or plain text field
        wf_field = form.get("waveform_csv") or form.get("waveform_file")
        if wf_field is not None:
            if hasattr(wf_field, "read"):
                raw_bytes = await wf_field.read(MAX_UPLOAD_BYTES + 1)
                if len(raw_bytes) > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Uploaded waveform CSV exceeds 2 MB limit")
                data["waveform_csv"] = raw_bytes.decode("utf-8", errors="replace")
                data["waveform_filename"] = getattr(wf_field, "filename", None) or "waveform.csv"
            elif isinstance(wf_field, str):
                data["waveform_csv"] = wf_field

        # Handle uploaded netlist.json / hardware files (honor MIME type application/json even without .json suffix!)
        nl_field = form.get("netlist_file") or form.get("hardware_file")
        if nl_field is not None and hasattr(nl_field, "read"):
            raw_bytes = await nl_field.read(MAX_UPLOAD_BYTES + 1)
            if len(raw_bytes) > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Uploaded hardware file exceeds 2 MB limit")
            fname = getattr(nl_field, "filename", None) or "netlist.json"
            mime = (getattr(nl_field, "content_type", None) or "").lower()
            is_json_upload = (
                form.get("netlist_file") is not None
                or fname.lower().endswith(".json")
                or "json" in mime
            )
            text = raw_bytes.decode("utf-8", errors="replace")
            hw_files.append({"name": fname, "kind": "netlist" if is_json_upload else "schematic", "content": text})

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
        return EvidenceUpdateRequest.model_validate(raw_body)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc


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

        # Parse & redact incoming fields before acquiring the store lock
        incoming_qa_raw = {str(k)[:100]: str(v)[:1000] for k, v in list(payload.qa_answers.items())[:50]}
        incoming_qa, _, qa_red_warns = redact_json_object(incoming_qa_raw)

        incoming_hw: list[dict[str, Any]] | None = None
        hw_red_warns: list[str] = []
        if payload.hardware_files:
            incoming_hw = []
            for hf in payload.hardware_files:
                clean_content = None
                if hf.content is not None:
                    # Share BOM-normalized key-based JSON redaction; reject malformed declared JSON netlists!
                    if hf.kind == "netlist" or hf.name.lower().endswith(".json"):
                        try:
                            cleaned, _, rwarns = redact_json_text_or_object(hf.content, strict_json=True)
                        except ValueError as exc:
                            raise HTTPException(status_code=422, detail=f"Invalid JSON hardware file '{hf.name}': {exc}") from exc
                        clean_content = cleaned if isinstance(cleaned, str) else json.dumps(cleaned, ensure_ascii=False)
                        hw_red_warns.extend(rwarns)
                    else:
                        red_h = redact_sensitive_text(hf.content)
                        clean_content = red_h.text
                        hw_red_warns.extend(red_h.warnings)
                incoming_hw.append({"name": hf.name, "kind": hf.kind, "content": clean_content})

        incoming_netlist: Any = None
        has_new_netlist = payload.netlist_json is not None
        nl_red_warns: list[str] = []
        if has_new_netlist:
            try:
                incoming_netlist, _, nl_red_warns = redact_json_text_or_object(payload.netlist_json, strict_json=True)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=f"Invalid netlist_json: {exc}") from exc

        incoming_meas = [m.model_dump() for m in payload.manual_measurements] if payload.manual_measurements else None

        # Derive current project's VDD & I2C clock mode via the EXACT same analyzers used by pipeline.py!
        try:
            snap = store.get(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        fw_models = [FirmwareFileInput.model_validate(f) for f in snap.get("firmware_files", [])]
        fw_peek = analyze_firmware(fw_models, symptom=str(snap.get("symptom", "")))
        clk_hz = fw_peek.get("i2c_clock_hz")
        spec_limit_ns = (
            I2C_FAST_MAX_TR_NS
            if (isinstance(clk_hz, int) and clk_hz > 100_000 and not fw_peek.get("clock_unit_invalid"))
            else I2C_STANDARD_MAX_TR_NS
        )
        eff_hw_models = [
            HardwareFilePayload.model_validate(h)
            for h in (incoming_hw if incoming_hw is not None else snap.get("hardware_files", []))
        ]
        eff_nl = incoming_netlist if has_new_netlist else snap.get("netlist_json")
        eff_qa = dict(snap.get("qa_answers", {}))
        eff_qa.update(incoming_qa)
        circuit_peek = analyze_circuit(hardware_files=eff_hw_models, netlist_json=eff_nl, qa_answers=eff_qa)
        vdd_v = float(circuit_peek.get("vcc_v") or 3.3)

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
            new_wf_warns = list(parse_warns)
            if parsed_wf is not None:
                new_wf_dict = parsed_wf.model_dump(exclude_none=True)
        elif payload.waveform_summary is not None:
            has_new_wf_attempt = True
            wf_check = analyze_waveform_metrics(payload.waveform_summary, vdd_v=vdd_v)
            if wf_check.get("has_waveform"):
                new_wf_dict = payload.waveform_summary.model_dump(exclude_none=True)
            else:
                new_wf_warns = list(wf_check.get("warnings", []))

        def _merge(cur: dict[str, Any]) -> dict[str, Any]:
            qa_merged = dict(cur.get("qa_answers", {}))
            qa_merged.update(incoming_qa)

            red_warnings = list(cur.get("redaction_warnings", [])) + qa_red_warns + hw_red_warns + nl_red_warns
            hw_files = incoming_hw if incoming_hw is not None else list(cur.get("hardware_files", []))
            netlist_val = incoming_netlist if has_new_netlist else cur.get("netlist_json")
            manual_meas = incoming_meas if incoming_meas is not None else list(cur.get("manual_measurements", []))

            wf_dict = cur.get("waveform")
            wf_warnings = list(cur.get("waveform_warnings", []))
            if has_new_wf_attempt:
                wf_warnings = list(new_wf_warns)
                if new_wf_dict is not None:
                    wf_dict = new_wf_dict
            elif isinstance(wf_dict, dict):
                # Re-evaluate stored waveform I2C badges whenever updated netlist/VDD evidence arrives later
                merged_hw_models = [HardwareFilePayload.model_validate(h) for h in hw_files]
                merged_circuit = analyze_circuit(
                    hardware_files=merged_hw_models,
                    netlist_json=netlist_val,
                    qa_answers=qa_merged,
                )
                merged_vdd = float(merged_circuit.get("vcc_v") or 3.3)
                refreshed = refresh_waveform_i2c_badges(
                    UniversalWaveform.model_validate(wf_dict),
                    vdd_v=merged_vdd,
                    i2c_spec_limit_ns=spec_limit_ns,
                )
                wf_dict = refreshed.model_dump(exclude_none=True)

            onboard = payload.onboard_pullup_confirmed or cur.get("onboard_pullup_confirmed", "unknown")
            has_substantive_hw = any(bool(h.get("content")) for h in hw_files)
            has_valid_nl = bool(
                (isinstance(netlist_val, dict) and (netlist_val.get("components") or netlist_val.get("nets")))
                or (isinstance(netlist_val, str) and netlist_val.strip())
            )
            layer = 3 if wf_dict is not None else (2 if (qa_merged or has_substantive_hw or has_valid_nl or manual_meas) else 1)

            cur.update(
                {
                    "qa_answers": qa_merged,
                    "hardware_files": hw_files,
                    "netlist_json": netlist_val,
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

        return {
            "project_id": project_id,
            "current_layer": updated["current_layer"],
            "has_waveform": updated.get("waveform") is not None,
            "warnings": updated.get("waveform_warnings", []),
        }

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
        return downsample_waveform(UniversalWaveform.model_validate(wf_raw), max_points=max_points)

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
