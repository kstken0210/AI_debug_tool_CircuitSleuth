"""FastAPI REST Contract, Multipart Upload, TS Optional Serialization, CORS, Concurrency & Persistence Tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from context import store as store_mod
from context.store import ProjectStore
from main import create_app
from tests.test_i2c_pipeline import I2C_FAULT_CODE, I2C_FAULT_NETLIST, make_i2c_csv


def _in_memory_client() -> TestClient:
    return TestClient(create_app(state_file=None))


def test_health_and_demo_presets() -> None:
    client = _in_memory_client()
    r_health = client.get("/health")
    assert r_health.status_code == 200
    body = r_health.json()
    assert body["status"] == "ok"
    assert body["service"] == "circuitsleuth-backend"
    assert "api_key_configured" in body["llm_runtime"]

    r_presets = client.get("/api/demo/presets")
    assert r_presets.status_code == 200
    presets = r_presets.json()["presets"]
    assert len(presets) == 4
    assert {p["id"] for p in presets} == {
        "zone_a_i2c_dual_fault",
        "zone_b_pinmap_gpio34",
        "zone_c_can_missing_term",
        "zone_d_mosfet_irf540n",
    }


def test_frontend_api_client_full_layer1_2_3_lifecycle_and_no_null_optionals() -> None:
    client = _in_memory_client()
    code_with_secret = '#define WIFI_PASS "super_secret_pw"\n' + I2C_FAULT_CODE

    r_create = client.post(
        "/api/projects",
        json={
            "title": "Zone A I2C BME280 實測",
            "symptom": "BME280 not detected, I2C 無回應",
            "code_filename": "src/main.cpp",
            "code_content": code_with_secret,
            "firmware_files": [{"path": "src/main.cpp", "content": code_with_secret, "language": "cpp"}],
            "board_type": "CircuitSleuth Fault Board v1.0",
        },
    )
    assert r_create.status_code == 200
    created = r_create.json()
    pid = created["project_id"]
    assert created["id"] == pid and created["current_layer"] == 1 and created["redaction_count"] >= 1

    stored_fw = client.app.state.store.get(pid)["firmware_files"][0]["content"]
    assert "super_secret_pw" not in stored_fw and "[REDACTED_SECRET]" in stored_fw

    # Layer 1 analyze: optional TS fields must be omitted (not serialized as null!)
    r_l1 = client.post(f"/api/projects/{pid}/analyze")
    assert r_l1.status_code == 200
    rep1 = r_l1.json()
    assert rep1["current_layer"] == 1 and rep1["evidence_strength"] == "Low" and rep1["mode"] == "live"
    for item in rep1["deterministic_findings"]:
        assert all(v is not None for v in item.values())
    for act in rep1["recommended_actions"]:
        assert all(v is not None for v in act.values())

    # Layer 2 JSON patch (with sensitive netlist key to verify key-based redaction)
    netlist_with_secret = {**I2C_FAULT_NETLIST, "wifi_password": "HiddenBoardPassword"}
    r_ev2 = client.post(
        f"/api/projects/{pid}/evidence",
        json={
            "qa_answers": {"q_sdo_pullup": "SDO=GND (0x76), 47k pull-up"},
            "hardware_files": [
                {"name": "netlist.json", "kind": "netlist", "content": None},
                {"name": "fault_board_v1.kicad_sch", "kind": "schematic", "content": None},
            ],
            "netlist_json": netlist_with_secret,
            "manual_measurements": [
                {"id": "mm1", "node": "TP_3V3", "metric": "DC Voltage", "value": "3.30", "unit": "V", "instrument": "Multimeter"}
            ],
        },
    )
    assert r_ev2.status_code == 200 and r_ev2.json()["current_layer"] == 2
    assert client.app.state.store.get(pid)["netlist_json"]["wifi_password"] == "[REDACTED_SECRET]"

    r_l2 = client.post(f"/api/projects/{pid}/analyze")
    assert r_l2.status_code == 200 and r_l2.json()["evidence_strength"] == "Medium"

    # Layer 3 evidence patch with genuine UM10204 fault CSV (tau=2.5us)
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)
    r_ev3 = client.post(
        f"/api/projects/{pid}/evidence",
        json={"waveform_csv": fault_csv, "waveform_filename": "waveform_fault.csv"},
    )
    assert r_ev3.status_code == 200 and r_ev3.json()["current_layer"] == 3 and r_ev3.json()["has_waveform"] is True

    r_l3 = client.post(f"/api/projects/{pid}/analyze")
    assert r_l3.status_code == 200
    rep3 = r_l3.json()
    assert rep3["current_layer"] == 3 and rep3["evidence_strength"] == "High"
    assert any(f["rule"] == "i2c_rise_time_check" and f["status"] == "FAIL" for f in rep3["deterministic_findings"])
    assert any(f["rule"] == "i2c_address_check" and f["status"] == "MISMATCH" for f in rep3["deterministic_findings"])

    # Regression (Major 4c): max_points strictly enforced (<= 1000, never 1001; <= 120, never 121!)
    r_wf_1000 = client.get(f"/api/projects/{pid}/waveform?max_points=1000")
    assert r_wf_1000.status_code == 200
    wf1000 = r_wf_1000.json()
    assert wf1000["sample_count"] > 1000
    assert len(wf1000["time_us"]) <= 1000
    assert all(len(ch["values"]) == len(wf1000["time_us"]) for ch in wf1000["channels"])

    r_wf_120 = client.get(f"/api/projects/{pid}/waveform?max_points=120")
    assert r_wf_120.status_code == 200
    assert len(r_wf_120.json()["time_us"]) <= 120

    r_dbg = client.get(f"/api/projects/{pid}/pipeline-debug")
    assert r_dbg.status_code == 200 and r_dbg.json()["validator_passed"] is True


def test_multipart_evidence_upload_and_empty_waveform_guard() -> None:
    # Regression (Major 4b): /evidence supports multipart/form-data file uploads cleanly (never 422!)
    client = _in_memory_client()
    pid = client.post(
        "/api/projects",
        json={"title": "Multipart Demo", "symptom": "BME280 no response", "code_content": I2C_FAULT_CODE},
    ).json()["project_id"]

    # Empty waveform summary via JSON must NOT elevate to Layer 3
    r_empty = client.post(
        f"/api/projects/{pid}/evidence",
        json={"waveform_summary": {"filename": "empty.csv", "domain": "i2c"}},
    )
    assert r_empty.status_code == 200
    assert r_empty.json()["current_layer"] == 1
    assert r_empty.json()["has_waveform"] is False

    # Upload netlist.json (with secret api_key!) + waveform_fault.csv via multipart/form-data
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)
    secret_netlist = {**I2C_FAULT_NETLIST, "api_key": "MultipartRawSecretKey"}
    r_mp = client.post(
        f"/api/projects/{pid}/evidence",
        data={"qa_answers": json.dumps({"sdo": "SDO=GND (0x76)"})},
        files={
            "netlist_file": ("netlist.json", json.dumps(secret_netlist).encode("utf-8"), "application/json"),
            "waveform_csv": ("waveform_fault.csv", fault_csv.encode("utf-8"), "text/csv"),
        },
    )
    assert r_mp.status_code == 200
    assert r_mp.json()["current_layer"] == 3 and r_mp.json()["has_waveform"] is True
    stored_hw_content = client.app.state.store.get(pid)["hardware_files"][0]["content"]
    assert "MultipartRawSecretKey" not in stored_hw_content
    assert "[REDACTED_SECRET]" in stored_hw_content

    # Round 3 C1: UTF-8 BOM string netlist_json & BOM multipart .json MUST redact secrets; invalid JSON returns 422!
    bom_str_nl = "\ufeff" + json.dumps({**I2C_FAULT_NETLIST, "api_key": "BomStringRawSecret"})
    r_str_nl = client.post(f"/api/projects/{pid}/evidence", json={"netlist_json": bom_str_nl})
    assert r_str_nl.status_code == 200
    stored_str_nl = client.app.state.store.get(pid)["netlist_json"]
    assert "BomStringRawSecret" not in str(stored_str_nl) and "[REDACTED_SECRET]" in str(stored_str_nl)

    bom_mp_bytes = ("\ufeff" + json.dumps({**I2C_FAULT_NETLIST, "api_key": "BomMultipartRawSecret"})).encode("utf-8")
    r_bom_mp = client.post(
        f"/api/projects/{pid}/evidence",
        files={"netlist_file": ("bom_netlist.json", bom_mp_bytes, "application/json")},
    )
    assert r_bom_mp.status_code == 200
    assert "BomMultipartRawSecret" not in client.app.state.store.get(pid)["hardware_files"][0]["content"]

    r_bad_json = client.post(f"/api/projects/{pid}/evidence", json={"netlist_json": "{unparseable json"})
    assert r_bad_json.status_code == 422

    # Round 4 C1: multipart application/json WITHOUT .json filename suffix MUST STILL reject invalid JSON with 422!
    r_bad_mime_json = client.post(
        f"/api/projects/{pid}/evidence",
        files={"hardware_file": ("board_export", b"{not valid json", "application/json")},
    )
    assert r_bad_mime_json.status_code == 422

    # Round 4 M2: upload 3.3V peak waveform FIRST, THEN upload 5.0V netlist SECOND -> stored waveform badge refreshes to fail!
    pid_order = client.post(
        "/api/projects",
        json={"title": "Order Sync", "symptom": "I2C 5V later", "code_content": I2C_FAULT_CODE.replace("100000", "400000")},
    ).json()["project_id"]
    csv_3v3 = make_i2c_csv(0x76, ack=True, tau_us=0.08, vdd=3.3)
    assert client.post(
        f"/api/projects/{pid_order}/evidence",
        json={"waveform_csv": csv_3v3, "waveform_filename": "wf_first.csv"},
    ).status_code == 200
    assert client.post(
        f"/api/projects/{pid_order}/evidence",
        json={"netlist_json": {**I2C_FAULT_NETLIST, "vcc_v": 5.0}},
    ).status_code == 200
    wf_refreshed = client.get(f"/api/projects/{pid_order}/waveform").json()
    assert wf_refreshed["is_fault"] is True and any(m["status"] == "fail" for m in wf_refreshed["metrics"])
    rep_order = client.post(f"/api/projects/{pid_order}/analyze").json()
    assert next(f for f in rep_order["deterministic_findings"] if f["rule"] == "i2c_rise_time_check")["status"] == "FAIL"

    # Round 3 M2: 400 kHz + VDD 5.0V string netlist + 3.3V peak CSV -> BOTH waveform badge and solver FAIL!
    pid_5v = client.post(
        "/api/projects",
        json={"title": "5V String NL", "symptom": "I2C 5V test", "code_content": I2C_FAULT_CODE.replace("100000", "400000")},
    ).json()["project_id"]
    nl_5v_str = json.dumps({**I2C_FAULT_NETLIST, "vcc_v": 5.0})
    csv_3v3 = make_i2c_csv(0x76, ack=True, tau_us=0.08, vdd=3.3)
    assert client.post(
        f"/api/projects/{pid_5v}/evidence",
        json={"netlist_json": nl_5v_str, "waveform_csv": csv_3v3, "waveform_filename": "peak3v3_on_5v.csv"},
    ).status_code == 200
    wf_5v = client.get(f"/api/projects/{pid_5v}/waveform").json()
    assert wf_5v["is_fault"] is True
    assert any(m["status"] == "fail" for m in wf_5v["metrics"])
    rep_5v = client.post(f"/api/projects/{pid_5v}/analyze").json()
    assert next(f for f in rep_5v["deterministic_findings"] if f["rule"] == "i2c_rise_time_check")["status"] == "FAIL"

    rep = client.post(f"/api/projects/{pid}/analyze").json()
    assert rep["current_layer"] == 3 and rep["evidence_strength"] == "High"


def test_400khz_waveform_badge_and_solver_agree_and_stale_analyze_does_not_overwrite_layer3(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Regression (Round 2 M2): 400 kHz project with ~593 ns rise time -> BOTH waveform badge and solver report FAIL!
    client = _in_memory_client()
    code_400k = I2C_FAULT_CODE.replace("100000", "400000").replace("0x77", "0x76")
    pid = client.post(
        "/api/projects",
        json={"title": "400kHz Sync", "symptom": "BME280 fast mode", "code_content": code_400k},
    ).json()["project_id"]
    csv_593ns = make_i2c_csv(0x76, ack=True, tau_us=0.7)
    r_ev = client.post(
        f"/api/projects/{pid}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": csv_593ns, "waveform_filename": "fast_593ns.csv"},
    )
    assert r_ev.status_code == 200
    wf_body = client.get(f"/api/projects/{pid}/waveform").json()
    rise_badge = next(m for m in wf_body["metrics"] if "上升" in m["label"])
    assert rise_badge["status"] == "fail"
    rep = client.post(f"/api/projects/{pid}/analyze").json()
    assert next(f for f in rep["deterministic_findings"] if f["rule"] == "i2c_rise_time_check")["status"] == "FAIL"

    # Regression (Round 2 M6): stale /analyze snapshot MUST NOT overwrite concurrent newer Layer 3 evidence!
    pid2 = client.post(
        "/api/projects",
        json={"title": "Stale Race", "symptom": "BME280 no response", "code_content": I2C_FAULT_CODE},
    ).json()["project_id"]
    client.post(f"/api/projects/{pid2}/evidence", json={"netlist_json": I2C_FAULT_NETLIST})

    from api import projects as projects_mod

    orig_run = projects_mod.run_project_analysis

    def _interleaved_run(cur: dict) -> tuple:
        # Simulate newer Layer 3 waveform arriving while Layer 2 /analyze is in flight
        client.post(
            f"/api/projects/{pid2}/evidence",
            json={"waveform_csv": csv_593ns, "waveform_filename": "newer_l3.csv"},
        )
        return orig_run(cur)

    monkeypatch.setattr(projects_mod, "run_project_analysis", _interleaved_run)
    r_stale = client.post(f"/api/projects/{pid2}/analyze")
    assert r_stale.status_code == 200 and r_stale.json()["current_layer"] == 2
    assert client.app.state.store.get(pid2)["current_layer"] == 3


def test_archived_only_hardware_file_keeps_layer1() -> None:
    client = _in_memory_client()
    pid = client.post(
        "/api/projects",
        json={"title": "L1 Archive Test", "symptom": "BME280 no response", "code_content": I2C_FAULT_CODE},
    ).json()["project_id"]

    r_ev = client.post(
        f"/api/projects/{pid}/evidence",
        json={"hardware_files": [{"name": "board.kicad_sch", "kind": "schematic", "content": None}]},
    )
    assert r_ev.status_code == 200 and r_ev.json()["current_layer"] == 1
    rep = client.post(f"/api/projects/{pid}/analyze").json()
    assert rep["current_layer"] == 1 and rep["evidence_strength"] == "Low"


def test_cors_allowlist_and_404_guards() -> None:
    client = _in_memory_client()
    r_ok = client.options(
        "/api/projects",
        headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "POST"},
    )
    assert r_ok.headers.get("access-control-allow-origin") == "http://localhost:5173"

    r_evil = client.options(
        "/api/projects",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert r_evil.headers.get("access-control-allow-origin") is None
    assert client.post("/api/projects/proj_deadbeef00/analyze").status_code == 404
    assert client.get("/api/projects/bad_id/waveform").status_code == 404


def test_store_disk_first_rollback_and_concurrent_mutate_no_lost_updates(monkeypatch: pytest.MonkeyPatch) -> None:
    # Regression (Major 6): disk failure MUST NOT leave memory mutated out of sync
    store = ProjectStore(state_file=Path("dummy_never_written.json"))
    monkeypatch.setattr(store_mod, "_atomic_write_json", lambda path, payload: None)
    rec = store.create({"title": "Atomic Rollback", "qa_answers": {"k0": "v0"}})
    pid = rec["project_id"]

    def _boom(path: Path, payload: object) -> None:
        raise OSError("simulated disk full")

    monkeypatch.setattr(store_mod, "_atomic_write_json", _boom)
    with pytest.raises(OSError):
        store.update(pid, {"title": "CorruptedMemory"})
    assert store.get(pid)["title"] == "Atomic Rollback"

    # Concurrent store.mutate calls must preserve every update without lost-update clobbering
    mem_store = ProjectStore(state_file=None)
    p2 = mem_store.create({"title": "Concurrency", "qa_answers": {}})["project_id"]

    def _add_key(idx: int) -> None:
        def _mut(cur: dict) -> dict:
            cur["qa_answers"][f"q{idx}"] = f"ans{idx}"
            return cur

        mem_store.mutate(p2, _mut)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_add_key, range(24)))

    final_qa = mem_store.get(p2)["qa_answers"]
    assert len(final_qa) == 24
    assert all(final_qa[f"q{i}"] == f"ans{i}" for i in range(24))


def test_project_store_atomic_disk_persistence(tmp_path: Path) -> None:
    state_file = tmp_path / "projects.json"
    store1 = ProjectStore(state_file=state_file)
    rec = store1.create({"title": "Persist Test", "current_layer": 1})
    store1.update(rec["project_id"], {"current_layer": 2})

    store2 = ProjectStore(state_file=state_file)
    reloaded = store2.get(rec["project_id"])
    assert reloaded["title"] == "Persist Test"
    assert reloaded["current_layer"] == 2
