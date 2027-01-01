"""[B24] Comprehensive Tests for KiCad .net Netlist, .kicad_sch Schematic, & KiCad BOM CSV Support."""

from __future__ import annotations

import json
import pytest
from fastapi.testclient import TestClient

from analyzers.circuit_analyzer import analyze_circuit, extract_parsed_netlist
from analyzers.jlc_bom import looks_like_bom_csv, parse_jlc_bom_csv
from analyzers.kicad_parser import (
    MAX_KICAD_COMPONENTS,
    MAX_KICAD_NETS,
    MAX_KICAD_SCH_FILES,
    MAX_SEXP_DEPTH,
    looks_like_kicad_netlist,
    looks_like_kicad_schematic,
    parse_kicad_netlist,
    parse_kicad_schematic,
)
from context.schemas import CircuitGraph, HardwareFilePayload
from main import create_app
from tests.test_i2c_pipeline import I2C_FAULT_CODE, I2C_FAULT_NETLIST, make_i2c_csv

_SYNTHETIC_LOCAL_SOURCE_PATH = "C:" + "/Users/student_demo/Documents/fault_board.kicad_sch"

SAMPLE_KICAD_I2C_FAULT_NET = f"""(export (version "E")
  (design
    (source "{_SYNTHETIC_LOCAL_SOURCE_PATH}")
    (date "2026-12-31")
    (tool "Eeschema 8.0.5"))
  (components
    (comp (ref "U1")
      (value "ESP32-WROOM-32")
      (footprint "RF_Module:ESP32-WROOM-32")
      (libsource (lib "RF_Module") (part "ESP32-WROOM-32"))
      (property (name "LCSC") (value "C82899")))
    (comp (ref "U2")
      (value "BME280")
      (footprint "Package_LGA:Bosch_LGA-8")
      (libsource (lib "Sensor_Pressure") (part "BME280")))
    (comp (ref "R1")
      (value "47k")
      (footprint "Resistor_SMD:R_0603_1608Metric")
      (libsource (lib "Device") (part "R")))
    (comp (ref "R2")
      (value "47k")
      (footprint "Resistor_SMD:R_0603_1608Metric")
      (libsource (lib "Device") (part "R")))
    (comp (ref "C_BUS")
      (value "470pF")
      (footprint "Capacitor_SMD:C_0603_1608Metric")
      (libsource (lib "Device") (part "C"))))
  (nets
    (net (code "1") (name "+3V3")
      (node (ref "U1") (pin "2") (pinfunction "VDD") (pintype "power_in"))
      (node (ref "U2") (pin "8") (pinfunction "VDD") (pintype "power_in"))
      (node (ref "R1") (pin "1") (pintype "passive"))
      (node (ref "R2") (pin "1") (pintype "passive")))
    (net (code "2") (name "GND")
      (node (ref "U1") (pin "1") (pinfunction "GND") (pintype "power_in"))
      (node (ref "U1") (pin "15") (pinfunction "GND") (pintype "power_in"))
      (node (ref "U2") (pin "1") (pinfunction "GND") (pintype "power_in"))
      (node (ref "U2") (pin "5") (pinfunction "SDO") (pintype "bidirectional"))
      (node (ref "U2") (pin "7") (pinfunction "GND") (pintype "power_in"))
      (node (ref "C_BUS") (pin "2") (pintype "passive")))
    (net (code "3") (name "/SDA")
      (node (ref "U1") (pin "33") (pinfunction "IO21") (pintype "bidirectional"))
      (node (ref "U2") (pin "3") (pinfunction "SDI") (pintype "bidirectional"))
      (node (ref "R1") (pin "2") (pintype "passive"))
      (node (ref "C_BUS") (pin "1") (pintype "passive")))
    (net (code "4") (name "/SCL")
      (node (ref "U1") (pin "36") (pinfunction "IO22") (pintype "bidirectional"))
      (node (ref "U2") (pin "4") (pinfunction "SCK") (pintype "input"))
      (node (ref "R2") (pin "2") (pintype "passive")))
    (net (code "5") (name "unconnected-(U1-IO34-Pad6)")
      (node (ref "U1") (pin "6") (pinfunction "IO34") (pintype "input")))))
"""

SAMPLE_KICAD_SCH = """(kicad_sch
  (version 20231120)
  (generator "eeschema")
  (uuid "11111111-2222-3333-4444-555555555555")
  (paper "A4")
  (lib_symbols
    (symbol "Device:R"
      (property "Reference" "R" (at 0 0 0))
      (property "Value" "999k" (at 0 0 0)))
    (symbol "Sensor_Pressure:BME280"
      (property "Reference" "U" (at 0 0 0))
      (property "Value" "FAKE_LIB_PART" (at 0 0 0))))
  (symbol (lib_id "RF_Module:ESP32-WROOM-32") (at 100 100 0) (unit 1)
    (in_bom yes) (on_board yes) (dnp no)
    (property "Reference" "U1" (at 100 90 0))
    (property "Value" "ESP32-WROOM-32" (at 100 110 0))
    (property "Footprint" "RF_Module:ESP32-WROOM-32" (at 100 115 0))
    (property "LCSC" "C82899" (at 100 120 0)))
  (symbol (lib_id "Sensor_Pressure:BME280") (at 160 100 0) (unit 1)
    (in_bom yes) (on_board yes) (dnp no)
    (property "Reference" "U2" (at 160 90 0))
    (property "Value" "BME280" (at 160 110 0))
    (property "Footprint" "Package_LGA:Bosch_LGA-8" (at 160 115 0)))
  (symbol (lib_id "Device:R") (at 130 70 0) (unit 1)
    (in_bom yes) (on_board yes) (dnp no)
    (property "Reference" "R1" (at 130 65 0))
    (property "Value" "47k" (at 130 75 0))
    (property "Footprint" "Resistor_SMD:R_0603_1608Metric" (at 130 80 0)))
  (symbol (lib_id "Device:R") (at 145 70 0) (unit 1)
    (in_bom yes) (on_board yes) (dnp no)
    (property "Reference" "R2" (at 145 65 0))
    (property "Value" "47k" (at 145 75 0))
    (property "Footprint" "Resistor_SMD:R_0603_1608Metric" (at 145 80 0)))
  (symbol (lib_id "power:+3V3") (at 130 50 0) (unit 1)
    (in_bom yes) (on_board yes)
    (property "Reference" "#PWR01" (at 130 45 0))
    (property "Value" "+3V3" (at 130 45 0)))
  (symbol (lib_id "power:GND") (at 160 130 0) (unit 1)
    (in_bom yes) (on_board yes)
    (property "Reference" "#PWR02" (at 160 135 0))
    (property "Value" "GND" (at 160 135 0)))
  (label "SDA" (at 135 95 0))
  (global_label "SCL" (at 145 95 0))
  (hierarchical_label "I2C_INT" (at 170 95 0)))
"""


def _client() -> TestClient:
    return TestClient(create_app(state_file=None))


def _new_project(
    client: TestClient,
    *,
    code: str = I2C_FAULT_CODE,
    symptom: str = "BME280 not responding on I2C bus",
    title: str = "KiCad Test",
) -> str:
    resp = client.post(
        "/api/projects",
        json={"title": title, "symptom": symptom, "code_filename": "src/main.cpp", "code_content": code},
    )
    assert resp.status_code == 200
    return resp.json()["project_id"]


# ---------------------------------------------------------------------------
# 1. KiCad .net S-Expression Unit & End-to-End Pipeline Tests
# ---------------------------------------------------------------------------


def test_kicad_net_parser_compiles_i2c_topology_vcc_pins_and_skips_unconnected() -> None:
    assert looks_like_kicad_netlist(SAMPLE_KICAD_I2C_FAULT_NET)
    parsed = parse_kicad_netlist(SAMPLE_KICAD_I2C_FAULT_NET, filename="fault_board.net")
    assert parsed["valid"] is True
    nl = parsed["netlist"]
    assert nl["source_format"] == "kicad_net"
    assert nl["vcc_v"] == 3.3
    assert parsed["components_count"] == 5
    # `unconnected-(U1-IO34-Pad6)` single-pin dummy net is dropped cleanly
    assert parsed["nets_count"] == 4
    assert set(nl["nets"].keys()) == {"3V3", "GND", "SDA", "SCL"}
    assert "U1.GPIO21" in nl["nets"]["SDA"]
    assert "U1.GPIO22" in nl["nets"]["SCL"]
    assert "U2.SDO" in nl["nets"]["GND"]
    # Multiple physical GND pins on U1 & U2 are disambiguated so distinct pins never false-conflict
    assert "U1.GND_P1" in nl["nets"]["GND"] and "U1.GND_P15" in nl["nets"]["GND"]
    assert "R1.1" in nl["nets"]["3V3"] and "R1.2" in nl["nets"]["SDA"]
    # Local student source path from `(design (source ...))` MUST NOT leak into canonical netlist
    assert "student_demo" not in json.dumps(nl)


def test_kicad_net_end_to_end_multipart_and_json_drive_i2c_solver_and_circuit_graph() -> None:
    client = _client()
    pid = _new_project(client)

    # Multipart upload via netlist_file (exact field sent by PR #3 frontend apiClient.ts!)
    r_ev = client.post(
        f"/api/projects/{pid}/evidence",
        data={"onboard_pullup_confirmed": "no"},
        files={"netlist_file": ("fault_board.net", SAMPLE_KICAD_I2C_FAULT_NET.encode("utf-8"), "text/plain")},
    )
    assert r_ev.status_code == 200
    body = r_ev.json()
    assert body["current_layer"] == 2
    assert body["hardware_file_statuses"][0]["parse_status"] == "parsed"
    assert "KiCad 網表 .net 已驗證" in body["hardware_file_statuses"][0]["message"]

    rep = client.post(f"/api/projects/{pid}/analyze").json()
    assert rep["current_layer"] == 2
    assert rep["evidence_strength"] == "Medium"
    assert any(f["rule"] == "i2c_address_check" and f["status"] == "MISMATCH" for f in rep["deterministic_findings"])
    assert any(f["rule"] == "i2c_rc_estimate" and f["status"] == "WARN" for f in rep["deterministic_findings"])
    assert all(fq["id"] != "q_sdo_pullup" for fq in rep["follow_up_questions"])

    # Full deterministic CircuitGraph built seamlessly from KiCad .net with frontend-compatible source='netlist_json'
    graph = CircuitGraph.model_validate(rep["circuit_graph"])
    assert graph.source == "netlist_json"
    assert graph.completeness == "complete"
    node_refs = {n.ref for n in graph.nodes}
    assert {"U1", "U2", "R1", "R2", "C_BUS"} <= node_refs
    net_names = {n.name for n in graph.nets}
    assert {"3V3", "GND", "SDA", "SCL"} <= net_names
    assert graph.fault_node_ids  # R1/R2/U2 faulted

    # Add Layer 3 waveform -> High Evidence + pull-up modification authorized (vcc=3.3 explicit, complete 2-line topology, onboard=no)
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)
    r_wf = client.post(f"/api/projects/{pid}/evidence", json={"waveform_csv": fault_csv, "waveform_filename": "wf.csv"})
    assert r_wf.status_code == 200 and r_wf.json()["current_layer"] == 3
    rep3 = client.post(f"/api/projects/{pid}/analyze").json()
    dbg3 = client.get(f"/api/projects/{pid}/pipeline-debug").json()
    assert rep3["current_layer"] == 3
    assert any(f["rule"] == "i2c_rise_time_check" and f["status"] == "FAIL" for f in rep3["deterministic_findings"])
    assert dbg3["outbound_deidentified_input"]["allow_pullup_modification"] is True

    # JSON hardware_files[] path (fallback when raw_file absent) ALSO parses KiCad .net cleanly
    pid_json = _new_project(client)
    r_json = client.post(
        f"/api/projects/{pid_json}/evidence",
        json={"hardware_files": [{"name": "board.net", "kind": "netlist", "content": SAMPLE_KICAD_I2C_FAULT_NET}]},
    )
    assert r_json.status_code == 200 and r_json.json()["current_layer"] == 2
    rep_j = client.post(f"/api/projects/{pid_json}/analyze").json()
    assert rep_j["circuit_graph"]["source"] == "netlist_json"
    assert any(f["rule"] == "i2c_address_check" and f["status"] == "MISMATCH" for f in rep_j["deterministic_findings"])


def test_kicad_net_supports_direct_python_call_dnp_can_mosfet_and_esp32_rules() -> None:
    # Direct Python call to extract_parsed_netlist + analyze_circuit without /evidence pre-compilation
    hw = [HardwareFilePayload(name="direct.net", kind="netlist", content=SAMPLE_KICAD_I2C_FAULT_NET)]
    nl, src, warns = extract_parsed_netlist(hw, None)
    assert nl is not None and src == "direct.net" and not warns
    info = analyze_circuit(hardware_files=hw)
    assert info["has_netlist"] is True
    assert info["sdo_connection"] == "GND"
    assert info["pullup_ohm"] == 47000.0
    assert info["vcc_explicit"] is True and info["vcc_v"] == 3.3

    # DNP pull-up via KiCad 8 `(property (name "dnp") (value ""))` and bare `(dnp)` tag
    dnp_net = """(export (version "E")
      (components
        (comp (ref "U1") (value "ESP32-WROOM-32"))
        (comp (ref "R1") (value "47k") (property (name "dnp") (value "")))
        (comp (ref "R2") (value "47k") (dnp)))
      (nets
        (net (code "1") (name "+3V3") (node (ref "U1") (pin "2") (pinfunction "VDD")) (node (ref "R1") (pin "1")) (node (ref "R2") (pin "1")))
        (net (code "2") (name "/SDA") (node (ref "U1") (pin "33") (pinfunction "IO21")) (node (ref "R1") (pin "2")))
        (net (code "3") (name "/SCL") (node (ref "U1") (pin "36") (pinfunction "IO22")) (node (ref "R2") (pin "2")))))
    """
    info_dnp = analyze_circuit(hardware_files=[HardwareFilePayload(name="dnp.net", kind="netlist", content=dnp_net)])
    assert info_dnp["pullup_populated"] is False
    assert info_dnp["sda_pullup_complete"] is True and info_dnp["scl_pullup_complete"] is True

    # ESP32 5V GPIO over-voltage + PinMap GPIO34 detection through KiCad .net
    ov_net = """(export (version "E")
      (components
        (comp (ref "U1") (value "ESP32-WROOM-32"))
        (comp (ref "R1") (value "10k")))
      (nets
        (net (code "1") (name "+3V3") (node (ref "U1") (pin "2") (pinfunction "VDD")))
        (net (code "2") (name "+5V") (node (ref "R1") (pin "1")))
        (net (code "3") (name "/PIN_SIG") (node (ref "U1") (pin "6") (pinfunction "IO34")) (node (ref "R1") (pin "2")))))
    """
    client = _client()
    pid = _new_project(client, code="void setup() { pinMode(34, OUTPUT); }", symptom="LED not turning on")
    r_ov = client.post(
        f"/api/projects/{pid}/evidence",
        files={"netlist_file": ("esp32_ov.net", ov_net.encode("utf-8"), "text/plain")},
    )
    assert r_ov.status_code == 200
    rep = client.post(f"/api/projects/{pid}/analyze").json()
    rules = {f["rule"]: f["status"] for f in rep["deterministic_findings"]}
    assert rules.get("esp32_input_only_gpio_check") == "FAIL"
    assert rules.get("esp32_gpio_overvoltage_check") == "FAIL"

    # Ambiguous generic VCC net (no explicit voltage number) MUST NOT fabricate vcc_v!
    generic_vcc_net = """(export (version "E")
      (components (comp (ref "R1") (value "4.7k")))
      (nets
        (net (code "1") (name "VCC") (node (ref "R1") (pin "1")))
        (net (code "2") (name "SDA") (node (ref "R1") (pin "2")))))
    """
    parsed_ambig = parse_kicad_netlist(generic_vcc_net)
    assert parsed_ambig["valid"] is True
    assert "vcc_v" not in parsed_ambig["netlist"]


def test_kicad_net_normalizes_conflicting_names_without_merging_distinct_nets() -> None:
    collision_net = """(export (version "E")
      (components
        (comp (ref "R1") (value "10k"))
        (comp (ref "R2") (value "10k")))
      (nets
        (net (code "1") (name "/SDA") (node (ref "R1") (pin "1")))
        (net (code "2") (name "SDA") (node (ref "R2") (pin "1")))))
    """
    parsed = parse_kicad_netlist(collision_net)
    assert parsed["valid"] is True
    # Distinct `/SDA` and `SDA` nets MUST stay separate rather than silently merging!
    assert "/SDA" in parsed["netlist"]["nets"]
    assert "SDA" in parsed["netlist"]["nets"]


# ---------------------------------------------------------------------------
# 2. KiCad .kicad_sch Schematic Tests (Strict Non-Hallucination & Conflict Guard)
# ---------------------------------------------------------------------------


def test_kicad_sch_extracts_placed_symbols_ignores_lib_symbols_and_never_fakes_netlist() -> None:
    assert looks_like_kicad_schematic(SAMPLE_KICAD_SCH)
    parsed = parse_kicad_schematic(SAMPLE_KICAD_SCH, filename="fault_board.kicad_sch")
    assert parsed["valid"] is True
    # Only placed symbols U1, U2, R1, R2 (NOT lib_symbols templates `R`/`U` and NOT `#PWR01`/`#PWR02`!)
    assert set(parsed["entries"].keys()) == {"U1", "U2", "R1", "R2"}
    assert parsed["entries"]["R1"]["value"] == "47k"
    assert parsed["entries"]["U1"]["lcsc"] == "C82899"
    assert parsed["power_rails"] == ["+3V3", "GND"]
    assert parsed["net_labels"] == ["I2C_INT", "SCL", "SDA"]

    # End-to-end .kicad_sch-only upload (via JSON with PR #3 frontend kind='kicad_sch'):
    # MUST elevate to Layer 2 Medium, NEVER set has_netlist=True, NEVER build circuit_graph, NEVER unlock pull-up mod, and MUST emit q_sdo_pullup!
    client = _client()
    pid = _new_project(client)
    r_ev = client.post(
        f"/api/projects/{pid}/evidence",
        json={
            "onboard_pullup_confirmed": "no",
            "hardware_files": [{"name": "fault_board.kicad_sch", "kind": "kicad_sch", "content": SAMPLE_KICAD_SCH}],
        },
    )
    assert r_ev.status_code == 200
    assert r_ev.json()["current_layer"] == 2
    assert r_ev.json()["hardware_file_statuses"][0]["parse_status"] == "parsed"

    rep = client.post(f"/api/projects/{pid}/analyze").json()
    dbg = client.get(f"/api/projects/{pid}/pipeline-debug").json()
    assert rep["current_layer"] == 2
    assert rep["evidence_strength"] == "Medium"
    assert "circuit_graph" not in rep
    assert dbg["outbound_deidentified_input"]["circuit_metrics"]["has_netlist"] is False
    assert dbg["outbound_deidentified_input"]["allow_pullup_modification"] is False
    i2c_findings = [f for f in rep["deterministic_findings"] if f["rule"].startswith("i2c_")]
    assert i2c_findings and all(f["status"] == "PENDING" for f in i2c_findings)
    assert any(fq["id"] == "q_sdo_pullup" for fq in rep["follow_up_questions"])
    assert any("KiCad 原理圖" in e["summary"] for e in rep["evidence_items"])


def test_kicad_sch_vs_netlist_conflict_blocks_pullup_authorization_and_supports_combined_multipart() -> None:
    client = _client()
    pid = _new_project(client)

    # Stale .net says R1=47k populated, while .kicad_sch marks R1 as 4.7k (or DNP!) -> MUST conflict & block hardware mod!
    conflicting_sch = SAMPLE_KICAD_SCH.replace('(property "Value" "47k"', '(property "Value" "4.7k"', 1)
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)

    # Upload BOTH netlist_file (.net) AND schematic_file (.kicad_sch) in ONE multipart request!
    r_mp = client.post(
        f"/api/projects/{pid}/evidence",
        data={"onboard_pullup_confirmed": "no"},
        files={
            "netlist_file": ("board.net", SAMPLE_KICAD_I2C_FAULT_NET.encode("utf-8"), "text/plain"),
            "schematic_file": ("board.kicad_sch", conflicting_sch.encode("utf-8"), "text/plain"),
            "waveform_file": ("wf.csv", fault_csv.encode("utf-8"), "text/csv"),
        },
    )
    assert r_mp.status_code == 200
    assert r_mp.json()["current_layer"] == 3
    st_by_name = {s["name"]: s["parse_status"] for s in r_mp.json()["hardware_file_statuses"]}
    assert st_by_name["board.net"] == "parsed"
    assert st_by_name["board.kicad_sch"] == "parsed"

    rep = client.post(f"/api/projects/{pid}/analyze").json()
    dbg = client.get(f"/api/projects/{pid}/pipeline-debug").json()
    assert dbg["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert any("KiCad 原理圖與網表衝突" in w for w in rep["warnings"])

    # Lower-trust JSON .kicad_sch with the SAME name MUST NOT overwrite multipart-verified conflict!
    r_downgrade = client.post(
        f"/api/projects/{pid}/evidence",
        json={"hardware_files": [{"name": "board.kicad_sch", "kind": "kicad_sch", "content": SAMPLE_KICAD_SCH}]},
    )
    assert r_downgrade.status_code == 200
    dbg_after = client.post(f"/api/projects/{pid}/analyze").json()
    assert any("KiCad 原理圖與網表衝突" in w for w in dbg_after["warnings"])


def test_kicad_sch_multi_unit_dedup_unannotated_skip_and_file_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    multi_unit_sch = """(kicad_sch (version 20231120)
      (symbol (lib_id "Amplifier:LM358") (at 10 10 0) (unit 1) (dnp no)
        (property "Reference" "U3") (property "Value" "LM358"))
      (symbol (lib_id "Amplifier:LM358") (at 20 10 0) (unit 2) (dnp no)
        (property "Reference" "U3") (property "Value" "LM358"))
      (symbol (lib_id "Device:R") (at 30 10 0) (unit 1)
        (property "Reference" "R?") (property "Value" "10k")))
    """
    parsed = parse_kicad_schematic(multi_unit_sch, filename="multi.kicad_sch")
    assert parsed["valid"] is True
    assert list(parsed["entries"].keys()) == ["U3"]
    assert not parsed["duplicate_conflicts"]
    assert any("Annotate" in w for w in parsed["warnings"])

    # KiCad 7/8/9 hierarchical `(instances (project ... (path ... (reference "R9"))))` annotation fallback
    inst_sch = """(kicad_sch (version 20231120)
      (symbol (lib_id "Device:R") (at 10 20 0) (unit 1) (dnp no)
        (property "Reference" "R?")
        (property "Value" "4.7k")
        (instances (project "demo" (path "/sheet1" (reference "R9") (unit 1))))))
    """
    parsed_inst = parse_kicad_schematic(inst_sch, filename="hier.kicad_sch")
    assert parsed_inst["valid"] is True
    assert "R9" in parsed_inst["entries"] and parsed_inst["entries"]["R9"]["resistance_ohm"] == 4700.0

    # Batch cap MUST enforce MAX_KICAD_SCH_FILES BEFORE invoking parse_kicad_schematic (Major #5)!
    import api.projects as projects_mod

    parse_calls = 0
    orig_parse_sch = projects_mod.parse_kicad_schematic

    def _counted_parse(*args, **kwargs):
        nonlocal parse_calls
        parse_calls += 1
        return orig_parse_sch(*args, **kwargs)

    monkeypatch.setattr(projects_mod, "parse_kicad_schematic", _counted_parse)
    client = _client()
    pid = _new_project(client)
    batch_items = [
        {"name": f"sheet_{idx}.kicad_sch", "kind": "kicad_sch", "content": SAMPLE_KICAD_SCH}
        for idx in range(MAX_KICAD_SCH_FILES + 2)
    ]
    r_batch = client.post(f"/api/projects/{pid}/evidence", json={"hardware_files": batch_items})
    assert r_batch.status_code == 200
    assert parse_calls == MAX_KICAD_SCH_FILES
    statuses = [s["parse_status"] for s in r_batch.json()["hardware_file_statuses"]]
    assert statuses == ["parsed"] * MAX_KICAD_SCH_FILES + ["unparsed", "unparsed"]


# ---------------------------------------------------------------------------
# 3. KiCad BOM CSV (Semicolon `;` & Comma `,` + `Designation` Header)
# ---------------------------------------------------------------------------


def test_kicad_semicolon_and_comma_bom_csv_compatibility() -> None:
    kicad_semi_bom = (
        '\ufeff"Id";"Designator";"Footprint";"Quantity";"Designation";"DNP"\n'
        '"1";"R_PU_SDA, R_PU_SCL";"R_0603_1608Metric";"2";"47k";""\n'
        '"2";"U2";"Bosch_LGA-8";"1";"BME280";"No"\n'
        '"3";"R_OPT";"R_0603_1608Metric";"1";"10k";"DNP"\n'
    )
    assert looks_like_bom_csv(kicad_semi_bom) is True
    parsed = parse_jlc_bom_csv(kicad_semi_bom, filename="kicad_bom.csv")
    assert parsed["valid"] is True
    assert parsed["designator_count"] == 4
    assert parsed["entries"]["R_PU_SDA"]["resistance_ohm"] == 47_000.0
    assert parsed["entries"]["R_PU_SCL"]["resistance_ohm"] == 47_000.0
    assert parsed["entries"]["R_OPT"]["populated"] is False
    assert parsed["entries"]["U2"]["populated"] is True

    # Unclosed quote in semicolon BOM CSV MUST still fail closed!
    bad_semi = '"Reference";"Value"\n"R1";"47k\n'
    assert looks_like_bom_csv(bad_semi) is False
    assert parse_jlc_bom_csv(bad_semi, filename="bad_semi.csv")["valid"] is False

    # End-to-end semicolon KiCad BOM conflict detection against netlist
    client = _client()
    pid = _new_project(client)
    conflict_semi_bom = '"Reference";"Value";"DNP"\n"R_PU_SDA";"4.7k";""\n"R_PU_SCL";"47k";""\n'
    assert client.post(
        f"/api/projects/{pid}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(
        f"/api/projects/{pid}/evidence",
        files={"bom_file": ("kicad_bom.csv", conflict_semi_bom.encode("utf-8"), "text/csv")},
    ).status_code == 200
    rep = client.post(f"/api/projects/{pid}/analyze").json()
    dbg = client.get(f"/api/projects/{pid}/pipeline-debug").json()
    assert dbg["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert any("BOM 與網表衝突" in w for w in rep["warnings"])


# ---------------------------------------------------------------------------
# 4. Adversarial, Security, Bounds, & Secret Redaction Tests
# ---------------------------------------------------------------------------


def test_kicad_parser_rejects_malformed_deep_nesting_oversized_and_redacts_secrets() -> None:
    # Unbalanced parens & unclosed strings fail closed
    assert parse_kicad_netlist("(export (components (comp (ref R1)))")["valid"] is False
    assert parse_kicad_netlist('(export (components (comp (ref "R1))))')["valid"] is False
    assert parse_kicad_schematic("(kicad_sch (symbol (property \"Reference\" \"R1\"))") ["valid"] is False
    assert parse_kicad_netlist("(export (version E)) extra_junk")["valid"] is False

    # Excessive nesting depth rejected iteratively (NO RecursionError!)
    deep = "(" * (MAX_SEXP_DEPTH + 5) + "export" + ")" * (MAX_SEXP_DEPTH + 5)
    res_deep = parse_kicad_netlist(deep)
    assert res_deep["valid"] is False
    assert "深度" in res_deep["warnings"][0]

    # Exceeding component cap or net cap rejected cleanly
    many_comps = "(export (components " + " ".join(f'(comp (ref "R{i}") (value "1k"))' for i in range(MAX_KICAD_COMPONENTS + 1)) + "))"
    assert parse_kicad_netlist(many_comps)["valid"] is False
    many_nets = "(export (nets " + " ".join(f'(net (code "{i}") (name "N{i}") (node (ref "R1") (pin "1")))' for i in range(MAX_KICAD_NETS + 1)) + "))"
    assert parse_kicad_netlist(many_nets)["valid"] is False

    # NUL / U+FFFD rejected
    assert parse_kicad_netlist("(export (components (comp (ref \"R1\") (value \"1k\x00\"))))")["valid"] is False
    assert parse_kicad_schematic("(kicad_sch (symbol (property \"Reference\" \"R1\") (property \"Value\" \"\ufffd\")))")["valid"] is False

    # Embedded secrets in KiCad .net and .kicad_sch MUST be redacted before persistence!
    synthetic_api_token = "sk-" + "proj-" + "1234567890abcdef1234567890"
    secret_net = SAMPLE_KICAD_I2C_FAULT_NET.replace('"ESP32-WROOM-32"', f'"ESP32 api_key={synthetic_api_token}"')
    secret_sch = SAMPLE_KICAD_SCH.replace('"I2C_INT"', '"wifi_password=SuperSecretKiCadPass99"')
    client = _client()
    pid = _new_project(client)
    r = client.post(
        f"/api/projects/{pid}/evidence",
        files={
            "netlist_file": ("secret.net", secret_net.encode("utf-8"), "text/plain"),
            "schematic_file": ("secret.kicad_sch", secret_sch.encode("utf-8"), "text/plain"),
        },
    )
    assert r.status_code == 200
    stored_blob = json.dumps(client.app.state.store.get(pid)["hardware_files"], ensure_ascii=False)
    assert synthetic_api_token not in stored_blob
    assert "SuperSecretKiCadPass99" not in stored_blob
    assert "[REDACTED_SECRET]" in stored_blob


@pytest.mark.parametrize(
    ("field", "filename", "payload"),
    [
        ("waveform_file", "board.net", SAMPLE_KICAD_I2C_FAULT_NET.encode("utf-8")),
        ("waveform_file", "board.kicad_sch", SAMPLE_KICAD_SCH.encode("utf-8")),
        ("waveform_file", "disguised.csv", SAMPLE_KICAD_I2C_FAULT_NET.encode("utf-8")),
        ("bom_file", "board.net", SAMPLE_KICAD_I2C_FAULT_NET.encode("utf-8")),
        ("bom_file", "board.kicad_sch", SAMPLE_KICAD_SCH.encode("utf-8")),
        ("hardware_file", "board.kicad_pcb", b"(kicad_pcb (version 20231120))\n"),
        ("hardware_file", "legacy.sch", b"EESchema Schematic File Version 4\n"),
    ],
)
def test_kicad_files_rejected_on_wrong_fields_and_pcb_legacy_sch_remain_415(
    field: str,
    filename: str,
    payload: bytes,
) -> None:
    client = _client()
    pid = _new_project(client)
    resp = client.post(f"/api/projects/{pid}/evidence", files={field: (filename, payload, "text/plain")})
    assert resp.status_code == 415
    assert resp.json()["detail"]["parse_status"] == "unsupported"


def test_kicad_net_can_and_mosfet_domains_and_non_downgrade_netlist_replacement() -> None:
    client = _client()

    # CAN Zone C via KiCad .net (single parseable 120Ω termination -> 120.0 Ω -> FAIL; assert actual resistor parsed!)
    can_net = """(export (version "E")
      (components
        (comp (ref "U1") (value "SN65HVD230"))
        (comp (ref "R_TERM1") (value "120Ω")))
      (nets
        (net (code "1") (name "/CANH") (node (ref "U1") (pin "7") (pinfunction "CANH")) (node (ref "R_TERM1") (pin "1")))
        (net (code "2") (name "/CANL") (node (ref "U1") (pin "6") (pinfunction "CANL")) (node (ref "R_TERM1") (pin "2")))))
    """
    can_info = analyze_circuit(hardware_files=[HardwareFilePayload(name="can.net", kind="netlist", content=can_net)])
    assert can_info["can_terminations_ohm"] == [120.0]
    pid_can = _new_project(
        client,
        code="twai_timing_config_t t_config = TWAI_TIMING_CONFIG_500KBITS();",
        symptom="CAN bus-off CRC error",
    )
    assert client.post(
        f"/api/projects/{pid_can}/evidence",
        files={"netlist_file": ("can_board.net", can_net.encode("utf-8"), "text/plain")},
    ).status_code == 200
    rep_can = client.post(f"/api/projects/{pid_can}/analyze").json()
    assert rep_can["domain"] == "can"
    can_finding = next(f for f in rep_can["deterministic_findings"] if f["rule"] == "can_termination_topology")
    assert can_finding["status"] == "FAIL"
    assert can_finding["measured"] == "120.0 Ω"

    # MOSFET Zone D via KiCad .net (IRF540N on 3.3V GPIO -> FAIL)
    mos_net = """(export (version "E")
      (components
        (comp (ref "U1") (value "ESP32-WROOM-32"))
        (comp (ref "Q1") (value "IRF540N")))
      (nets
        (net (code "1") (name "/MOS_G") (node (ref "U1") (pin "30") (pinfunction "IO18")) (node (ref "Q1") (pin "1") (pinfunction "G")))))
    """
    pid_mos = _new_project(client, code="analogWrite(18, 200);", symptom="MOSFET overheating in half-on region")
    assert client.post(
        f"/api/projects/{pid_mos}/evidence",
        files={"netlist_file": ("mos_board.net", mos_net.encode("utf-8"), "text/plain")},
    ).status_code == 200
    rep_mos = client.post(f"/api/projects/{pid_mos}/analyze").json()
    assert rep_mos["domain"] == "mosfet"
    assert any(f["rule"] == "mosfet_vgs_condition" and f["status"] == "FAIL" for f in rep_mos["deterministic_findings"])

    # Non-downgrade: valid KiCad .net MUST NOT be wiped by a subsequent invalid JSON upload with same filename
    pid_nd = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_nd}/evidence",
        files={"netlist_file": ("board.net", SAMPLE_KICAD_I2C_FAULT_NET.encode("utf-8"), "text/plain")},
    ).status_code == 200
    assert client.post(
        f"/api/projects/{pid_nd}/evidence",
        json={"hardware_files": [{"name": "board.net", "kind": "netlist", "content": "(export (version E))"}]},
    ).status_code == 200
    rep_nd = client.post(f"/api/projects/{pid_nd}/analyze").json()
    assert rep_nd["current_layer"] == 2
    assert "circuit_graph" in rep_nd


# ---------------------------------------------------------------------------
# 5. Codex Sol 6.2 Independent Review Regressions (Critical #1-#2, Major #1-#6)
# ---------------------------------------------------------------------------


def test_review_regressions_critical_pin_conflicts_net_collisions_and_unknown_vcc() -> None:
    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)

    # Critical #1a: Same physical pin U1 pin 33 on SDA (IO21) AND GND (ALT) -> MUST trigger has_pin_net_conflict & block auth!
    diff_func_conflict_net = SAMPLE_KICAD_I2C_FAULT_NET.replace(
        '(node (ref "U1") (pin "15") (pinfunction "GND") (pintype "power_in"))',
        '(node (ref "U1") (pin "33") (pinfunction "ALT") (pintype "bidirectional"))',
    )
    pid1 = _new_project(client)
    assert client.post(
        f"/api/projects/{pid1}/evidence",
        data={"onboard_pullup_confirmed": "no"},
        files={
            "netlist_file": ("conflict_pin.net", diff_func_conflict_net.encode("utf-8"), "text/plain"),
            "waveform_file": ("wf.csv", fault_csv.encode("utf-8"), "text/csv"),
        },
    ).status_code == 200
    rep1 = client.post(f"/api/projects/{pid1}/analyze").json()
    dbg1 = client.get(f"/api/projects/{pid1}/pipeline-debug").json()
    assert dbg1["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert any("實體腳位跨多條網路衝突" in w for w in rep1["warnings"])

    # Critical #1b: Same physical pin on case-distinct nets `SDA` and `sda` -> MUST trigger has_pin_net_conflict & block auth!
    case_conflict_net = SAMPLE_KICAD_I2C_FAULT_NET.replace(
        '(net (code "5") (name "unconnected-(U1-IO34-Pad6)")\n      (node (ref "U1") (pin "6") (pinfunction "IO34") (pintype "input")))',
        '(net (code "5") (name "sda")\n      (node (ref "U1") (pin "33") (pinfunction "IO21") (pintype "bidirectional")))',
    )
    info_case = analyze_circuit(hardware_files=[HardwareFilePayload(name="case.net", kind="netlist", content=case_conflict_net)])
    assert info_case["has_pin_net_conflict"] is True

    # Critical #1c: Duplicate net names `X_3`, `X`, `X` MUST NOT overwrite `X_3`!
    dup_net_order = """(export (version "E")
      (components
        (comp (ref "R1") (value "1k"))
        (comp (ref "R2") (value "2k"))
        (comp (ref "R3") (value "3k")))
      (nets
        (net (code "1") (name "X_3") (node (ref "R1") (pin "1")))
        (net (code "2") (name "X") (node (ref "R2") (pin "1")))
        (net (code "3") (name "X") (node (ref "R3") (pin "1")))))
    """
    parsed_dup = parse_kicad_netlist(dup_net_order)
    assert parsed_dup["valid"] is True
    assert len(parsed_dup["netlist"]["nets"]) == 3
    assert parsed_dup["netlist"]["nets"]["X_3"] == ["R1.1"]

    # Critical #2a: SDA pull-up on +3V3, SCL pull-up on unknown generic VDD -> vcc_v MUST stay omitted & auth MUST be False!
    mixed_unknown_vcc_net = SAMPLE_KICAD_I2C_FAULT_NET.replace(
        '(node (ref "R2") (pin "1") (pintype "passive")))',
        ') (net (code "9") (name "VDD") (node (ref "R2") (pin "1") (pintype "passive")))',
    )
    parsed_mixed = parse_kicad_netlist(mixed_unknown_vcc_net)
    assert parsed_mixed["valid"] is True and "vcc_v" not in parsed_mixed["netlist"]
    pid2 = _new_project(client)
    assert client.post(
        f"/api/projects/{pid2}/evidence",
        data={"onboard_pullup_confirmed": "no"},
        files={
            "netlist_file": ("mixed_vdd.net", mixed_unknown_vcc_net.encode("utf-8"), "text/plain"),
            "waveform_file": ("wf.csv", fault_csv.encode("utf-8"), "text/csv"),
        },
    ).status_code == 200
    client.post(f"/api/projects/{pid2}/analyze")
    assert client.get(f"/api/projects/{pid2}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Critical #2b: Both pull-ups on unknown VDD + unrelated +3V3 net elsewhere -> vcc_v MUST stay omitted & auth False!
    unrelated_3v3_net = """(export (version "E")
      (components
        (comp (ref "U1") (value "ESP32-WROOM-32"))
        (comp (ref "U2") (value "BME280"))
        (comp (ref "R1") (value "47k"))
        (comp (ref "R2") (value "47k"))
        (comp (ref "R_AUX") (value "10k")))
      (nets
        (net (code "1") (name "VDD")
          (node (ref "U1") (pin "2") (pinfunction "VDD"))
          (node (ref "U2") (pin "8") (pinfunction "VDD"))
          (node (ref "R1") (pin "1"))
          (node (ref "R2") (pin "1")))
        (net (code "2") (name "+3V3") (node (ref "R_AUX") (pin "1")))
        (net (code "3") (name "GND") (node (ref "U2") (pin "5") (pinfunction "SDO")) (node (ref "R_AUX") (pin "2")))
        (net (code "4") (name "/SDA") (node (ref "U1") (pin "33") (pinfunction "IO21")) (node (ref "R1") (pin "2")))
        (net (code "5") (name "/SCL") (node (ref "U1") (pin "36") (pinfunction "IO22")) (node (ref "R2") (pin "2")))))
    """
    parsed_unrel = parse_kicad_netlist(unrelated_3v3_net)
    assert parsed_unrel["valid"] is True and "vcc_v" not in parsed_unrel["netlist"]


def test_review_regressions_major_extension_precedence_redaction_incomplete_dnp_caps_and_bom() -> None:
    client = _client()

    # Major #1: `.kicad_sch` filename or `schematic_file` field containing `(export ...)` MUST NEVER become a netlist or circuit_graph!
    pid1 = _new_project(client)
    r_mp_spoof = client.post(
        f"/api/projects/{pid1}/evidence",
        data={"onboard_pullup_confirmed": "no"},
        files={"hardware_file": ("board.kicad_sch", SAMPLE_KICAD_I2C_FAULT_NET.encode("utf-8"), "text/plain")},
    )
    assert r_mp_spoof.status_code == 422
    r_sf_spoof = client.post(
        f"/api/projects/{pid1}/evidence",
        files={"schematic_file": ("spoof.net", SAMPLE_KICAD_I2C_FAULT_NET.encode("utf-8"), "text/plain")},
    )
    assert r_sf_spoof.status_code == 422
    r_json_spoof = client.post(
        f"/api/projects/{pid1}/evidence",
        json={"hardware_files": [{"name": "board.kicad_sch", "kind": "kicad_sch", "content": SAMPLE_KICAD_I2C_FAULT_NET}]},
    )
    assert r_json_spoof.status_code == 200
    assert r_json_spoof.json()["current_layer"] == 1
    assert r_json_spoof.json()["hardware_file_statuses"][0]["parse_status"] == "unparsed"
    rep_spoof = client.post(f"/api/projects/{pid1}/analyze").json()
    assert "circuit_graph" not in rep_spoof

    # Major #2: Secrets in .net net name, local absolute paths in footprint/label, and tokens in duplicate conflict warnings MUST ALL be redacted!
    tok_net = "sk-" + "proj-" + "abcdef1234567890abcdef1234"
    tok_dup = "ghp_" + "1234567890abcdefghij1234567890"
    local_win = "C:" + "/Users/alice/kicad_libs/R_0603"
    local_posix = "/" + "home/alice/private_bus"
    leaky_net = (
        SAMPLE_KICAD_I2C_FAULT_NET
        .replace('"/SCL"', f'"/SCL_{tok_net}"')
        .replace('"Resistor_SMD:R_0603_1608Metric"', f'"{local_win}"')
    )
    leaky_sch = f"""(kicad_sch (version 20231120)
      (symbol (lib_id "Device:R") (at 10 10 0) (unit 1) (dnp no)
        (property "Reference" "R1") (property "Value" "47k") (property "Footprint" "{local_win}"))
      (symbol (lib_id "Device:R") (at 20 10 0) (unit 1) (dnp no)
        (property "Reference" "R1") (property "Value" "{tok_dup}"))
      (label "{local_posix}" (at 30 10 0)))
    """
    pid2 = _new_project(client)
    r_leak = client.post(
        f"/api/projects/{pid2}/evidence",
        files={
            "netlist_file": ("leaky.net", leaky_net.encode("utf-8"), "text/plain"),
            "schematic_file": ("leaky.kicad_sch", leaky_sch.encode("utf-8"), "text/plain"),
        },
    )
    assert r_leak.status_code == 200
    stored_rec = client.app.state.store.get(pid2)
    dump_all = json.dumps({"stored": stored_rec, "resp": r_leak.json()}, ensure_ascii=False)
    for forbidden in (tok_net, tok_dup, local_win, local_posix, "alice"):
        assert forbidden not in dump_all

    # Major #3: Blank multipart .net/.kicad_sch -> 422; components-only .net -> rejected; missing (pin) -> rejected;
    # top-level symbol template without lib_id/at -> rejected; `.epro3` wildcard rejected 415 BEFORE content sniff!
    pid3 = _new_project(client)
    assert client.post(f"/api/projects/{pid3}/evidence", files={"netlist_file": ("empty.net", b"   \n", "text/plain")}).status_code == 422
    assert client.post(f"/api/projects/{pid3}/evidence", files={"schematic_file": ("empty.kicad_sch", b"", "text/plain")}).status_code == 422
    comp_only_net = '(export (version "E") (components (comp (ref "R1") (value "47k"))))'
    assert parse_kicad_netlist(comp_only_net)["valid"] is False
    missing_pin_net = '(export (version "E") (components (comp (ref "R1") (value "47k"))) (nets (net (code "1") (name "SDA") (node (ref "R1")))))'
    assert parse_kicad_netlist(missing_pin_net)["valid"] is False
    bare_template_sch = '(kicad_sch (version 20231120) (symbol (property "Reference" "R1") (property "Value" "10k")))'
    assert parse_kicad_schematic(bare_template_sch)["valid"] is False
    r_epro3_mp = client.post(
        f"/api/projects/{pid3}/evidence",
        files={"hardware_file": ("board.epro3", SAMPLE_KICAD_I2C_FAULT_NET.encode("utf-8"), "application/octet-stream")},
    )
    assert r_epro3_mp.status_code == 415 and r_epro3_mp.json()["detail"]["parse_status"] == "unsupported"
    r_epro3_json = client.post(
        f"/api/projects/{pid3}/evidence",
        json={"hardware_files": [{"name": "board.epro3", "kind": "schematic", "content": SAMPLE_KICAD_I2C_FAULT_NET}]},
    )
    assert r_epro3_json.status_code == 200 and r_epro3_json.json()["hardware_file_statuses"][0]["parse_status"] == "unsupported"

    # Major #4: Contradictory DNP + Populated=yes on CAN 120Ω resistor MUST NOT be counted as populated!
    dnp_conflict_can = """(export (version "E")
      (components
        (comp (ref "U1") (value "SN65HVD230"))
        (comp (ref "R_TERM1") (value "120Ω") (dnp) (fields (field (name "Populated") "yes"))))
      (nets
        (net (code "1") (name "/CANH") (node (ref "U1") (pin "7") (pinfunction "CANH")) (node (ref "R_TERM1") (pin "1")))
        (net (code "2") (name "/CANL") (node (ref "U1") (pin "6") (pinfunction "CANL")) (node (ref "R_TERM1") (pin "2")))))
    """
    info_can_conflict = analyze_circuit(hardware_files=[HardwareFilePayload(name="can_c.net", kind="netlist", content=dnp_conflict_can)])
    assert info_can_conflict["can_terminations_ohm"] == []

    # Major #5: Virtual `#PWR` nodes MUST count toward MAX_KICAD_NET_NODES BEFORE filtering!
    pwr_spam_nodes = " ".join(f'(node (ref "#PWR{i}") (pin "1"))' for i in range(2000))
    spam_net = f'(export (version "E") (components (comp (ref "R1") (value "10k"))) (nets (net (code "1") (name "+3V3") {pwr_spam_nodes} (node (ref "R1") (pin "1")))))'
    assert parse_kicad_netlist(spam_net)["valid"] is False

    # Major #6: Ambiguous dual-delimiter BOM header + broken quote MUST fail closed (never fall back to ';')!
    ambig_bom = 'Reference,Value,Extra;Reference;Designation\nR9,"broken;R1;47k\n'
    assert looks_like_bom_csv(ambig_bom) is False
    res_ambig = parse_jlc_bom_csv(ambig_bom, filename="ambig.csv")
    assert res_ambig["valid"] is False
    assert "歧義" in res_ambig["warnings"][0]


def test_review_round2_regressions_unconnected_conflict_dup_dnp_net_lists_filenames_quota_nodes_and_bom(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)

    # Round 2 Critical #1: Same physical pin U1.33 on BOTH `/SDA` AND single-pin `unconnected-(...)` -> conflict & auth False!
    unconn_conflict_net = SAMPLE_KICAD_I2C_FAULT_NET.replace(
        '(net (code "5") (name "unconnected-(U1-IO34-Pad6)")\n      (node (ref "U1") (pin "6") (pinfunction "IO34") (pintype "input")))',
        '(net (code "5") (name "unconnected-(U1-IO21-Pad33)")\n      (node (ref "U1") (pin "33") (pinfunction "IO21") (pintype "bidirectional")))',
    )
    pid_u = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_u}/evidence",
        data={"onboard_pullup_confirmed": "no"},
        files={
            "netlist_file": ("unconn_conflict.net", unconn_conflict_net.encode("utf-8"), "text/plain"),
            "waveform_file": ("wf.csv", fault_csv.encode("utf-8"), "text/csv"),
        },
    ).status_code == 200
    rep_u = client.post(f"/api/projects/{pid_u}/analyze").json()
    dbg_u = client.get(f"/api/projects/{pid_u}/pipeline-debug").json()
    assert dbg_u["outbound_deidentified_input"]["allow_pullup_modification"] is False
    assert any("實體腳位跨多條網路衝突" in w for w in rep_u["warnings"])

    # Round 2 Critical #2: Duplicate ref R1 (first populated 47k, second DNP) -> MUST mark conflict & block auth!
    dup_dnp_net = SAMPLE_KICAD_I2C_FAULT_NET.replace(
        '(comp (ref "R2")',
        '(comp (ref "R1") (value "47k") (dnp))\n    (comp (ref "R2")',
    )
    pid_d = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_d}/evidence",
        data={"onboard_pullup_confirmed": "no"},
        files={
            "netlist_file": ("dup_dnp.net", dup_dnp_net.encode("utf-8"), "text/plain"),
            "waveform_file": ("wf.csv", fault_csv.encode("utf-8"), "text/csv"),
        },
    ).status_code == 200
    client.post(f"/api/projects/{pid_d}/analyze")
    assert client.get(f"/api/projects/{pid_d}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 2 Major #1: Token-bearing net name AND normal `SCL_TOKEN` net MUST preserve pin list[str] (NEVER clobbered to str!)
    tok_net = "sk-" + "proj-" + "99887766554433221100aabbcc"
    token_named_net = SAMPLE_KICAD_I2C_FAULT_NET.replace('"/SCL"', f'"/SCL_{tok_net}"').replace('"/SDA"', '"/SDA_TOKEN"')
    pid_tok = _new_project(client)
    r_tok = client.post(
        f"/api/projects/{pid_tok}/evidence",
        files={"netlist_file": ("token_nets.net", token_named_net.encode("utf-8"), "text/plain")},
    )
    assert r_tok.status_code == 200
    stored_nl = json.loads(client.app.state.store.get(pid_tok)["hardware_files"][0]["content"])
    assert tok_net not in json.dumps(stored_nl)
    assert isinstance(stored_nl["nets"]["SDA_TOKEN"], list) and "U1.GPIO21" in stored_nl["nets"]["SDA_TOKEN"]
    redacted_scl_keys = [k for k in stored_nl["nets"] if k.startswith("SCL_[REDACTED_SECRET_")]
    assert len(redacted_scl_keys) == 1
    assert isinstance(stored_nl["nets"][redacted_scl_keys[0]], list) and "U1.GPIO22" in stored_nl["nets"][redacted_scl_keys[0]]

    # Round 2 Major #2: Secrets/paths in upload filenames (200 & 422) AND `/opt/...` POSIX labels MUST be redacted everywhere!
    tok_fn = "sk-" + "proj-" + "ffeeddccbbaa99887766554433"
    opt_path = "/" + "opt/corp_secret/pcb/bus"
    bad_fname_win = "C:" + f"/Users/bob/{tok_fn}_board.net"
    sch_opt = SAMPLE_KICAD_SCH.replace('"I2C_INT"', f'"{opt_path}"')
    pid_fn = _new_project(client)
    r_fn_ok = client.post(
        f"/api/projects/{pid_fn}/evidence",
        files={
            "netlist_file": (bad_fname_win, SAMPLE_KICAD_I2C_FAULT_NET.encode("utf-8"), "text/plain"),
            "schematic_file": (f"{opt_path}.kicad_sch", sch_opt.encode("utf-8"), "text/plain"),
        },
    )
    assert r_fn_ok.status_code == 200
    r_fn_422 = client.post(
        f"/api/projects/{pid_fn}/evidence",
        files={"netlist_file": (bad_fname_win, b"   ", "text/plain")},
    )
    assert r_fn_422.status_code == 422
    all_fn_blob = json.dumps(
        {"ok": r_fn_ok.json(), "err": r_fn_422.json(), "stored": client.app.state.store.get(pid_fn)},
        ensure_ascii=False,
    )
    for forbidden in (tok_fn, "bob", "corp_secret", opt_path):
        assert forbidden not in all_fn_blob

    # Round 2 Major #3: Parse quota caps total parse_kicad_schematic calls at MAX_KICAD_SCH_FILES (even for same filename or invalid items!)
    import api.projects as projects_mod

    orig_parse_sch = projects_mod.parse_kicad_schematic
    calls = 0

    def _counted(*args, **kwargs):
        nonlocal calls
        calls += 1
        return orig_parse_sch(*args, **kwargs)

    monkeypatch.setattr(projects_mod, "parse_kicad_schematic", _counted)
    pid_q1 = _new_project(client)
    same_name_6 = [{"name": "dup.kicad_sch", "kind": "kicad_sch", "content": SAMPLE_KICAD_SCH} for _ in range(6)]
    assert client.post(f"/api/projects/{pid_q1}/evidence", json={"hardware_files": same_name_6}).status_code == 200
    assert calls == MAX_KICAD_SCH_FILES

    calls = 0
    pid_q2 = _new_project(client)
    mixed_6 = [
        {"name": f"bad_{i}.kicad_sch", "kind": "kicad_sch", "content": "(kicad_sch (version 20231120))"} for i in range(4)
    ] + [
        {"name": f"ok_{i}.kicad_sch", "kind": "kicad_sch", "content": SAMPLE_KICAD_SCH} for i in range(2)
    ]
    assert client.post(f"/api/projects/{pid_q2}/evidence", json={"hardware_files": mixed_6}).status_code == 200
    assert calls == MAX_KICAD_SCH_FILES

    # Round 2 Major #4: Nameless net with 2,000 `#PWR` nodes rejected; missing `(pin ...)` on `#FLG01` or empty `(node)` rejected!
    pwr_2000 = " ".join(f'(node (ref "#PWR{i}") (pin "1"))' for i in range(2000))
    nameless_spam = f'(export (version "E") (components (comp (ref "R1") (value "10k"))) (nets (net (code "99") {pwr_2000}) (net (code "1") (name "SDA") (node (ref "R1") (pin "1")))))'
    assert parse_kicad_netlist(nameless_spam)["valid"] is False
    no_pin_flg = SAMPLE_KICAD_I2C_FAULT_NET.replace("(nets", '(nets (net (code "20") (name "VIRTUAL") (node (ref "#FLG01")))', 1)
    assert parse_kicad_netlist(no_pin_flg)["valid"] is False
    empty_node = SAMPLE_KICAD_I2C_FAULT_NET.replace("(nets", '(nets (net (code "20") (name "VIRTUAL") (node))', 1)
    assert parse_kicad_netlist(empty_node)["valid"] is False

    # Round 2 Minor #1: Leading all-blank CSV rows (`,,` and `"",""`) MUST still be auto-detected & parsed via hardware_file!
    for bom_txt in (',,\nReference,Value\nR1,47k\n', '"",""\nReference,Value\nR1,47k\n'):
        assert looks_like_bom_csv(bom_txt) is True
        pid_b = _new_project(client)
        r_b = client.post(
            f"/api/projects/{pid_b}/evidence",
            files={"hardware_file": ("leading_blank.csv", bom_txt.encode("utf-8"), "text/csv")},
        )
        assert r_b.status_code == 200
        assert r_b.json()["hardware_file_statuses"][0]["parse_status"] == "parsed"


def test_review_round3_regressions_same_name_unconnected_dir_boms_containers_post_nets_spaces_and_long_blanks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)

    # Round 3 Critical #1: Isolated non-SDA pin U1.6 shared by filtered single-pin `unconnected-(dup)`, retained multi-pin `unconnected-(dup)`,
    # AND a 3rd net literally named `unconnected-(dup)#net4` -> distinct conflict labels preserved & auth False!
    same_name_unconn = SAMPLE_KICAD_I2C_FAULT_NET.replace(
        '(net (code "5") (name "unconnected-(U1-IO34-Pad6)")\n      (node (ref "U1") (pin "6") (pinfunction "IO34") (pintype "input")))',
        '(net (code "5") (name "unconnected-(dup)") (node (ref "U1") (pin "6") (pinfunction "IO34")))\n'
        '    (net (code "6") (name "unconnected-(dup)") (node (ref "U1") (pin "6") (pinfunction "IO34")) (node (ref "U1") (pin "7") (pinfunction "IO35")))\n'
        '    (net (code "7") (name "unconnected-(dup)#net5") (node (ref "U1") (pin "6") (pinfunction "IO34")) (node (ref "U1") (pin "8") (pinfunction "IO32")))',
    )
    parsed_same = parse_kicad_netlist(same_name_unconn, filename="same_unconn.net")
    assert parsed_same["valid"] is True
    u1_p6_conflict = next(c for c in parsed_same["netlist"]["pin_net_conflicts"] if c["pin"] == "U1.6")
    assert len(u1_p6_conflict["nets"]) == 3 and len(set(u1_p6_conflict["nets"])) == 3
    pid1 = _new_project(client)
    assert client.post(
        f"/api/projects/{pid1}/evidence",
        data={"onboard_pullup_confirmed": "no"},
        files={
            "netlist_file": ("same_unconn.net", same_name_unconn.encode("utf-8"), "text/plain"),
            "waveform_file": ("wf.csv", fault_csv.encode("utf-8"), "text/csv"),
        },
    ).status_code == 200
    client.post(f"/api/projects/{pid1}/analyze")
    assert client.get(f"/api/projects/{pid1}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 3 Critical #2: Different-directory same-basename BOMs MUST keep distinct identities and preserve pull-up conflict!
    pid2 = _new_project(client)
    assert client.post(
        f"/api/projects/{pid2}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    bom_conflict = "Reference,Value\nR_PU_SDA,4.7k\nR_PU_SCL,47k\n"
    bom_matching = "Reference,Value\nR_PU_SDA,47k\nR_PU_SCL,47k\n"
    path_a = "C:" + "/Users/alice/revA/bom.csv"
    path_b = "C:" + "/Users/alice/revB/bom.csv"
    assert client.post(
        f"/api/projects/{pid2}/evidence",
        files={"bom_file": (path_a, bom_conflict.encode("utf-8"), "text/csv")},
    ).status_code == 200
    assert client.post(
        f"/api/projects/{pid2}/evidence",
        files={"bom_file": (path_b, bom_matching.encode("utf-8"), "text/csv")},
    ).status_code == 200
    stored_hw2 = client.app.state.store.get(pid2)["hardware_files"]
    assert len(stored_hw2) == 2 and stored_hw2[0]["name"] != stored_hw2[1]["name"]
    assert "alice" not in json.dumps(stored_hw2)
    client.post(f"/api/projects/{pid2}/analyze")
    assert client.get(f"/api/projects/{pid2}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 3 Major #1: JSON container-typed sensitive fields (`credentials` dict & `api_tokens` list) MUST still be redacted!
    pid3 = _new_project(client)
    nl_with_containers = {
        **I2C_FAULT_NETLIST,
        "credentials": {"username": "lab_admin", "secret_val": "top_secret_123"},
        "api_tokens": ["tok_alpha", "tok_beta"],
    }
    assert client.post(f"/api/projects/{pid3}/evidence", json={"netlist_json": nl_with_containers}).status_code == 200
    stored_nl3 = client.app.state.store.get(pid3)["netlist_json"]
    assert stored_nl3["credentials"] == "[REDACTED_SECRET]"
    assert stored_nl3["api_tokens"] == "[REDACTED_SECRET]"
    assert isinstance(stored_nl3["nets"]["SDA"], list)

    # Round 3 Major #2: Post-redaction empty `nets` on KiCad .net MUST be rejected (not stored as Layer 2 parsed)!
    import api.projects as projects_mod

    orig_redact = projects_mod.redact_json_object
    monkeypatch.setattr(
        projects_mod,
        "redact_json_object",
        lambda obj: ({**obj, "nets": {}}, 0, []) if isinstance(obj, dict) and "nets" in obj else orig_redact(obj),
    )
    pid4 = _new_project(client)
    r_empty_nets = client.post(
        f"/api/projects/{pid4}/evidence",
        json={"hardware_files": [{"name": "dropped_nets.net", "kind": "netlist", "content": SAMPLE_KICAD_I2C_FAULT_NET}]},
    )
    monkeypatch.setattr(projects_mod, "redact_json_object", orig_redact)
    assert r_empty_nets.status_code == 200
    assert r_empty_nets.json()["current_layer"] == 1
    assert r_empty_nets.json()["hardware_file_statuses"][0]["parse_status"] == "unparsed"

    # Round 3 Major #3: Space-containing POSIX path in `.kicad_sch` label + JSON `waveform_filename` (200 & 422) MUST be redacted!
    spaced_opt = "/" + "opt/my corp/secret folder/bus"
    tok_wf = "sk-" + "proj-" + "11223344556677889900aabbcc"
    wf_bad_name = "C:" + f"/Users/carol/{tok_wf}_scope.csv"
    pid5 = _new_project(client)
    r_sch_sp = client.post(
        f"/api/projects/{pid5}/evidence",
        files={"schematic_file": ("sp.kicad_sch", SAMPLE_KICAD_SCH.replace('"I2C_INT"', f'"{spaced_opt}"').encode("utf-8"), "text/plain")},
    )
    assert r_sch_sp.status_code == 200
    r_wf_ok = client.post(
        f"/api/projects/{pid5}/evidence",
        json={"waveform_csv": fault_csv, "waveform_filename": wf_bad_name},
    )
    assert r_wf_ok.status_code == 200
    r_wf_422 = client.post(
        f"/api/projects/{pid5}/evidence",
        json={"waveform_csv": "not,a,valid,waveform", "waveform_filename": wf_bad_name},
    )
    assert r_wf_422.status_code == 422
    blob5 = json.dumps(
        {"stored": client.app.state.store.get(pid5), "wf422": r_wf_422.json()},
        ensure_ascii=False,
    )
    for forbidden in ("my corp", "secret folder", "carol", tok_wf):
        assert forbidden not in blob5

    # Round 3 Minor #1: 32 leading `,,` rows parsed cleanly; leading `,,` / `"",""` before ambiguous header STILL rejected!
    long_preamble_bom = (",," + "\n") * 32 + "Reference,Value\nR1,47k\n"
    assert looks_like_bom_csv(long_preamble_bom) is True
    assert parse_jlc_bom_csv(long_preamble_bom, filename="long_blank.csv")["valid"] is True
    for prefix in (',,\n', '"",""\n'):
        ambig_prefixed = prefix + 'Reference,Value,Extra;Reference;Designation\nR9,47k,Other;R1;47k\n'
        assert looks_like_bom_csv(ambig_prefixed) is False
        assert parse_jlc_bom_csv(ambig_prefixed, filename="ambig_pref.csv")["valid"] is False


def test_review_round4_regressions_long_filenames_nested_nets_embedded_spaces_pydantic_422_and_500_blank_bom() -> None:
    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)

    # Round 4 Critical #1: Two >240-char BOM filenames sharing the same 240-char prefix MUST stay distinct and preserve conflict!
    pid_bom = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_bom}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    long_prefix = "b" * 242
    bom_conflict = "Reference,Value\nR_PU_SDA,4.7k\nR_PU_SCL,47k\n"
    bom_matching = "Reference,Value\nR_PU_SDA,47k\nR_PU_SCL,47k\n"
    assert client.post(
        f"/api/projects/{pid_bom}/evidence",
        files={"bom_file": (f"{long_prefix}_rev1.csv", bom_conflict.encode("utf-8"), "text/csv")},
    ).status_code == 200
    assert client.post(
        f"/api/projects/{pid_bom}/evidence",
        files={"bom_file": (f"{long_prefix}_rev2.csv", bom_matching.encode("utf-8"), "text/csv")},
    ).status_code == 200
    hw_boms = client.app.state.store.get(pid_bom)["hardware_files"]
    assert len(hw_boms) == 2 and hw_boms[0]["name"] != hw_boms[1]["name"]
    assert all(h["name"].endswith(".csv") and len(h["name"]) <= 240 for h in hw_boms)
    client.post(f"/api/projects/{pid_bom}/analyze")
    assert client.get(f"/api/projects/{pid_bom}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 4 Major #1: >240-char `.net` filename preserves `.net` suffix so components-only KiCad `.net` STILL returns 422!
    pid_net = _new_project(client)
    comp_only_net = '(export (version "E") (components (comp (ref "R1") (value "47k"))))'
    r_long_net = client.post(
        f"/api/projects/{pid_net}/evidence",
        files={"netlist_file": ("n" * 245 + ".net", comp_only_net.encode("utf-8"), "text/plain")},
    )
    assert r_long_net.status_code == 422

    # Round 4 Major #2: Nested `metadata.nets.api_tokens` MUST be redacted (root netlist `nets` exception does NOT leak into metadata!)
    pid_meta = _new_project(client)
    nl_nested_meta = {
        **I2C_FAULT_NETLIST,
        "metadata": {"nets": {"api_tokens": ["nested_secret_tok_1"]}},
    }
    assert client.post(f"/api/projects/{pid_meta}/evidence", json={"netlist_json": nl_nested_meta}).status_code == 200
    stored_meta = client.app.state.store.get(pid_meta)["netlist_json"]
    assert stored_meta["metadata"]["nets"]["api_tokens"] == "[REDACTED_SECRET]"
    assert isinstance(stored_meta["nets"]["SDA"], list)

    # Round 4 Major #3: Embedded space-containing POSIX/Windows/UNC paths WITH prefix text MUST NOT leak trailing dir names!
    prefix_posix = "bus label /" + "opt/my corp/secret trail"
    prefix_win = "lib C:" + "/Users/alice/My Secret Lib"
    sch_embed = (
        SAMPLE_KICAD_SCH
        .replace('"I2C_INT"', f'"{prefix_posix}"')
        .replace('"Resistor_SMD:R_0603_1608Metric"', f'"{prefix_win}"', 1)
    )
    pid_emb = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_emb}/evidence",
        files={"schematic_file": ("emb.kicad_sch", sch_embed.encode("utf-8"), "text/plain")},
    ).status_code == 200
    emb_blob = json.dumps(client.app.state.store.get(pid_emb)["hardware_files"], ensure_ascii=False)
    for forbidden in ("my corp", "secret trail", "alice", "My Secret Lib"):
        assert forbidden not in emb_blob

    # Round 4 Major #4: Over-length `waveform_filename` Pydantic 422 MUST NOT echo raw path/secret in `input`!
    pid_wf422 = _new_project(client)
    huge_wf_name = "C:" + "/Users/dave/" + ("x" * 240) + "_scope.csv"
    r_wf_schema = client.post(
        f"/api/projects/{pid_wf422}/evidence",
        json={"waveform_filename": huge_wf_name},
    )
    assert r_wf_schema.status_code == 422
    assert "dave" not in json.dumps(r_wf_schema.json(), ensure_ascii=False)

    # Round 4 Major #5 & Minor #2: 500 leading blank rows + ambiguous header MUST fail closed; comma blank row + semicolon BOM MUST succeed!
    bom_500_ambig = (",," + "\n") * 500 + 'Reference,Value,Extra;Reference;Designation\nR9,47k,Other;R1;47k\n'
    assert looks_like_bom_csv(bom_500_ambig) is False
    assert parse_jlc_bom_csv(bom_500_ambig, filename="500_ambig.csv")["valid"] is False
    pid_500 = _new_project(client)
    r_500 = client.post(
        f"/api/projects/{pid_500}/evidence",
        json={"hardware_files": [{"name": "500_ambig.csv", "kind": "bom", "content": bom_500_ambig}]},
    )
    assert r_500.status_code == 200
    assert r_500.json()["current_layer"] == 1
    assert r_500.json()["hardware_file_statuses"][0]["parse_status"] == "unparsed"

    comma_blank_semi_bom = ",,\nReference;Value\nR1;47k\n"
    assert looks_like_bom_csv(comma_blank_semi_bom) is True
    parsed_cbs = parse_jlc_bom_csv(comma_blank_semi_bom, filename="semi_after_comma.csv")
    assert parsed_cbs["valid"] is True and parsed_cbs["entries"]["R1"]["resistance_ohm"] == 47_000.0


def test_review_round5_regressions_display_name_collision_unicode_line_sep_paren_paths_and_validation_422() -> None:
    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)

    # Round 5 Critical #1: Second BOM whose raw filename equals the shortened display name of an earlier >240-char BOM
    # MUST NOT overwrite BOM #1 or clear its pull-up conflict (`file_identity` keeps both distinct)!
    pid_col = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_col}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    long_bom_name = "c" * 246 + "_orig.csv"
    bom_conflict = "Reference,Value\nR_PU_SDA,4.7k\nR_PU_SCL,47k\n"
    bom_matching = "Reference,Value\nR_PU_SDA,47k\nR_PU_SCL,47k\n"
    r1 = client.post(
        f"/api/projects/{pid_col}/evidence",
        files={"bom_file": (long_bom_name, bom_conflict.encode("utf-8"), "text/csv")},
    )
    assert r1.status_code == 200
    shortened_display = r1.json()["hardware_file_statuses"][0]["name"]
    assert shortened_display != long_bom_name
    r2 = client.post(
        f"/api/projects/{pid_col}/evidence",
        files={"bom_file": (shortened_display, bom_matching.encode("utf-8"), "text/csv")},
    )
    assert r2.status_code == 200
    assert len(client.app.state.store.get(pid_col)["hardware_files"]) == 2
    client.post(f"/api/projects/{pid_col}/analyze")
    assert client.get(f"/api/projects/{pid_col}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 5 Critical #2: In-cell Unicode line separators (U+2028, NEL \x85, VT \x0b) inside BOM designator cell
    # MUST NOT split the CSV row or drop resistance conflict!
    for sep in ("\u2028", "\x85", "\x0b"):
        pid_sep = _new_project(client)
        assert client.post(
            f"/api/projects/{pid_sep}/evidence",
            json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
        ).status_code == 200
        bom_u = f"Reference,Value\nR_PU_SDA{sep}R99,4.7k\nR_PU_SCL,47k\n"
        parsed_u = parse_jlc_bom_csv(bom_u, filename="u_sep.csv")
        assert parsed_u["valid"] is True
        assert parsed_u["entries"]["R_PU_SDA"]["resistance_ohm"] == 4700.0
        assert parsed_u["entries"]["R99"]["resistance_ohm"] == 4700.0
        assert client.post(
            f"/api/projects/{pid_sep}/evidence",
            files={"bom_file": ("u_sep.csv", bom_u.encode("utf-8"), "text/csv")},
        ).status_code == 200
        client.post(f"/api/projects/{pid_sep}/analyze")
        assert client.get(f"/api/projects/{pid_sep}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 5 Major #1 & Minor #1: Embedded paths WITH parentheses (POSIX, Windows `Program Files (x86)`, UNC) MUST redact full tail!
    p_posix = "bus /" + "opt/Team (2026)/secret trail"
    p_win = "lib C:" + "/Program Files (x86)/KiCad Secret/mod"
    p_unc_sexp = "net \\\\\\\\" + "filesrv\\\\Dept (HK)\\\\Hidden Folder\\\\board"
    sch_parens = (
        SAMPLE_KICAD_SCH
        .replace('"I2C_INT"', f'"{p_posix}"')
        .replace('"SDA"', f'"{p_unc_sexp}"')
        .replace('"Resistor_SMD:R_0603_1608Metric"', f'"{p_win}"', 1)
    )
    pid_p = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_p}/evidence",
        files={"schematic_file": ("parens.kicad_sch", sch_parens.encode("utf-8"), "text/plain")},
    ).status_code == 200
    p_blob = json.dumps(client.app.state.store.get(pid_p)["hardware_files"], ensure_ascii=False)
    for forbidden in ("2026", "secret trail", "x86", "KiCad Secret", "Dept", "Hidden Folder"):
        assert forbidden not in p_blob

    # Round 5 Minor #1: Over-length JSON `hardware_files[].name` AND multipart Pydantic 422 MUST NOT echo raw input!
    pid_val = _new_project(client)
    over_hw_name = "C:" + "/Users/eve/" + ("y" * 240) + ".net"
    r_hw_422 = client.post(
        f"/api/projects/{pid_val}/evidence",
        json={"hardware_files": [{"name": over_hw_name, "kind": "netlist", "content": None}]},
    )
    assert r_hw_422.status_code == 422
    assert "eve" not in json.dumps(r_hw_422.json(), ensure_ascii=False)

    mp_bad_onboard = "C:" + "/Users/frank/secret_flag"
    r_mp_422 = client.post(
        f"/api/projects/{pid_val}/evidence",
        data={"onboard_pullup_confirmed": mp_bad_onboard},
        files={"netlist_file": ("ok.net", SAMPLE_KICAD_I2C_FAULT_NET.encode("utf-8"), "text/plain")},
    )
    assert r_mp_422.status_code == 422
    mp_detail = r_mp_422.json()["detail"]
    assert isinstance(mp_detail, list) and any("onboard_pullup_confirmed" in err.get("loc", []) for err in mp_detail)
    assert "frank" not in json.dumps(mp_detail, ensure_ascii=False)


def test_review_round6_regressions_exact_bom_identity_cr_only_bom_and_bracket_paren_paths() -> None:
    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)
    bom_conflict = "Reference,Value\nR_PU_SDA,4.7k\nR_PU_SCL,47k\n"
    bom_matching = "Reference,Value\nR_PU_SDA,47k\nR_PU_SCL,47k\n"

    # Round 6 Critical #1: BOM filenames differing only by case (`board.csv` vs `Board.csv`) or leading space (` board.csv`)
    # MUST stay distinct and preserve the earlier pull-up conflict (`allow_pullup_modification=False`)!
    for variant_name in ("Board.csv", " board.csv"):
        pid_c = _new_project(client)
        assert client.post(
            f"/api/projects/{pid_c}/evidence",
            json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(
            f"/api/projects/{pid_c}/evidence",
            files={"bom_file": ("board.csv", bom_conflict.encode("utf-8"), "text/csv")},
        ).status_code == 200
        assert client.post(
            f"/api/projects/{pid_c}/evidence",
            files={"bom_file": (variant_name, bom_matching.encode("utf-8"), "text/csv")},
        ).status_code == 200
        assert len(client.app.state.store.get(pid_c)["hardware_files"]) == 2
        client.post(f"/api/projects/{pid_c}/analyze")
        assert client.get(f"/api/projects/{pid_c}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 6 Critical #2: Classic Mac CR-only (`\r`) BOM CSV MUST parse cleanly and preserve pull-up conflict!
    cr_bom = "Reference,Value\rR_PU_SDA,4.7k\rR_PU_SCL,47k\r"
    assert looks_like_bom_csv(cr_bom) is True
    parsed_cr = parse_jlc_bom_csv(cr_bom, filename="cr_bom.csv")
    assert parsed_cr["valid"] is True and parsed_cr["entries"]["R_PU_SDA"]["resistance_ohm"] == 4700.0
    pid_cr = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_cr}/evidence",
        json={"netlist_json": I2C_FAULT_NETLIST, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    r_cr = client.post(
        f"/api/projects/{pid_cr}/evidence",
        files={"bom_file": ("cr_bom.csv", cr_bom.encode("utf-8"), "text/csv")},
    )
    assert r_cr.status_code == 200 and r_cr.json()["hardware_file_statuses"][0]["parse_status"] == "parsed"
    client.post(f"/api/projects/{pid_cr}/analyze")
    assert client.get(f"/api/projects/{pid_cr}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 6 Major #1: Square brackets (`Team [2026]/PrivateTail`), embedded secret inside path (`/opt/sk-proj-.../PrivateTail`),
    # AND outer closing paren with trailing prose (`(see C:/Program Files (x86)/app) trailing text`) MUST all behave cleanly!
    tok_mid = "sk-" + "proj-" + "1234567890abcdef1234567890"
    p_win_br = "lib C:" + "/Users/alice/Team [2026]/PrivateTail"
    p_posix_tok = "lbl /" + f"opt/{tok_mid}/SecretTail"
    p_outer_paren = "(see C:" + "/Program Files (x86)/PrivateApp) keep_outer_prose"
    sch_br = (
        SAMPLE_KICAD_SCH
        .replace('"Resistor_SMD:R_0603_1608Metric"', f'"{p_win_br}"', 1)
        .replace('"I2C_INT"', f'"{p_posix_tok}"')
        .replace('"SCL"', f'"{p_outer_paren}"')
    )
    pid_br = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_br}/evidence",
        files={"schematic_file": ("brackets.kicad_sch", sch_br.encode("utf-8"), "text/plain")},
    ).status_code == 200
    stored_sch = json.loads(client.app.state.store.get(pid_br)["hardware_files"][0]["content"])
    assert stored_sch["entries"]["R1"]["footprint"] == "lib [REDACTED_PATH]"
    assert "lbl [REDACTED_PATH]" in stored_sch["net_labels"]
    assert "(see [REDACTED_PATH]) keep_outer_prose" in stored_sch["net_labels"]
    br_blob = json.dumps(stored_sch, ensure_ascii=False)
    for forbidden in ("2026", "PrivateTail", "SecretTail", "PrivateApp", tok_mid, "alice"):
        assert forbidden not in br_blob


def test_review_round7_regressions_pullup_rail_voltage_conflict_and_fullwidth_path_redaction() -> None:
    import copy

    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)
    non_esp32_code = I2C_FAULT_CODE.replace("Wire.begin(21, 22)", "Wire.begin()")

    # Round 7 Critical #1a: Non-ESP32 JSON netlist with vcc_v=3.3 where SDA 2.2k pull-up is moved to +5V
    # (2.2k || 4.7k @ 5V with V_OL=0.4V = 3.07 mA > 3.0 mA!) MUST detect pull-up rail voltage conflict and block authorization!
    nl_5v_sda = copy.deepcopy(I2C_FAULT_NETLIST)
    for comp in nl_5v_sda["components"]:
        if "ESP32" in comp.get("part", "").upper():
            comp["part"] = "ATmega328P"
        if comp["ref"] == "R_PU_SDA":
            comp["part"] = "2.2k"
    moved_pins = [p for p in nl_5v_sda["nets"]["3V3"] if p.startswith("R_PU_SDA.")]
    nl_5v_sda["nets"]["3V3"] = [p for p in nl_5v_sda["nets"]["3V3"] if p not in moved_pins]
    nl_5v_sda["nets"]["+5V"] = moved_pins

    ci_5v_sda = analyze_circuit(hardware_files=[], netlist_json=nl_5v_sda, qa_answers={})
    assert ci_5v_sda["has_pullup_rail_voltage_conflict"] is True
    assert 5.0 in ci_5v_sda["sda_pullup_rail_voltages"]
    assert 3.3 in ci_5v_sda["scl_pullup_rail_voltages"]
    assert ci_5v_sda["pullup_sink_ma_exact"] is not None and ci_5v_sda["pullup_sink_ma_exact"] > 2.0

    pid_5v = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_5v}/evidence",
        json={"netlist_json": nl_5v_sda, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_5v}/analyze").status_code == 200
    dbg_5v = client.get(f"/api/projects/{pid_5v}/pipeline-debug").json()
    assert dbg_5v["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 7 Critical #1b: Generic VDD rail declared as 5.0V via net_voltages while vcc_v=3.3 MUST also block!
    nl_nv_conflict = copy.deepcopy(I2C_FAULT_NETLIST)
    for comp in nl_nv_conflict["components"]:
        if "ESP32" in comp.get("part", "").upper():
            comp["part"] = "ATmega328P"
        if comp["ref"] == "R_PU_SDA":
            comp["part"] = "2.2k"
    nl_nv_conflict["nets"]["VDD"] = nl_nv_conflict["nets"].pop("3V3")
    nl_nv_conflict["net_voltages"] = {"VDD": 5.0}
    pid_nv = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_nv}/evidence",
        json={"netlist_json": nl_nv_conflict, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_nv}/analyze").status_code == 200
    assert client.get(f"/api/projects/{pid_nv}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 7 Critical #1c: Consistent 5V ATmega328P board (BOTH pull-ups on +5V + vcc_v=5.0):
    # 47k pull-ups authorize (47k || 4.7k @ 5V with V_OL=0.4V = 1.08 mA <= 3mA), while 2.2k pull-up blocks (3.07 mA > 3mA)!
    nl_consistent_5v_ok = copy.deepcopy(I2C_FAULT_NETLIST)
    nl_consistent_5v_ok["vcc_v"] = 5.0
    for comp in nl_consistent_5v_ok["components"]:
        if "ESP32" in comp.get("part", "").upper():
            comp["part"] = "ATmega328P"
    nl_consistent_5v_ok["nets"]["+5V"] = nl_consistent_5v_ok["nets"].pop("3V3")
    pid_5v_ok = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_5v_ok}/evidence",
        json={"netlist_json": nl_consistent_5v_ok, "waveform_csv": make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=5.0), "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_5v_ok}/analyze").status_code == 200
    assert client.get(f"/api/projects/{pid_5v_ok}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is True

    nl_consistent_5v_over = copy.deepcopy(nl_consistent_5v_ok)
    for comp in nl_consistent_5v_over["components"]:
        if comp["ref"] == "R_PU_SDA":
            comp["part"] = "2.2k"
    pid_5v_over = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_5v_over}/evidence",
        json={"netlist_json": nl_consistent_5v_over, "waveform_csv": make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=5.0), "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_5v_over}/analyze").status_code == 200
    assert client.get(f"/api/projects/{pid_5v_over}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 7 Major #1: Full-width brackets/parentheses inside embedded paths (`Team （2026）/BoardFolder`,
    # `Team 【2026】/BoardFolder`, outer full-width parens preserving trailing CJK prose) MUST redact completely!
    fp_fw = "LocalLib:C:" + "/Users/alice/Team （2026）/BoardFolder"
    lbl_fw = "（見 C:" + "/Users/alice/Team （2026）/BoardFolder）保留外層文字"
    lbl_cjk_br = "lbl /" + "Users/alice/專案【2026】/BoardFolder，保留中文"
    sch_fw = (
        SAMPLE_KICAD_SCH
        .replace('"Resistor_SMD:R_0603_1608Metric"', f'"{fp_fw}"', 1)
        .replace('"I2C_INT"', f'"{lbl_fw}"')
        .replace('"SCL"', f'"{lbl_cjk_br}"')
    )
    pid_fw = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_fw}/evidence",
        files={"schematic_file": ("fullwidth.kicad_sch", sch_fw.encode("utf-8"), "text/plain")},
    ).status_code == 200
    stored_fw = json.loads(client.app.state.store.get(pid_fw)["hardware_files"][0]["content"])
    assert stored_fw["entries"]["R1"]["footprint"] == "LocalLib:[REDACTED_PATH]"
    assert "（見 [REDACTED_PATH]）保留外層文字" in stored_fw["net_labels"]
    assert "lbl [REDACTED_PATH]，保留中文" in stored_fw["net_labels"]
    fw_blob = json.dumps(stored_fw, ensure_ascii=False)
    for forbidden in ("2026", "BoardFolder", "alice", "專案"):
        assert forbidden not in fw_blob


def test_review_round8_regressions_padded_net_voltages_power_in_domains_and_bracket_inner_punct() -> None:
    import copy

    client = _client()
    fault_csv = make_i2c_csv(0x77, ack=False, tau_us=2.5)
    non_esp32_code = I2C_FAULT_CODE.replace("Wire.begin(21, 22)", "Wire.begin()")

    # Round 8 Critical #1: Whitespace-padded net name `" VDD "` matched by exact `net_voltages[" VDD "] = 5.0`
    # while `vcc_v=3.3` MUST NOT drop exact key lookup and MUST block pull-up authorization!
    nl_padded = copy.deepcopy(I2C_FAULT_NETLIST)
    for comp in nl_padded["components"]:
        if "ESP32" in comp.get("part", "").upper():
            comp["part"] = "ATmega328P"
        if comp["ref"] == "R_PU_SDA":
            comp["part"] = "2.2k"
    moved_sda = [p for p in nl_padded["nets"]["3V3"] if p.startswith("R_PU_SDA.")]
    nl_padded["nets"]["3V3"] = [p for p in nl_padded["nets"]["3V3"] if p not in moved_sda]
    nl_padded["nets"][" VDD "] = moved_sda
    nl_padded["net_voltages"] = {" VDD ": 5.0}

    ci_padded = analyze_circuit(hardware_files=[], netlist_json=nl_padded, qa_answers={})
    assert ci_padded["has_pullup_rail_voltage_conflict"] is True
    assert 5.0 in ci_padded["sda_pullup_rail_voltages"]

    pid_pad = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_pad}/evidence",
        json={"netlist_json": nl_padded, "waveform_csv": fault_csv, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_pad}/analyze").status_code == 200
    assert client.get(f"/api/projects/{pid_pad}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 8 Critical #2: KiCad `.net` with MCU `power_in` pins (`VDDIO2`, `AVDD`, or unnamed `power_in`) on `1V8`
    # while pull-ups go to `5V` MUST NOT infer `vcc_v=5.0` and MUST block pull-up authorization!
    for pin_name in ("VDDIO2", "AVDD", ""):
        pinfunc_clause = f' (pinfunction "{pin_name}")' if pin_name else ""
        kicad_split_io = f"""(export (version "E")
          (components
            (comp (ref "U1") (value "STM32L476"))
            (comp (ref "R1") (value "47k"))
            (comp (ref "R2") (value "47k")))
          (nets
            (net (code "1") (name "5V")
              (node (ref "R1") (pin "1") (pintype "passive"))
              (node (ref "R2") (pin "1") (pintype "passive")))
            (net (code "2") (name "1V8")
              (node (ref "U1") (pin "14"){pinfunc_clause} (pintype "power_in")))
            (net (code "3") (name "GND")
              (node (ref "U1") (pin "1") (pinfunction "GND") (pintype "power_in")))
            (net (code "4") (name "SDA")
              (node (ref "U1") (pin "2") (pinfunction "SDA") (pintype "bidirectional"))
              (node (ref "R1") (pin "2") (pintype "passive")))
            (net (code "5") (name "SCL")
              (node (ref "U1") (pin "3") (pinfunction "SCL") (pintype "bidirectional"))
              (node (ref "R2") (pin "2") (pintype "passive")))))
        """
        parsed_io = parse_kicad_netlist(kicad_split_io, filename=f"split_{pin_name or 'unnamed'}.net")
        assert parsed_io["valid"] is True
        assert "vcc_v" not in parsed_io["netlist"]
        pid_io = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid_io}/evidence",
            files={"netlist_file": (f"split_{pin_name or 'unnamed'}.net", kicad_split_io.encode("utf-8"), "text/plain")},
            data={"onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(
            f"/api/projects/{pid_io}/evidence",
            json={"waveform_csv": make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=5.0)},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid_io}/analyze").status_code == 200
        assert client.get(f"/api/projects/{pid_io}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 8 Major #1: Full-width comma & ASCII punctuation INSIDE balanced brackets (`Team（Board，2026）/PrivateFolder`,
    # `Team (Board, 2026)/PrivateFolder`) MUST redact completely in stored schematic data while preserving outer parens & trailing prose!
    fp_inner_comma = "LocalLib:C:" + "/Users/alice/Team（Board，2026）/PrivateFolder"
    lbl_inner_comma = "（見 C:" + "/Users/alice/Team（Board，2026）/PrivateFolder）保留外層文字"
    lbl_ascii_comma = "(see C:" + "/Users/alice/Team (Board, 2026)/PrivateFolder) keep_outer_prose"
    sch_ic = (
        SAMPLE_KICAD_SCH
        .replace('"Resistor_SMD:R_0603_1608Metric"', f'"{fp_inner_comma}"', 1)
        .replace('"I2C_INT"', f'"{lbl_inner_comma}"')
        .replace('"SCL"', f'"{lbl_ascii_comma}"')
    )
    pid_ic = _new_project(client)
    assert client.post(
        f"/api/projects/{pid_ic}/evidence",
        files={"schematic_file": ("inner_comma.kicad_sch", sch_ic.encode("utf-8"), "text/plain")},
    ).status_code == 200
    stored_ic = json.loads(client.app.state.store.get(pid_ic)["hardware_files"][0]["content"])
    assert stored_ic["entries"]["R1"]["footprint"] == "LocalLib:[REDACTED_PATH]"
    assert "（見 [REDACTED_PATH]）保留外層文字" in stored_ic["net_labels"]
    assert "(see [REDACTED_PATH]) keep_outer_prose" in stored_ic["net_labels"]
    ic_blob = json.dumps(stored_ic, ensure_ascii=False)
    for forbidden in ("Board", "2026", "PrivateFolder", "alice"):
        assert forbidden not in ic_blob


def test_review_round9_regressions_signed_hierarchical_rails_bus_net_voltages_and_vssa_ground() -> None:
    import copy

    client = _client()
    fault_csv_5v = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=5.0)
    fault_csv_3v3 = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=3.3)
    non_esp32_code = I2C_FAULT_CODE.replace("Wire.begin(21, 22)", "Wire.begin()")

    def _make_kicad_5v_board(extra_power_in_net: str, extra_pinfunc: str = "VDD_AUX") -> str:
        return f"""(export (version "E")
          (components
            (comp (ref "U1") (value "ATmega328P"))
            (comp (ref "R1") (value "47k"))
            (comp (ref "R2") (value "47k")))
          (nets
            (net (code "1") (name "+5V")
              (node (ref "U1") (pin "1") (pinfunction "VCC") (pintype "power_in"))
              (node (ref "R1") (pin "1") (pintype "passive"))
              (node (ref "R2") (pin "1") (pintype "passive")))
            (net (code "2") (name "{extra_power_in_net}")
              (node (ref "U1") (pin "2") (pinfunction "{extra_pinfunc}") (pintype "power_in")))
            (net (code "3") (name "SDA")
              (node (ref "U1") (pin "3") (pinfunction "SDA") (pintype "bidirectional"))
              (node (ref "R1") (pin "2") (pintype "passive")))
            (net (code "4") (name "SCL")
              (node (ref "U1") (pin "4") (pinfunction "SCL") (pintype "bidirectional"))
              (node (ref "R2") (pin "2") (pintype "passive")))))
        """

    # Round 9 Critical #1: Negative rail `-5V` and hierarchical sheet path `/5V/VDD` on MCU `power_in`
    # MUST NOT be misread as `+5.0 V`, MUST suppress `vcc_v` inference, and MUST block authorization!
    for bad_rail in ("-5V", "/5V/VDD", "VEE_-5V"):
        net_txt = _make_kicad_5v_board(bad_rail)
        parsed_bad = parse_kicad_netlist(net_txt, filename="bad_rail.net")
        assert parsed_bad["valid"] is True
        assert "vcc_v" not in parsed_bad["netlist"], f"unexpected vcc_v for {bad_rail}"
        pid_bad = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid_bad}/evidence",
            files={"netlist_file": ("bad_rail.net", net_txt.encode("utf-8"), "text/plain")},
            data={"onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid_bad}/evidence", json={"waveform_csv": fault_csv_5v}).status_code == 200
        assert client.post(f"/api/projects/{pid_bad}/analyze").status_code == 200
        assert client.get(f"/api/projects/{pid_bad}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 9 Major #2: Analog/digital ground return nets (`VSSA`, `VSSD`, `VSSIO`, `AGND`, `/5V/VSSA`)
    # MUST be cleanly skipped as ground (NOT treated as unknown power rails!), preserving vcc_v=5.0 and authorization!
    for gnd_rail in ("VSSA", "VSSD", "VSSIO", "AGND", "/5V/VSSA"):
        net_gnd = _make_kicad_5v_board(gnd_rail, extra_pinfunc="VSSA")
        parsed_gnd = parse_kicad_netlist(net_gnd, filename="gnd_ok.net")
        assert parsed_gnd["valid"] is True
        assert parsed_gnd["netlist"].get("vcc_v") == 5.0, f"ground rail {gnd_rail} broke vcc_v inference"
        pid_gnd = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid_gnd}/evidence",
            files={"netlist_file": ("gnd_ok.net", net_gnd.encode("utf-8"), "text/plain")},
            data={"onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid_gnd}/evidence", json={"waveform_csv": fault_csv_5v}).status_code == 200
        assert client.post(f"/api/projects/{pid_gnd}/analyze").status_code == 200
        assert client.get(f"/api/projects/{pid_gnd}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is True

    # Round 9 Major #1: JSON netlist with `net_voltages` annotating `SDA`, `SCL`, and `GND` alongside `3V3`
    # MUST NOT treat SDA/SCL/GND as pull-up power rails and MUST keep both branches complete & authorized!
    nl_bus_nv = copy.deepcopy(I2C_FAULT_NETLIST)
    for comp in nl_bus_nv["components"]:
        if "ESP32" in comp.get("part", "").upper():
            comp["part"] = "ATmega328P"
    nl_bus_nv["net_voltages"] = {"3V3": 3.3, "SDA": 3.3, "SCL": 3.3, "GND": 0.0}
    ci_bus_nv = analyze_circuit(hardware_files=[], netlist_json=nl_bus_nv, qa_answers={})
    assert ci_bus_nv["has_pullup_rail_voltage_conflict"] is False
    assert ci_bus_nv["sda_pullup_complete"] is True and ci_bus_nv["scl_pullup_complete"] is True
    pid_bus_nv = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_bus_nv}/evidence",
        json={"netlist_json": nl_bus_nv, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_bus_nv}/analyze").status_code == 200
    assert client.get(f"/api/projects/{pid_bus_nv}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is True


def test_review_round10_regressions_spaced_signed_voltages_si_case_hierarchical_bus_and_power_gnd_names() -> None:
    from analyzers.kicad_parser import rail_voltage_from_net_name
    from analyzers.units import parse_voltage_v

    client = _client()
    fault_csv_5v = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=5.0)
    fault_csv_3v3 = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=3.3)
    non_esp32_code = I2C_FAULT_CODE.replace("Wire.begin(21, 22)", "Wire.begin()")

    # Round 10 Critical #2: Preserve SI prefix scaling for microvolts / millivolts even under uppercase normalization!
    assert parse_voltage_v("5uV") == pytest.approx(5e-6)
    assert parse_voltage_v("5UV") == pytest.approx(5e-6)
    assert parse_voltage_v("5mV") == pytest.approx(5e-3)
    assert parse_voltage_v("5nV") == pytest.approx(5e-9)
    assert rail_voltage_from_net_name("VCC_5uV") == pytest.approx(5e-6)
    assert rail_voltage_from_net_name("VCC_5mV") == pytest.approx(5e-3)
    assert rail_voltage_from_net_name("VCC_- 5V") == -5.0
    assert rail_voltage_from_net_name("VCC_5V_3.3 V") is None

    def _make_kicad_5v_board(extra_power_in_net: str, extra_pinfunc: str = "VDD_AUX") -> str:
        return f"""(export (version "E")
          (components
            (comp (ref "U1") (value "ATmega328P"))
            (comp (ref "R1") (value "47k"))
            (comp (ref "R2") (value "47k")))
          (nets
            (net (code "1") (name "+5V")
              (node (ref "U1") (pin "1") (pinfunction "VCC") (pintype "power_in"))
              (node (ref "R1") (pin "1") (pintype "passive"))
              (node (ref "R2") (pin "1") (pintype "passive")))
            (net (code "2") (name "{extra_power_in_net}")
              (node (ref "U1") (pin "2") (pinfunction "{extra_pinfunc}") (pintype "power_in")))
            (net (code "3") (name "SDA")
              (node (ref "U1") (pin "3") (pinfunction "SDA") (pintype "bidirectional"))
              (node (ref "R1") (pin "2") (pintype "passive")))
            (net (code "4") (name "SCL")
              (node (ref "U1") (pin "4") (pinfunction "SCL") (pintype "bidirectional"))
              (node (ref "R2") (pin "2") (pintype "passive")))))
        """

    # Round 10 Critical #1, Critical #2 & Major #1:
    # Spaced negative sign (`VCC_- 5V`), spaced second voltage (`VCC_5V_3.3 V`), microvolt/millivolt rails (`VCC_5uV`, `VCC_5mV`),
    # and contradictory power-domain+ground names (`VDDIO_GND`, `VCCB_GND`, `VCCA_GND`, `AVDD_GND`) MUST suppress vcc_v and block!
    for bad_net in ("VCC_- 5V", "VCC_5V_3.3 V", "VCC_5uV", "VCC_5mV", "VDDIO_GND", "VCCB_GND", "VCCA_GND", "AVDD_GND"):
        net_txt = _make_kicad_5v_board(bad_net)
        parsed = parse_kicad_netlist(net_txt, filename="round10_bad.net")
        assert parsed["valid"] is True
        assert "vcc_v" not in parsed["netlist"], f"unexpected vcc_v for {bad_net}"
        pid_b = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid_b}/evidence",
            files={"netlist_file": ("round10_bad.net", net_txt.encode("utf-8"), "text/plain")},
            data={"onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid_b}/evidence", json={"waveform_csv": fault_csv_5v}).status_code == 200
        assert client.post(f"/api/projects/{pid_b}/analyze").status_code == 200
        assert client.get(f"/api/projects/{pid_b}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Positive control: `GND_5V` MUST stay skipped as ground return and preserve vcc_v=5.0 + authorization!
    net_gnd5 = _make_kicad_5v_board("GND_5V", extra_pinfunc="GND")
    parsed_g5 = parse_kicad_netlist(net_gnd5, filename="gnd5_ok.net")
    assert parsed_g5["valid"] is True and parsed_g5["netlist"].get("vcc_v") == 5.0
    pid_g5 = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_g5}/evidence",
        files={"netlist_file": ("gnd5_ok.net", net_gnd5.encode("utf-8"), "text/plain")},
        data={"onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_g5}/evidence", json={"waveform_csv": fault_csv_5v}).status_code == 200
    assert client.post(f"/api/projects/{pid_g5}/analyze").status_code == 200
    assert client.get(f"/api/projects/{pid_g5}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is True

    # Round 10 Critical #3: Series resistors between `SDA <-> /Remote/SDA` and `SCL <-> /Remote/SCL`
    # with `net_voltages` = 3.3V on those hierarchical signal nets MUST NOT count as pull-up power rails!
    nl_hier_series = {
        "board": "Hierarchical Series Signal Test",
        "vcc_v": 3.3,
        "components": [
            {"ref": "U1", "part": "ATmega328P", "type": "mcu"},
            {"ref": "U2", "part": "BME280", "type": "sensor", "sdo_pin": "GND"},
            {"ref": "R_SER_SDA", "part": "47k", "type": "resistor", "populated": True},
            {"ref": "R_SER_SCL", "part": "47k", "type": "resistor", "populated": True},
        ],
        "nets": {
            "3V3": ["U1.3V3", "U2.VDD"],
            "GND": ["U1.GND", "U2.GND", "U2.SDO"],
            "SDA": ["U1.SDA", "U2.SDA", "R_SER_SDA.1"],
            "/Remote/SDA": ["R_SER_SDA.2"],
            "SCL": ["U1.SCL", "U2.SCL", "R_SER_SCL.1"],
            "/Remote/SCL": ["R_SER_SCL.2"],
        },
        "net_voltages": {"/Remote/SDA": 3.3, "/Remote/SCL": 3.3},
    }
    ci_hs = analyze_circuit(hardware_files=[], netlist_json=nl_hier_series, qa_answers={})
    assert ci_hs["sda_pullup_complete"] is False and ci_hs["scl_pullup_complete"] is False
    pid_hs = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_hs}/evidence",
        json={"netlist_json": nl_hier_series, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_hs}/analyze").status_code == 200
    assert client.get(f"/api/projects/{pid_hs}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False


def test_review_round11_regressions_uppercase_compound_si_prefixes_and_lower_voltage_remote_io() -> None:
    import copy

    client = _client()
    fault_csv_5v = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=5.0)
    fault_csv_3v3 = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=3.3)
    non_esp32_code = I2C_FAULT_CODE.replace("Wire.begin(21, 22)", "Wire.begin()")

    # Round 11 Critical #1: Compound rail names containing uppercase P/N/U SI prefixes (`VCC_5V_5UV`, `VCC_5V_5NV`, `VCC_5V_5PV`)
    # MUST be matched as conflicting secondary voltages, suppressing `vcc_v` and blocking pull-up authorization!
    for bad_compound in ("VCC_5V_5UV", "VCC_5V_5NV", "VCC_5V_5PV", "VCC_5V_5uV"):
        net_txt = f"""(export (version "E")
          (components
            (comp (ref "U1") (value "ATmega328P"))
            (comp (ref "R1") (value "47k"))
            (comp (ref "R2") (value "47k")))
          (nets
            (net (code "1") (name "+5V")
              (node (ref "U1") (pin "1") (pinfunction "VCC") (pintype "power_in"))
              (node (ref "R1") (pin "1") (pintype "passive"))
              (node (ref "R2") (pin "1") (pintype "passive")))
            (net (code "2") (name "{bad_compound}")
              (node (ref "U1") (pin "2") (pinfunction "VDD_AUX") (pintype "power_in")))
            (net (code "3") (name "SDA")
              (node (ref "U1") (pin "3") (pinfunction "SDA") (pintype "bidirectional"))
              (node (ref "R1") (pin "2") (pintype "passive")))
            (net (code "4") (name "SCL")
              (node (ref "U1") (pin "4") (pinfunction "SCL") (pintype "bidirectional"))
              (node (ref "R2") (pin "2") (pintype "passive")))))
        """
        parsed = parse_kicad_netlist(net_txt, filename="compound_si.net")
        assert parsed["valid"] is True
        assert "vcc_v" not in parsed["netlist"], f"unexpected vcc_v for {bad_compound}"
        pid_c = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid_c}/evidence",
            files={"netlist_file": ("compound_si.net", net_txt.encode("utf-8"), "text/plain")},
            data={"onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid_c}/evidence", json={"waveform_csv": fault_csv_5v}).status_code == 200
        assert client.post(f"/api/projects/{pid_c}/analyze").status_code == 200
        assert client.get(f"/api/projects/{pid_c}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 11 Critical #2: Extra resistor connecting SDA to non-bus `REMOTE_IO` with LOWER (`1.8 V`, `0.0 V`)
    # OR HIGHER (`5.0 V`) `net_voltages` against `vcc_v=3.3` MUST flag conflict and block pull-up authorization!
    for remote_v in (1.8, 0.0, 5.0):
        nl_rem = copy.deepcopy(I2C_FAULT_NETLIST)
        for comp in nl_rem["components"]:
            if "ESP32" in comp.get("part", "").upper():
                comp["part"] = "ATmega328P"
        nl_rem["components"].append({"ref": "R_REM", "part": "10k", "type": "resistor", "populated": True})
        nl_rem["nets"]["SDA"].append("R_REM.1")
        nl_rem["nets"]["REMOTE_IO"] = ["R_REM.2"]
        nl_rem["net_voltages"] = {"REMOTE_IO": remote_v}

        ci_rem = analyze_circuit(hardware_files=[], netlist_json=nl_rem, qa_answers={})
        assert ci_rem["has_pullup_rail_voltage_conflict"] is True, f"expected conflict for REMOTE_IO={remote_v}"
        pid_r = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid_r}/evidence",
            json={"netlist_json": nl_rem, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid_r}/analyze").status_code == 200
        assert client.get(f"/api/projects/{pid_r}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False


def test_review_round12_regressions_unicode_minus_unconnected_power_ambiguous_rail_multiline_bom_and_boundaries() -> None:
    import copy
    from analyzers.kicad_parser import rail_voltage_from_net_name, voltages_conflict
    from analyzers.units import parse_voltage_v

    client = _client()
    fault_csv_5v = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=5.0)
    fault_csv_3v3 = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=3.3)
    non_esp32_code = I2C_FAULT_CODE.replace("Wire.begin(21, 22)", "Wire.begin()")

    # Round 12 Critical #1 & #2: Unicode minus (`U+2212`: `VCC_−5V`, `VCC_5V_−5V`) AND single-pin
    # `unconnected-(U1-VDD_AUX-Pad2)` with `pintype="power_in"` MUST suppress `vcc_v` and block authorization!
    assert rail_voltage_from_net_name("VCC_\u22125V") == -5.0
    assert rail_voltage_from_net_name("VCC_5V_\u22125V") is None
    for extra_net in ("VCC_\u22125V", "VCC_5V_\u22125V", "unconnected-(U1-VDD_AUX-Pad2)"):
        net_txt = f"""(export (version "E")
          (components
            (comp (ref "U1") (value "ATmega328P"))
            (comp (ref "R1") (value "47k"))
            (comp (ref "R2") (value "47k")))
          (nets
            (net (code "1") (name "+5V")
              (node (ref "U1") (pin "1") (pinfunction "VCC") (pintype "power_in"))
              (node (ref "R1") (pin "1") (pintype "passive"))
              (node (ref "R2") (pin "1") (pintype "passive")))
            (net (code "2") (name "{extra_net}")
              (node (ref "U1") (pin "2") (pinfunction "VDD_AUX") (pintype "power_in")))
            (net (code "3") (name "SDA")
              (node (ref "U1") (pin "3") (pinfunction "SDA") (pintype "bidirectional"))
              (node (ref "R1") (pin "2") (pintype "passive")))
            (net (code "4") (name "SCL")
              (node (ref "U1") (pin "4") (pinfunction "SCL") (pintype "bidirectional"))
              (node (ref "R2") (pin "2") (pintype "passive")))))
        """
        parsed = parse_kicad_netlist(net_txt, filename="round12_crit.net")
        assert parsed["valid"] is True
        assert "vcc_v" not in parsed["netlist"], f"unexpected vcc_v for {extra_net}"
        pid = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid}/evidence",
            files={"netlist_file": ("round12_crit.net", net_txt.encode("utf-8"), "text/plain")},
            data={"onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid}/evidence", json={"waveform_csv": fault_csv_5v}).status_code == 200
        assert client.post(f"/api/projects/{pid}/analyze").status_code == 200
        assert client.get(f"/api/projects/{pid}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 12 Critical #3: Populated extra resistor connecting SDA to ambiguous power-domain rail `VCC_3V3_5UV`
    # WITHOUT `net_voltages` MUST STILL flag rail conflict and block authorization!
    nl_ambig_rail = copy.deepcopy(I2C_FAULT_NETLIST)
    for comp in nl_ambig_rail["components"]:
        if "ESP32" in comp.get("part", "").upper():
            comp["part"] = "ATmega328P"
    nl_ambig_rail["components"].append({"ref": "R_AMBIG", "part": "10k", "type": "resistor", "populated": True})
    nl_ambig_rail["nets"]["SDA"].append("R_AMBIG.1")
    nl_ambig_rail["nets"]["VCC_3V3_5UV"] = ["R_AMBIG.2"]
    ci_amb = analyze_circuit(hardware_files=[], netlist_json=nl_ambig_rail, qa_answers={})
    assert ci_amb["has_pullup_rail_voltage_conflict"] is True
    pid_amb = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_amb}/evidence",
        json={"netlist_json": nl_ambig_rail, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_amb}/analyze").status_code == 200
    assert client.get(f"/api/projects/{pid_amb}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 12 Major #2: Confirmed-unpopulated (`populated=False`, no conflict) extra resistor to `1.8 V REMOTE_IO`
    # MUST NOT block a valid 3.3 V pull-up board, whereas unknown `populated=None` MUST STILL block!
    for pop_val, expect_allowed in ((False, True), (None, False)):
        nl_unpop = copy.deepcopy(I2C_FAULT_NETLIST)
        for comp in nl_unpop["components"]:
            if "ESP32" in comp.get("part", "").upper():
                comp["part"] = "ATmega328P"
        nl_unpop["components"].append({"ref": "R_REM", "part": "10k", "type": "resistor", "populated": pop_val})
        nl_unpop["nets"]["SDA"].append("R_REM.1")
        nl_unpop["nets"]["REMOTE_IO"] = ["R_REM.2"]
        nl_unpop["net_voltages"] = {"REMOTE_IO": 1.8}
        pid_up = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid_up}/evidence",
            json={"netlist_json": nl_unpop, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid_up}/analyze").status_code == 200
        assert (
            client.get(f"/api/projects/{pid_up}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"]
            is expect_allowed
        )

    # Round 12 Major #1: Multiline quoted BOM headers (`Designator,"Part\r\nValue"`) AND multiline quoted blank leading rows
    # MUST preserve `main` compatibility and parse cleanly via multipart upload!
    bom_ml_hdr = 'Designator,"Part\r\nValue"\r\nR_PU_SDA,4.7k\r\nR_PU_SCL,47k\r\n'
    bom_ml_blank = '" \r\n ",\r\nDesignator,Value\r\nR_PU_SDA,4.7k\r\nR_PU_SCL,47k\r\n'
    for fname, bom_txt in (("ml_hdr.csv", bom_ml_hdr), ("ml_blank.csv", bom_ml_blank)):
        assert looks_like_bom_csv(bom_txt) is True
        parsed_ml = parse_jlc_bom_csv(bom_txt, filename=fname)
        assert parsed_ml["valid"] is True and parsed_ml["entries"]["R_PU_SDA"]["resistance_ohm"] == 4700.0
        pid_ml = _new_project(client)
        r_ml = client.post(
            f"/api/projects/{pid_ml}/evidence",
            files={"bom_file": (fname, bom_txt.encode("utf-8"), "text/csv")},
        )
        assert r_ml.status_code == 200 and r_ml.json()["hardware_file_statuses"][0]["parse_status"] == "parsed"

    # Round 12 Minor #1 & #2: Symmetric 50 mV boundary (`3.25 V` and `3.35 V` both within 50 mV of `3.3 V`; `3.24 V`/`3.36 V` conflict)
    # AND explicit SI Giga `G` vs rejected lowercase `g` consistency between `parse_voltage_v` and `rail_voltage_from_net_name`!
    assert voltages_conflict(3.25, 3.3) is False
    assert voltages_conflict(3.35, 3.3) is False
    assert voltages_conflict(3.24, 3.3) is True
    assert voltages_conflict(3.36, 3.3) is True
    for edge_v, expect_ok in ((3.25, True), (3.35, True), (3.24, False), (3.36, False)):
        nl_edge = copy.deepcopy(I2C_FAULT_NETLIST)
        for comp in nl_edge["components"]:
            if "ESP32" in comp.get("part", "").upper():
                comp["part"] = "ATmega328P"
        nl_edge["components"].append({"ref": "R_EDGE", "part": "10k", "type": "resistor", "populated": True})
        nl_edge["nets"]["SDA"].append("R_EDGE.1")
        nl_edge["nets"]["REMOTE_IO"] = ["R_EDGE.2"]
        nl_edge["net_voltages"] = {"REMOTE_IO": edge_v}
        assert analyze_circuit(hardware_files=[], netlist_json=nl_edge, qa_answers={})["has_pullup_rail_voltage_conflict"] is (not expect_ok)

    assert parse_voltage_v("0.000000005GV") == pytest.approx(5.0)
    assert parse_voltage_v("0.000000005gV") is None
    assert rail_voltage_from_net_name("VCC_0.000000005GV") == pytest.approx(5.0)
    assert rail_voltage_from_net_name("VCC_0.000000005gV") is None


def test_review_round13_regressions_suffixed_unconnected_pins_generic_alias_rails_invalid_prefix_malformed_bom_and_dnp_consistency() -> None:
    import copy
    from analyzers.kicad_parser import rail_voltage_from_net_name

    client = _client()
    fault_csv_5v = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=5.0)
    fault_csv_3v3 = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=3.3)
    non_esp32_code = I2C_FAULT_CODE.replace("Wire.begin(21, 22)", "Wire.begin()")

    # Round 13 Critical #1: Unconnected `VDD_AUX` pin with missing `pintype` OR `pintype="passive"` MUST block `vcc_v` & auth!
    for pt_clause in ("", ' (pintype "passive")'):
        net_unconn_aux = f"""(export (version "E")
          (components
            (comp (ref "U1") (value "ATmega328P"))
            (comp (ref "R1") (value "47k"))
            (comp (ref "R2") (value "47k")))
          (nets
            (net (code "1") (name "+5V")
              (node (ref "U1") (pin "1") (pinfunction "VCC") (pintype "power_in"))
              (node (ref "R1") (pin "1") (pintype "passive"))
              (node (ref "R2") (pin "1") (pintype "passive")))
            (net (code "2") (name "unconnected-(U1-VDD_AUX-Pad2)")
              (node (ref "U1") (pin "2") (pinfunction "VDD_AUX"){pt_clause}))
            (net (code "3") (name "SDA")
              (node (ref "U1") (pin "3") (pinfunction "SDA") (pintype "bidirectional"))
              (node (ref "R1") (pin "2") (pintype "passive")))
            (net (code "4") (name "SCL")
              (node (ref "U1") (pin "4") (pinfunction "SCL") (pintype "bidirectional"))
              (node (ref "R2") (pin "2") (pintype "passive")))))
        """
        parsed_u = parse_kicad_netlist(net_unconn_aux, filename="unconn_aux.net")
        assert parsed_u["valid"] is True and "vcc_v" not in parsed_u["netlist"]
        pid_u = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid_u}/evidence",
            files={"netlist_file": ("unconn_aux.net", net_unconn_aux.encode("utf-8"), "text/plain")},
            data={"onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid_u}/evidence", json={"waveform_csv": fault_csv_5v}).status_code == 200
        assert client.post(f"/api/projects/{pid_u}/analyze").status_code == 200
        assert client.get(f"/api/projects/{pid_u}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 13 Critical #2: Extra populated SDA resistor tied to separate generic rail (`VDD`, `VCC`, `VDDIO`, `/Sheet/VDD`)
    # without `net_voltages` alongside `3V3` pull-ups MUST flag conflict and block authorization!
    for alias_net in ("VDD", "VCC", "VDDIO", "/Sheet/VDD"):
        nl_alias = copy.deepcopy(I2C_FAULT_NETLIST)
        for comp in nl_alias["components"]:
            if "ESP32" in comp.get("part", "").upper():
                comp["part"] = "ATmega328P"
        nl_alias["components"].append({"ref": "R_ALIAS", "part": "47k", "type": "resistor", "populated": True})
        nl_alias["nets"]["SDA"].append("R_ALIAS.1")
        nl_alias["nets"][alias_net] = ["R_ALIAS.2"]
        ci_al = analyze_circuit(hardware_files=[], netlist_json=nl_alias, qa_answers={})
        assert ci_al["has_pullup_rail_voltage_conflict"] is True, f"expected conflict for {alias_net}"
        pid_al = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid_al}/evidence",
            json={"netlist_json": nl_alias, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid_al}/analyze").status_code == 200
        assert client.get(f"/api/projects/{pid_al}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 13 Critical #3: Invalid lowercase `gV` segment inside compound rail `VCC_5V_0.000000005gV` MUST fail closed (`None`)!
    assert rail_voltage_from_net_name("VCC_5V_0.000000005gV") is None
    net_gv = """(export (version "E")
      (components
        (comp (ref "U1") (value "ATmega328P"))
        (comp (ref "R1") (value "47k"))
        (comp (ref "R2") (value "47k")))
      (nets
        (net (code "1") (name "+5V")
          (node (ref "U1") (pin "1") (pinfunction "VCC") (pintype "power_in"))
          (node (ref "R1") (pin "1") (pintype "passive"))
          (node (ref "R2") (pin "1") (pintype "passive")))
        (net (code "2") (name "VCC_5V_0.000000005gV")
          (node (ref "U1") (pin "2") (pinfunction "VDD_AUX") (pintype "power_in")))
        (net (code "3") (name "SDA")
          (node (ref "U1") (pin "3") (pinfunction "SDA") (pintype "bidirectional"))
          (node (ref "R1") (pin "2") (pintype "passive")))
        (net (code "4") (name "SCL")
          (node (ref "U1") (pin "4") (pinfunction "SCL") (pintype "bidirectional"))
          (node (ref "R2") (pin "2") (pintype "passive")))))
    """
    parsed_gv = parse_kicad_netlist(net_gv, filename="gv_compound.net")
    assert parsed_gv["valid"] is True and "vcc_v" not in parsed_gv["netlist"]
    pid_gv = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_gv}/evidence",
        files={"netlist_file": ("gv_compound.net", net_gv.encode("utf-8"), "text/plain")},
        data={"onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_gv}/evidence", json={"waveform_csv": fault_csv_5v}).status_code == 200
    assert client.post(f"/api/projects/{pid_gv}/analyze").status_code == 200
    assert client.get(f"/api/projects/{pid_gv}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 13 Major #1: Malformed quoted blank preamble `" " ,` MUST be rejected (strict CSV parity with `main`)!
    bad_preamble_bom = '" " ,\nDesignator,Value\nR_PU_SDA,4.7k\n'
    assert looks_like_bom_csv(bad_preamble_bom) is False
    assert parse_jlc_bom_csv(bad_preamble_bom, filename="bad_pre.csv")["valid"] is False
    pid_bp = _new_project(client)
    r_bp = client.post(
        f"/api/projects/{pid_bp}/evidence",
        files={"bom_file": ("bad_pre.csv", bad_preamble_bom.encode("utf-8"), "text/csv")},
    )
    assert r_bp.status_code == 200 and r_bp.json()["hardware_file_statuses"][0]["parse_status"] == "unparsed"

    # Round 13 Major #2: Confirmed DNP resistor to `REMOTE_IO` in KiCad `.net` AND confirmed `populated=False` resistor
    # to named `1V8` rail in JSON MUST NOT block an otherwise-valid 3.3 V pull-up circuit!
    kicad_dnp_rem = """(export (version "E")
      (components
        (comp (ref "U1") (value "ATmega328P"))
        (comp (ref "R1") (value "47k"))
        (comp (ref "R2") (value "47k"))
        (comp (ref "R_REM") (value "10k") (dnp)))
      (nets
        (net (code "1") (name "+3V3")
          (node (ref "U1") (pin "1") (pinfunction "VCC") (pintype "power_in"))
          (node (ref "R1") (pin "1") (pintype "passive"))
          (node (ref "R2") (pin "1") (pintype "passive")))
        (net (code "2") (name "GND")
          (node (ref "U1") (pin "4") (pinfunction "GND") (pintype "power_in")))
        (net (code "3") (name "SDA")
          (node (ref "U1") (pin "2") (pinfunction "SDA") (pintype "bidirectional"))
          (node (ref "R1") (pin "2") (pintype "passive"))
          (node (ref "R_REM") (pin "1") (pintype "passive")))
        (net (code "4") (name "SCL")
          (node (ref "U1") (pin "3") (pinfunction "SCL") (pintype "bidirectional"))
          (node (ref "R2") (pin "2") (pintype "passive")))
        (net (code "5") (name "REMOTE_IO")
          (node (ref "R_REM") (pin "2") (pintype "passive")))))
    """
    parsed_dr = parse_kicad_netlist(kicad_dnp_rem, filename="dnp_rem.net")
    assert parsed_dr["valid"] is True and parsed_dr["netlist"].get("vcc_v") == 3.3
    pid_dr = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_dr}/evidence",
        files={"netlist_file": ("dnp_rem.net", kicad_dnp_rem.encode("utf-8"), "text/plain")},
        data={"onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_dr}/evidence", json={"waveform_csv": fault_csv_3v3}).status_code == 200
    assert client.post(f"/api/projects/{pid_dr}/analyze").status_code == 200
    assert client.get(f"/api/projects/{pid_dr}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is True

    nl_unpop_1v8 = copy.deepcopy(I2C_FAULT_NETLIST)
    for comp in nl_unpop_1v8["components"]:
        if "ESP32" in comp.get("part", "").upper():
            comp["part"] = "ATmega328P"
    nl_unpop_1v8["components"].append({"ref": "R_OPT", "part": "10k", "type": "resistor", "populated": False})
    nl_unpop_1v8["nets"]["SDA"].append("R_OPT.1")
    nl_unpop_1v8["nets"]["1V8"] = ["R_OPT.2"]
    pid_u18 = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_u18}/evidence",
        json={"netlist_json": nl_unpop_1v8, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_u18}/analyze").status_code == 200
    assert client.get(f"/api/projects/{pid_u18}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is True


def test_review_round14_regressions_unconnected_voltage_pin_leading_dot_rails_dnp_unknown_rail_and_bom_preamble_delim() -> None:
    import copy
    from analyzers.kicad_parser import rail_voltage_from_net_name

    client = _client()
    fault_csv_5v = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=5.0)
    fault_csv_3v3 = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=3.3)
    non_esp32_code = I2C_FAULT_CODE.replace("Wire.begin(21, 22)", "Wire.begin()")

    # Round 14 Critical #1 & #2: Unconnected power pin named `unconnected-(U1-VDD_5V_AUX-Pad5)` (even with `pintype="passive"`),
    # AND leading-dot decimal voltage fragments (`VCC_5V_.000000005gV`, `VCC_5V_.5V`) MUST suppress `vcc_v` and block auth!
    assert rail_voltage_from_net_name("VCC_5V_.000000005gV") is None
    assert rail_voltage_from_net_name("VCC_5V_.5V") is None
    for extra_net, extra_pf, extra_pt in (
        ("unconnected-(U1-VDD_5V_AUX-Pad5)", "VDD_5V_AUX", "passive"),
        ("VCC_5V_.000000005gV", "VDD_AUX", "power_in"),
        ("VCC_5V_.5V", "VDD_AUX", "power_in"),
    ):
        net_txt = f"""(export (version "E")
          (components
            (comp (ref "U1") (value "ATmega328P"))
            (comp (ref "R1") (value "47k"))
            (comp (ref "R2") (value "47k")))
          (nets
            (net (code "1") (name "+5V")
              (node (ref "U1") (pin "1") (pinfunction "VCC") (pintype "power_in"))
              (node (ref "R1") (pin "1") (pintype "passive"))
              (node (ref "R2") (pin "1") (pintype "passive")))
            (net (code "2") (name "{extra_net}")
              (node (ref "U1") (pin "5") (pinfunction "{extra_pf}") (pintype "{extra_pt}")))
            (net (code "3") (name "SDA")
              (node (ref "U1") (pin "3") (pinfunction "SDA") (pintype "bidirectional"))
              (node (ref "R1") (pin "2") (pintype "passive")))
            (net (code "4") (name "SCL")
              (node (ref "U1") (pin "4") (pinfunction "SCL") (pintype "bidirectional"))
              (node (ref "R2") (pin "2") (pintype "passive")))))
        """
        parsed = parse_kicad_netlist(net_txt, filename="round14_crit.net")
        assert parsed["valid"] is True and "vcc_v" not in parsed["netlist"], f"unexpected vcc_v for {extra_net}"
        pid = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid}/evidence",
            files={"netlist_file": ("round14_crit.net", net_txt.encode("utf-8"), "text/plain")},
            data={"onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid}/evidence", json={"waveform_csv": fault_csv_5v}).status_code == 200
        assert client.post(f"/api/projects/{pid}/analyze").status_code == 200
        assert client.get(f"/api/projects/{pid}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 14 Critical #3: Confirmed-DNP sole SDA candidate tied to unverified `/Sheet/VDD` (or `VDD` alongside `3V3` SCL)
    # MUST NOT satisfy `sda_pullup_complete=True` and MUST block pull-up authorization!
    for unverified_dnp_rail in ("/Sheet/VDD", "VDD"):
        nl_dnp_unk = copy.deepcopy(I2C_FAULT_NETLIST)
        for comp in nl_dnp_unk["components"]:
            if "ESP32" in comp.get("part", "").upper():
                comp["part"] = "ATmega328P"
            if comp["ref"] == "R_PU_SDA":
                comp["populated"] = False
        moved = [p for p in nl_dnp_unk["nets"]["3V3"] if p.startswith("R_PU_SDA.")]
        nl_dnp_unk["nets"]["3V3"] = [p for p in nl_dnp_unk["nets"]["3V3"] if p not in moved]
        nl_dnp_unk["nets"][unverified_dnp_rail] = moved
        ci_du = analyze_circuit(hardware_files=[], netlist_json=nl_dnp_unk, qa_answers={})
        assert ci_du["sda_pullup_complete"] is False, f"DNP on {unverified_dnp_rail} must not complete SDA"
        pid_du = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid_du}/evidence",
            json={"netlist_json": nl_dnp_unk, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid_du}/analyze").status_code == 200
        assert client.get(f"/api/projects/{pid_du}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 14 Major #1: Quoted blank preamble using the WRONG delimiter relative to header (`" ";` before `,` header,
    # or `"",` before `;` header) MUST be rejected under strict CSV validation!
    for fname, bad_mix_bom in (
        ("semi_pre_comma_hdr.csv", '" ";\nDesignator,Value\nR_PU_SDA,4.7k\n'),
        ("comma_pre_semi_hdr.csv", '"",\nDesignator;Value\nR_PU_SDA;4.7k\n'),
    ):
        assert looks_like_bom_csv(bad_mix_bom) is False
        assert parse_jlc_bom_csv(bad_mix_bom, filename=fname)["valid"] is False
        pid_bm = _new_project(client)
        r_bm = client.post(
            f"/api/projects/{pid_bm}/evidence",
            files={"bom_file": (fname, bad_mix_bom.encode("utf-8"), "text/csv")},
        )
        assert r_bm.status_code == 200 and r_bm.json()["hardware_file_statuses"][0]["parse_status"] == "unparsed"


def test_review_round15_regressions_dual_dnp_mixed_vdd_3v3_and_second_col_quoted_bom_preamble() -> None:
    import copy

    client = _client()
    fault_csv_3v3 = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=3.3)
    non_esp32_code = I2C_FAULT_CODE.replace("Wire.begin(21, 22)", "Wire.begin()")

    # Round 15 Critical #1: Dual-DNP board (`R_PU_SDA` DNP on unverified `VDD` + `R_PU_SCL` DNP on known `3V3`, `vcc_v=3.3`)
    # MUST NOT credit `VDD` as compatible and MUST block pull-up modification authorization!
    nl_dual_dnp = copy.deepcopy(I2C_FAULT_NETLIST)
    for comp in nl_dual_dnp["components"]:
        if "ESP32" in comp.get("part", "").upper():
            comp["part"] = "ATmega328P"
        if comp["ref"] in ("R_PU_SDA", "R_PU_SCL"):
            comp["populated"] = False
    moved_sda = [p for p in nl_dual_dnp["nets"]["3V3"] if p.startswith("R_PU_SDA.")]
    nl_dual_dnp["nets"]["3V3"] = [p for p in nl_dual_dnp["nets"]["3V3"] if p not in moved_sda]
    nl_dual_dnp["nets"]["VDD"] = moved_sda

    ci_dd = analyze_circuit(hardware_files=[], netlist_json=nl_dual_dnp, qa_answers={})
    assert ci_dd["sda_pullup_complete"] is False
    pid_dd = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_dd}/evidence",
        json={"netlist_json": nl_dual_dnp, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_dd}/analyze").status_code == 200
    assert client.get(f"/api/projects/{pid_dd}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"] is False

    # Round 15 Major #1: Quoted blank cell in column 2+ using the WRONG delimiter (`;" "` before `,` header,
    # `,""` before `;` header) MUST be rejected, while matching-delimiter 2nd-col quoted blank rows & unquoted `,,` + `;` pass!
    for fname, bad_c2 in (
        ("semi_c2_comma_hdr.csv", ';" "\nDesignator,Value\nR_PU_SDA,4.7k\n'),
        ("comma_c2_semi_hdr.csv", ',""\nDesignator;Value\nR_PU_SDA;4.7k\n'),
    ):
        assert looks_like_bom_csv(bad_c2) is False
        assert parse_jlc_bom_csv(bad_c2, filename=fname)["valid"] is False
        pid_c2 = _new_project(client)
        r_c2 = client.post(
            f"/api/projects/{pid_c2}/evidence",
            files={"bom_file": (fname, bad_c2.encode("utf-8"), "text/csv")},
        )
        assert r_c2.status_code == 200 and r_c2.json()["hardware_file_statuses"][0]["parse_status"] == "unparsed"

    # Positive controls: matching 2nd-col quoted blank rows & unquoted comma blank row before semicolon header still parse!
    for ok_bom in (
        '," "\nDesignator,Value\nR_PU_SDA,4.7k\n',
        ';""\nDesignator;Value\nR_PU_SDA;4.7k\n',
        ',,\nReference;Value\nR_PU_SDA;4.7k\n',
    ):
        assert looks_like_bom_csv(ok_bom) is True
        assert parse_jlc_bom_csv(ok_bom, filename="ok_pre.csv")["valid"] is True


def test_review_round16_regressions_populated_unverified_vdd_with_peer_3v3_dnp_both_directions() -> None:
    import copy

    client = _client()
    fault_csv_3v3 = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=3.3)
    non_esp32_code = I2C_FAULT_CODE.replace("Wire.begin(21, 22)", "Wire.begin()")

    # Round 16 Critical #1: One line populated on unverified `VDD` + peer line DNP on `3V3` (both SDA/SCL directions!)
    # MUST flag rail voltage conflict and block authorization when `VDD` lacks `net_voltages`,
    # while explicitly verified `net_voltages={"VDD": 3.3}` MUST still pass!
    for pop_ref, dnp_ref in (("R_PU_SDA", "R_PU_SCL"), ("R_PU_SCL", "R_PU_SDA")):
        for net_volts, expect_allowed in ((None, False), ({"VDD": 3.3}, True)):
            nl = copy.deepcopy(I2C_FAULT_NETLIST)
            for comp in nl["components"]:
                if "ESP32" in comp.get("part", "").upper():
                    comp["part"] = "ATmega328P"
                if comp["ref"] == dnp_ref:
                    comp["populated"] = False
            moved = [p for p in nl["nets"]["3V3"] if p.startswith(f"{pop_ref}.")]
            nl["nets"]["3V3"] = [p for p in nl["nets"]["3V3"] if p not in moved]
            nl["nets"]["VDD"] = moved
            if net_volts is not None:
                nl["net_voltages"] = net_volts

            ci = analyze_circuit(hardware_files=[], netlist_json=nl, qa_answers={})
            assert ci["has_pullup_rail_voltage_conflict"] is (not expect_allowed)
            pid = _new_project(client, code=non_esp32_code)
            assert client.post(
                f"/api/projects/{pid}/evidence",
                json={"netlist_json": nl, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
            ).status_code == 200
            assert client.post(f"/api/projects/{pid}/analyze").status_code == 200
            assert (
                client.get(f"/api/projects/{pid}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"]
                is expect_allowed
            )

    # Also verify distinct explicit voltages within +/-50 mV of vcc_v across populated + DNP peer (3.35 V vs 3.25 V) are blocked!
    nl_split_v = copy.deepcopy(I2C_FAULT_NETLIST)
    for comp in nl_split_v["components"]:
        if "ESP32" in comp.get("part", "").upper():
            comp["part"] = "ATmega328P"
        if comp["ref"] == "R_PU_SCL":
            comp["populated"] = False
    sda_pin_list = [p for p in nl_split_v["nets"]["3V3"] if p.startswith("R_PU_SDA.")]
    scl_pin_list = [p for p in nl_split_v["nets"]["3V3"] if p.startswith("R_PU_SCL.")]
    nl_split_v["nets"]["3V3"] = [p for p in nl_split_v["nets"]["3V3"] if p not in sda_pin_list and p not in scl_pin_list]
    nl_split_v["nets"]["VCC_3V35"] = sda_pin_list
    nl_split_v["nets"]["VCC_3V25"] = scl_pin_list
    ci_split_v = analyze_circuit(hardware_files=[], netlist_json=nl_split_v, qa_answers={})
    assert ci_split_v["has_pullup_rail_voltage_conflict"] is True
    pid_sv = _new_project(client, code=non_esp32_code)
    assert client.post(
        f"/api/projects/{pid_sv}/evidence",
        json={"netlist_json": nl_split_v, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
    ).status_code == 200
    assert client.post(f"/api/projects/{pid_sv}/analyze").status_code == 200
    assert (
        client.get(f"/api/projects/{pid_sv}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"]
        is False
    )


def test_review_round17_regressions_equivalent_3v3_and_3300mv_kicad_net_both_directions() -> None:
    import copy
    from analyzers.units import parse_voltage_v

    assert parse_voltage_v("3300mV") == 3.3
    assert parse_voltage_v("5uV") == 5e-6
    assert parse_voltage_v("0.0033kV") == 3.3

    client = _client()
    fault_csv_3v3 = make_i2c_csv(0x77, ack=False, tau_us=2.5, vdd=3.3)
    non_esp32_code = I2C_FAULT_CODE.replace("Wire.begin(21, 22)", "Wire.begin()")

    # Round 17 Major #1: Native KiCad .net multipart uploads pairing `3V3` with equivalent `VCC_3300mV`
    # (both populated+DNP and populated+populated, in BOTH SDA/SCL directions) MUST NOT trigger a false `3.3 V / 3.3 V` conflict!
    for sda_rail, scl_rail in (("3V3", "VCC_3300mV"), ("VCC_3300mV", "3V3")):
        for dnp_on_3300mv in (True, False):
            r1_dnp = " (dnp)" if (dnp_on_3300mv and sda_rail == "VCC_3300mV") else ""
            r2_dnp = " (dnp)" if (dnp_on_3300mv and scl_rail == "VCC_3300mV") else ""
            net_body = f"""(export (version "E")
              (components
                (comp (ref "U1") (value "ATmega328P"))
                (comp (ref "R1") (value "47k"){r1_dnp})
                (comp (ref "R2") (value "47k"){r2_dnp}))
              (nets
                (net (code "1") (name "{sda_rail}") (node (ref "U1") (pin "1") (pinfunction "VDD")) (node (ref "R1") (pin "1")))
                (net (code "2") (name "{scl_rail}") (node (ref "R2") (pin "1")))
                (net (code "3") (name "/SDA") (node (ref "U1") (pin "2") (pinfunction "SDA")) (node (ref "R1") (pin "2")))
                (net (code "4") (name "/SCL") (node (ref "U1") (pin "3") (pinfunction "SCL")) (node (ref "R2") (pin "2")))))
            """
            pid = _new_project(client, code=non_esp32_code)
            r_ev = client.post(
                f"/api/projects/{pid}/evidence",
                data={"onboard_pullup_confirmed": "no"},
                files={"netlist_file": ("equiv_3v3_3300mv.net", net_body.encode("utf-8"), "text/plain")},
            )
            assert r_ev.status_code == 200
            assert r_ev.json()["hardware_file_statuses"][0]["parse_status"] == "parsed"
            assert client.post(
                f"/api/projects/{pid}/evidence",
                json={"waveform_csv": fault_csv_3v3, "waveform_filename": "wf.csv"},
            ).status_code == 200
            assert client.post(f"/api/projects/{pid}/analyze").status_code == 200
            assert (
                client.get(f"/api/projects/{pid}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"]
                is True
            )

    # Defense-in-depth: direct netlist_json with raw IEEE-754 float tail (`3.3000000000000003`) alongside `3V3` DNP still passes!
    for pop_ref, dnp_ref in (("R_PU_SDA", "R_PU_SCL"), ("R_PU_SCL", "R_PU_SDA")):
        nl_tail = copy.deepcopy(I2C_FAULT_NETLIST)
        for comp in nl_tail["components"]:
            if "ESP32" in comp.get("part", "").upper():
                comp["part"] = "ATmega328P"
            if comp["ref"] == dnp_ref:
                comp["populated"] = False
        moved = [p for p in nl_tail["nets"]["3V3"] if p.startswith(f"{pop_ref}.")]
        nl_tail["nets"]["3V3"] = [p for p in nl_tail["nets"]["3V3"] if p not in moved]
        nl_tail["nets"]["VDD"] = moved
        nl_tail["net_voltages"] = {"VDD": 3.3000000000000003}
        ci_tail = analyze_circuit(hardware_files=[], netlist_json=nl_tail, qa_answers={})
        assert ci_tail["has_pullup_rail_voltage_conflict"] is False
        pid_t = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid_t}/evidence",
            json={"netlist_json": nl_tail, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid_t}/analyze").status_code == 200
        assert (
            client.get(f"/api/projects/{pid_t}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"]
            is True
        )

    # Negative control: genuinely distinct mV rails (`VCC_3350mV` vs `VCC_3250mV` under `vcc_v=3.3`) remain blocked in BOTH directions!
    for pop_ref, dnp_ref in (("R_PU_SDA", "R_PU_SCL"), ("R_PU_SCL", "R_PU_SDA")):
        nl_mv_diff = copy.deepcopy(I2C_FAULT_NETLIST)
        for comp in nl_mv_diff["components"]:
            if "ESP32" in comp.get("part", "").upper():
                comp["part"] = "ATmega328P"
            if comp["ref"] == dnp_ref:
                comp["populated"] = False
        pop_pins = [p for p in nl_mv_diff["nets"]["3V3"] if p.startswith(f"{pop_ref}.")]
        dnp_pins = [p for p in nl_mv_diff["nets"]["3V3"] if p.startswith(f"{dnp_ref}.")]
        nl_mv_diff["nets"]["3V3"] = [p for p in nl_mv_diff["nets"]["3V3"] if p not in pop_pins and p not in dnp_pins]
        nl_mv_diff["nets"]["VCC_3350mV"] = pop_pins
        nl_mv_diff["nets"]["VCC_3250mV"] = dnp_pins
        ci_mv_diff = analyze_circuit(hardware_files=[], netlist_json=nl_mv_diff, qa_answers={})
        assert ci_mv_diff["has_pullup_rail_voltage_conflict"] is True
        pid_md = _new_project(client, code=non_esp32_code)
        assert client.post(
            f"/api/projects/{pid_md}/evidence",
            json={"netlist_json": nl_mv_diff, "waveform_csv": fault_csv_3v3, "onboard_pullup_confirmed": "no"},
        ).status_code == 200
        assert client.post(f"/api/projects/{pid_md}/analyze").status_code == 200
        assert (
            client.get(f"/api/projects/{pid_md}/pipeline-debug").json()["outbound_deidentified_input"]["allow_pullup_modification"]
            is False
        )
