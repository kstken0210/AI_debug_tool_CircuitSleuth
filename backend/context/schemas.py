"""[B04] Pydantic v2 Contracts matching frontend/src/types/diagnosis.ts 1-to-1.

- ID: B04 | Job: Define request/response schemas for Layer 1->2->3 progressive diagnosis & DiagnosisReport
- Depends on: pydantic
- Test: pytest tests/test_i2c_pipeline.py tests/test_api.py -v
"""

from __future__ import annotations

from typing import Any, Literal, Union
import re
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_PLAIN_TEXT_FORBIDDEN_RE = re.compile(r"[\x00-\x1f\x7f<>]")
_HOTSPOT_ID_PATTERN = r"\A[A-Za-z0-9._-]{1,64}\z"

EvidenceCategory = Literal["confirmed_fact", "derived_result", "hypothesis", "unknown"]
EvidenceStrength = Literal["High", "Medium", "Low"]
HardwareParseStatus = Literal["parsed", "indexed", "archived", "unsupported", "unparsed"]
HardwareProvenance = Literal["multipart_upload", "json_hardware_file"]
CircuitGraphStatus = Literal["ok", "warn", "fail", "neutral"]
SourceType = Literal[
    "code",
    "circuit",
    "waveform",
    "datasheet",
    "user_qa",
    "manual_measurement",
]
SourceTier = Literal[
    "official_datasheet",
    "lab_measurement",
    "project_source",
    "user_report",
]
ProblemDomain = Literal["i2c", "can", "mosfet", "generic"]


class CodeLineHighlight(BaseModel):
    type: Literal["code_line"] = "code_line"
    file: str | None = None
    line: int = Field(ge=1)


class HardwareFileHighlight(BaseModel):
    type: Literal["hardware_file"] = "hardware_file"
    file: str


class WaveformWindowHighlight(BaseModel):
    type: Literal["waveform_window"] = "waveform_window"
    start_us: float
    end_us: float


HighlightTarget = Union[CodeLineHighlight, HardwareFileHighlight, WaveformWindowHighlight]


class EvidenceItem(BaseModel):
    id: str = Field(min_length=2, max_length=32)
    category: EvidenceCategory
    source_type: SourceType
    location: str = Field(min_length=1, max_length=240)
    source_tier: SourceTier | None = None
    summary: str = Field(min_length=1, max_length=600)
    highlight_target: HighlightTarget | None = None


class DeterministicFinding(BaseModel):
    rule: str = Field(min_length=1, max_length=80)
    label: str = Field(min_length=1, max_length=160)
    status: Literal["PASS", "FAIL", "MISMATCH", "WARN", "PENDING"]
    measured: str | None = None
    limit: str | None = None
    configured: str | None = None
    expected: str | None = None
    detail: str = Field(min_length=1, max_length=600)
    evidence_ids: list[str] = Field(min_length=1)


class WhatIfCausalItem(BaseModel):
    cause: str = Field(min_length=1, max_length=320)
    effect: str = Field(min_length=1, max_length=320)
    consequence: str = Field(min_length=1, max_length=320)
    severity: Literal["high", "medium"]


class RecommendedAction(BaseModel):
    priority: int = Field(ge=1, le=20)
    domain: Literal["software", "hardware", "measurement"]
    action: str = Field(min_length=1, max_length=500)
    rationale: str = Field(min_length=1, max_length=500)
    evidence_ids: list[str] = Field(min_length=1)
    target_label: str | None = None
    recommended_calc: str | None = None
    highlight_target: HighlightTarget | None = None


class FollowUpQuestion(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    question: str = Field(min_length=1, max_length=300)
    why_needed: str = Field(min_length=1, max_length=300)
    suggested_options: list[str] = Field(default_factory=list)
    target_layer: Literal[2, 3]


class ExtractedCodeParam(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    value: str = Field(min_length=1, max_length=160)
    status: Literal["ok", "warn", "fail", "neutral"] | None = None
    file: str | None = None
    line: int | None = None


class CircuitGraphNode(BaseModel):
    id: str = Field(min_length=1, max_length=120)
    ref: str = Field(min_length=1, max_length=64)
    label: str = Field(min_length=1, max_length=160)
    part: str = Field(default="", max_length=120)
    category: str = Field(default="unknown", max_length=64)
    status: CircuitGraphStatus = "neutral"
    hotspot_id: str | None = Field(default=None, pattern=_HOTSPOT_ID_PATTERN)

    @field_validator("ref", "label", "part", "category")
    @classmethod
    def _reject_html_or_ctrl(cls, val: str) -> str:
        if _PLAIN_TEXT_FORBIDDEN_RE.search(val):
            raise ValueError("circuit_graph text fields must be plain text without HTML angle brackets or control chars")
        return val


class CircuitGraphNet(BaseModel):
    id: str = Field(min_length=1, max_length=120)
    name: str = Field(min_length=1, max_length=120)
    status: CircuitGraphStatus = "neutral"
    hotspot_id: str | None = Field(default=None, pattern=_HOTSPOT_ID_PATTERN)

    @field_validator("name")
    @classmethod
    def _reject_html_or_ctrl(cls, val: str) -> str:
        if _PLAIN_TEXT_FORBIDDEN_RE.search(val):
            raise ValueError("circuit_graph net name must be plain text without HTML angle brackets or control chars")
        return val


class CircuitGraphEdge(BaseModel):
    id: str = Field(min_length=1, max_length=160)
    node_id: str = Field(min_length=1, max_length=120)
    pin: str = Field(min_length=1, max_length=64)
    net_id: str = Field(min_length=1, max_length=120)
    status: CircuitGraphStatus = "neutral"


class CircuitGraph(BaseModel):
    """Deterministic pin-to-net topology graph derived strictly from netlist.json."""

    completeness: Literal["complete", "partial", "truncated"]
    source: Literal["netlist_json"] = "netlist_json"
    nodes: list[CircuitGraphNode]
    nets: list[CircuitGraphNet]
    edges: list[CircuitGraphEdge]
    fault_node_ids: list[str] = Field(default_factory=list)
    fault_net_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_referential_integrity(self) -> "CircuitGraph":
        node_ids = [n.id for n in self.nodes]
        net_ids = [n.id for n in self.nets]
        edge_ids = [e.id for e in self.edges]
        if len(set(node_ids)) != len(node_ids):
            raise ValueError("Duplicate circuit_graph node.id detected")
        if len(set(net_ids)) != len(net_ids):
            raise ValueError("Duplicate circuit_graph net.id detected")
        if len(set(edge_ids)) != len(edge_ids):
            raise ValueError("Duplicate circuit_graph edge.id detected")
        node_set = set(node_ids)
        net_set = set(net_ids)
        for edge in self.edges:
            if edge.node_id not in node_set:
                raise ValueError(f"circuit_graph edge references unknown node_id '{edge.node_id}'")
            if edge.net_id not in net_set:
                raise ValueError(f"circuit_graph edge references unknown net_id '{edge.net_id}'")
        for nid in self.fault_node_ids:
            if nid not in node_set:
                raise ValueError(f"circuit_graph fault_node_ids references unknown node '{nid}'")
        for net_id in self.fault_net_ids:
            if net_id not in net_set:
                raise ValueError(f"circuit_graph fault_net_ids references unknown net '{net_id}'")
        return self


class DiagnosisReport(BaseModel):
    """Exact DiagnosisReport contract consumed by frontend/src/services/apiClient.ts."""

    project_id: str
    domain: ProblemDomain
    recommended_calculator: str
    current_layer: Literal[1, 2, 3]
    evidence_strength: EvidenceStrength
    evidence_items: list[EvidenceItem]
    deterministic_findings: list[DeterministicFinding]
    extracted_code_params: list[ExtractedCodeParam] = Field(default_factory=list)
    circuit_graph: CircuitGraph | None = None
    diagnosis_summary: str = Field(min_length=1, max_length=2400)
    what_if_causal_chain: list[WhatIfCausalItem] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    follow_up_questions: list[FollowUpQuestion] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    updated_at: str
    mode: Literal["mock", "live"] = "live"

    @model_validator(mode="after")
    def _validate_circuit_graph_evidence_refs(self) -> "DiagnosisReport":
        if self.circuit_graph is not None:
            valid_ev = {ev.id for ev in self.evidence_items}
            dangling = [eid for eid in self.circuit_graph.evidence_ids if eid not in valid_ev]
            if dangling:
                raise ValueError(f"circuit_graph.evidence_ids references unknown evidence items: {dangling}")
        return self


class WaveformChannel(BaseModel):
    id: str
    name: str
    unit: str = "V"
    color: str = "#1D4ED8"
    y_min: float = 0.0
    y_max: float = 3.6
    values: list[float] = Field(default_factory=list)


class DynamicMetric(BaseModel):
    label: str
    value: str
    subtext: str | None = None
    status: Literal["pass", "fail", "warn", "neutral"] = "neutral"


class WaveformAnnotation(BaseModel):
    start_us: float
    end_us: float
    label: str
    severity: Literal["fail", "warn", "pass"]


class DecodedToken(BaseModel):
    t_us: float
    text: str
    highlight: Literal["fail", "warn", "normal"] | None = None


class UniversalWaveform(BaseModel):
    model_config = ConfigDict(extra="ignore")

    filename: str = "waveform.csv"
    domain: ProblemDomain = "i2c"
    protocol_label: str = "I2C Waveform"
    sample_count: int = 0
    time_us: list[float] = Field(default_factory=list)
    channels: list[WaveformChannel] = Field(default_factory=list)
    reference_overlay: dict[str, Any] | None = None
    metrics: list[DynamicMetric] = Field(default_factory=list)
    annotations: list[WaveformAnnotation] = Field(default_factory=list)
    decoded_tokens: list[DecodedToken] | None = None
    probe_hint: str = ""
    is_fault: bool = False


class FirmwareFileInput(BaseModel):
    model_config = ConfigDict(extra="ignore")

    path: str = Field(default="src/main.cpp", max_length=240)
    content: str = Field(default="", max_length=200_000)
    language: str = Field(default="cpp", max_length=24)
    flagged_line: int | None = None


class HardwareFilePayload(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str = Field(min_length=1, max_length=240)
    kind: str = Field(default="netlist", max_length=40)
    content: str | None = Field(default=None, max_length=2_000_000)
    parse_status: HardwareParseStatus | None = None
    provenance: HardwareProvenance | None = None


class ManualMeasurementInput(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str = Field(default="mm1", max_length=64)
    node: str = Field(default="", max_length=120)
    metric: str = Field(default="", max_length=120)
    value: str = Field(default="", max_length=80)
    unit: str = Field(default="", max_length=32)
    instrument: str = Field(default="Multimeter", max_length=80)


class ProjectCreateRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    title: str = Field(default="CircuitSleuth Session", max_length=200)
    symptom: str = Field(default="", max_length=4000)
    code_filename: str = Field(default="src/main.cpp", max_length=240)
    code_content: str = Field(default="", max_length=200_000)
    firmware_files: list[FirmwareFileInput] = Field(default_factory=list)
    board_type: str = Field(default="CircuitSleuth Fault Board v1.0", max_length=160)


class ProjectCreateResponse(BaseModel):
    project_id: str
    id: str
    title: str
    current_layer: Literal[1, 2, 3]
    redaction_count: int = 0


class EvidenceUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    qa_answers: dict[str, str] = Field(default_factory=dict)
    hardware_files: list[HardwareFilePayload] = Field(default_factory=list)
    netlist_json: dict[str, Any] | str | None = None
    manual_measurements: list[ManualMeasurementInput] = Field(default_factory=list)
    waveform_csv: str | None = Field(default=None, max_length=2_000_000)
    waveform_filename: str = Field(default="waveform.csv", max_length=240)
    waveform_summary: UniversalWaveform | None = None
    onboard_pullup_confirmed: Literal["yes", "no", "unknown"] | None = None
    hotspot_map: dict[str, str] | None = None
    confirmed_hotspots: list[str] | None = None
