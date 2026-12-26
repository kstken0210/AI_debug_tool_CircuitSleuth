"""[B06] Step A: Strict Outbound Allowlist Context Builder (Schema-Validated Values).

- ID: B06 | Job: Project deterministic analyzer & solver facts into a strictly typed, de-identified JSON payload for LLM Prompts
- Depends on: B04 (schemas), B07 (units)
- Test: pytest tests/test_validator.py -v
"""

from __future__ import annotations

import math
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from analyzers.units import parse_7bit_i2c_addr
from context.schemas import (
    DeterministicFinding,
    EvidenceCategory,
    EvidenceItem,
    EvidenceStrength,
    ProblemDomain,
    SourceTier,
    SourceType,
)

_SYMPTOM_TAG_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("i2c_no_response", ("bme280", "i2c", "nack", "not detected", "無回應", "讀不到")),
    ("i2c_slow_rise_time", ("rise", "47k", "上升", "上拉", "pullup", "pull-up")),
    ("pinmap_input_only", ("gpio34", "gpio35", "gpio36", "gpio39", "input-only", "不亮")),
    ("can_bus_off", ("can", "bus-off", "crc", "120", "twai")),
    ("mosfet_overheat", ("mosfet", "irf540", "vgs", "v_ds", "發熱", "發燙", "半導通")),
    ("clock_unit_error", ("1000 mhz", "1000mhz", "mhz")),
)

_ALLOWED_SYMPTOM_TAGS = Literal[
    "i2c_no_response",
    "i2c_slow_rise_time",
    "pinmap_input_only",
    "can_bus_off",
    "mosfet_overheat",
    "clock_unit_error",
    "hardware_debug_general",
]
_KNOWN_MOSFET_PARTS: frozenset[str] = frozenset({"IRF540N", "AO3400A", "IRL540", "IRLZ44N", "2N7002"})
_ALLOWED_RULES: frozenset[str] = frozenset(
    {
        "code_unit_check",
        "i2c_address_check",
        "i2c_rise_time_check",
        "i2c_rc_estimate",
        "esp32_input_only_gpio_check",
        "can_termination_topology",
        "mosfet_vgs_condition",
        "generic_intake_check",
    }
)


class OutboundCodeMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    has_source_code: bool = False
    i2c_addr: str | None = Field(default=None, pattern=r"\A0x[0-7][0-9a-f]\z")
    i2c_clock_hz: int | None = Field(default=None, ge=0, le=10_000_000_000)
    clock_unit_invalid: bool = False
    sda_gpio: int | None = Field(default=None, ge=0, le=64)
    scl_gpio: int | None = Field(default=None, ge=0, le=64)
    input_only_gpios_flagged: list[int] = Field(default_factory=list, max_length=16)
    can_bitrate_kbps: int | None = Field(default=None, ge=1, le=10_000)
    mosfet_part: Literal["IRF540N", "AO3400A", "IRL540", "IRLZ44N", "2N7002"] | None = None


class OutboundCircuitMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    has_netlist: bool = False
    has_i2c_pullup_topology: bool = False
    vcc_v: float | None = Field(default=None, ge=0.0, le=48.0)
    sensor_expected_i2c_addr: str | None = Field(default=None, pattern=r"\A0x[0-7][0-9a-f]\z")
    pullup_ohm: float | None = Field(default=None, gt=0.0, le=1e8)
    pullup_populated: bool | None = None
    pullup_sink_ma: float | None = Field(default=None, ge=0.0, le=500.0)
    bus_cap_pf: float | None = Field(default=None, gt=0.0, le=1e6)
    can_termination_count: int = Field(default=0, ge=0, le=16)
    mosfet_part: Literal["IRF540N", "AO3400A", "IRL540", "IRLZ44N", "2N7002"] | None = None


class OutboundWaveformMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    has_waveform: bool = False
    rise_time_um10204_ns: float | None = Field(default=None, gt=0.0, le=1e9)
    rise_time_10_90_ns: float | None = Field(default=None, gt=0.0, le=1e9)
    rise_time_30_70_ns: float | None = Field(default=None, gt=0.0, le=1e9)
    decoded_addr: str | None = Field(default=None, pattern=r"\A0x[0-7][0-9a-f]\z")
    decoded_ack: Literal["ACK", "NACK"] | None = None
    is_fault: bool = False


EvidenceIdStr = Annotated[str, Field(pattern=r"\AE\d{2}\z")]


class OutboundEvidenceIndex(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: EvidenceIdStr
    category: EvidenceCategory
    source_type: SourceType
    source_tier: SourceTier | None = None


class OutboundFindingSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule: str = Field(pattern=r"\A[a-z0-9_]{3,64}\z")
    status: Literal["PASS", "FAIL", "MISMATCH", "WARN", "PENDING"]
    evidence_ids: list[EvidenceIdStr] = Field(min_length=1, max_length=16)


class OutboundDeidentifiedContext(BaseModel):
    """Strict allowlist model: every nested field is typed/enum/regex-constrained (zero free-text PII)."""

    model_config = ConfigDict(extra="forbid")

    domain: ProblemDomain
    current_layer: Literal[1, 2, 3]
    evidence_strength: EvidenceStrength
    symptom_tags: list[_ALLOWED_SYMPTOM_TAGS] = Field(min_length=1, max_length=8)
    onboard_pullup_confirmed: Literal["yes", "no", "unknown"]
    allow_pullup_modification: bool
    code_metrics: OutboundCodeMetrics
    circuit_metrics: OutboundCircuitMetrics
    waveform_metrics: OutboundWaveformMetrics
    valid_evidence_ids: list[EvidenceIdStr] = Field(max_length=32)
    evidence_index: list[OutboundEvidenceIndex] = Field(max_length=32)
    deterministic_findings: list[OutboundFindingSummary] = Field(max_length=32)

    @model_validator(mode="after")
    def _validate_evidence_id_integrity(self) -> "OutboundDeidentifiedContext":
        valid_set = set(self.valid_evidence_ids)
        index_ids = [ev.id for ev in self.evidence_index]
        if set(index_ids) != valid_set:
            raise ValueError("valid_evidence_ids must match evidence_index IDs exactly")
        for f in self.deterministic_findings:
            unknown = [eid for eid in f.evidence_ids if eid not in valid_set]
            if unknown:
                raise ValueError(f"Finding '{f.rule}' references unknown evidence_ids: {unknown}")
        return self


def _safe_mosfet_part(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    up = raw.strip().upper()
    for part in _KNOWN_MOSFET_PARTS:
        if part in up:
            return part
    return None


def _safe_finite_float(val: Any, low: float, high: float) -> float | None:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
        fval = float(val)
        if low <= fval <= high:
            return fval
    return None


def _safe_int(val: Any, low: int, high: int) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool) and low <= val <= high:
        return val
    return None


def extract_symptom_tags(text: str) -> list[str]:
    low = (text or "").lower()
    tags = [tag for tag, kws in _SYMPTOM_TAG_RULES if any(kw in low for kw in kws)]
    return tags or ["hardware_debug_general"]


def build_outbound_deidentified_context(
    *,
    domain: ProblemDomain,
    current_layer: int,
    evidence_strength: EvidenceStrength,
    symptom: str,
    code_info: dict[str, Any],
    circuit_info: dict[str, Any],
    waveform_info: dict[str, Any],
    evidence_items: list[EvidenceItem],
    deterministic_findings: list[DeterministicFinding],
    onboard_pullup_confirmed: str,
    allow_pullup_modification: bool,
) -> dict[str, Any]:
    """Build strictly schema-validated outbound JSON safe for external LLM Prompts (zero PII / raw text / paths)."""
    onboard_clean = onboard_pullup_confirmed if onboard_pullup_confirmed in ("yes", "no", "unknown") else "unknown"
    cap_f = circuit_info.get("bus_cap_f")
    cap_pf = round(cap_f * 1e12, 2) if isinstance(cap_f, (int, float)) and cap_f > 0 else None

    ack_raw = waveform_info.get("decoded_ack")
    ack_clean = ack_raw if ack_raw in ("ACK", "NACK") else None

    model = OutboundDeidentifiedContext(
        domain=domain,
        current_layer=current_layer if current_layer in (1, 2, 3) else 1,
        evidence_strength=evidence_strength,
        symptom_tags=extract_symptom_tags(symptom),  # type: ignore[arg-type]
        onboard_pullup_confirmed=onboard_clean,  # type: ignore[arg-type]
        allow_pullup_modification=bool(allow_pullup_modification),
        code_metrics=OutboundCodeMetrics(
            has_source_code=bool(code_info.get("has_source_code")),
            i2c_addr=parse_7bit_i2c_addr(code_info.get("i2c_addr")),
            i2c_clock_hz=_safe_int(code_info.get("i2c_clock_hz"), 0, 10_000_000_000),
            clock_unit_invalid=bool(code_info.get("clock_unit_invalid")),
            sda_gpio=_safe_int(code_info.get("sda_gpio"), 0, 64),
            scl_gpio=_safe_int(code_info.get("scl_gpio"), 0, 64),
            input_only_gpios_flagged=[
                int(v["gpio"])
                for v in code_info.get("input_only_violations", [])
                if isinstance(v, dict) and _safe_int(v.get("gpio"), 0, 64) is not None
            ][:16],
            can_bitrate_kbps=_safe_int(code_info.get("can_bitrate_kbps"), 1, 10_000),
            mosfet_part=_safe_mosfet_part(code_info.get("mosfet_part")),  # type: ignore[arg-type]
        ),
        circuit_metrics=OutboundCircuitMetrics(
            has_netlist=bool(circuit_info.get("has_netlist")),
            has_i2c_pullup_topology=bool(circuit_info.get("has_i2c_pullup_topology")),
            vcc_v=_safe_finite_float(circuit_info.get("vcc_v"), 0.0, 48.0),
            sensor_expected_i2c_addr=parse_7bit_i2c_addr(circuit_info.get("sensor_expected_i2c_addr")),
            pullup_ohm=_safe_finite_float(circuit_info.get("pullup_ohm"), 1e-6, 1e8),
            pullup_populated=circuit_info.get("pullup_populated")
            if isinstance(circuit_info.get("pullup_populated"), bool)
            else None,
            pullup_sink_ma=_safe_finite_float(circuit_info.get("pullup_sink_ma"), 0.0, 500.0),
            bus_cap_pf=_safe_finite_float(cap_pf, 1e-6, 1e6),
            can_termination_count=min(16, max(0, len(circuit_info.get("can_terminations_ohm") or []))),
            mosfet_part=_safe_mosfet_part(circuit_info.get("mosfet_part")),  # type: ignore[arg-type]
        ),
        waveform_metrics=OutboundWaveformMetrics(
            has_waveform=bool(waveform_info.get("has_waveform")),
            rise_time_um10204_ns=_safe_finite_float(waveform_info.get("rise_time_um10204_ns"), 1e-6, 1e9),
            rise_time_10_90_ns=_safe_finite_float(waveform_info.get("rise_time_10_90_ns"), 1e-6, 1e9),
            rise_time_30_70_ns=_safe_finite_float(waveform_info.get("rise_time_30_70_ns"), 1e-6, 1e9),
            decoded_addr=parse_7bit_i2c_addr(waveform_info.get("decoded_addr")),
            decoded_ack=ack_clean,  # type: ignore[arg-type]
            is_fault=bool(waveform_info.get("is_fault")),
        ),
        valid_evidence_ids=[ev.id for ev in evidence_items[:32]],
        evidence_index=[
            OutboundEvidenceIndex(
                id=ev.id,
                category=ev.category,
                source_type=ev.source_type,
                source_tier=ev.source_tier,
            )
            for ev in evidence_items[:32]
        ],
        deterministic_findings=[
            OutboundFindingSummary(
                rule=f.rule if f.rule in _ALLOWED_RULES else "generic_intake_check",
                status=f.status,
                evidence_ids=[eid for eid in f.evidence_ids if eid.startswith("E")][:16],
            )
            for f in deterministic_findings[:32]
        ],
    )
    return model.model_dump(exclude_none=True)
