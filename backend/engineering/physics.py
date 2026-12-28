"""[B12] Deterministic Electronics Physics Core (UM10204 I2C, CAN, MOSFET, RC, LED).

- ID: B12 | Job: Exact closed-form physical equations run strictly before LLM reasoning
- Depends on: none (pure stdlib math)
- Test: pytest tests/test_i2c_pipeline.py -v
"""

from __future__ import annotations

import math

# NXP UM10204 Section 7.1: t_r(0.3*VDD -> 0.7*VDD) = ln(0.7/0.3) * R_p * C_b ≈ 0.84729786 * R_p * C_b
UM10204_LN_FACTOR: float = math.log(0.7 / 0.3)
# Standard 10% -> 90% RC step rise time: ln(9) * R * C ≈ 2.19722458 * R * C
RC_10_90_LN_FACTOR: float = math.log(9.0)

I2C_STANDARD_MAX_TR_NS: float = 1000.0  # 100 kHz Standard Mode (UM10204 Table 10)
I2C_FAST_MAX_TR_NS: float = 300.0       # 400 kHz Fast Mode (UM10204 Table 10)
I2C_MAX_SINK_MA: float = 3.0            # UM10204 Table 10 I_OL max at V_OL = 0.4 V


def calc_i2c_sink_current_ma(vdd_v: float, pullup_ohm: float, v_ol_v: float = 0.4) -> float:
    """Compute I2C pull-up low-level sink current I_OL in mA: (VDD - V_OL) / R_p * 1000."""
    if pullup_ohm <= 0 or not (math.isfinite(vdd_v) and math.isfinite(pullup_ohm) and math.isfinite(v_ol_v)):
        raise ValueError("Invalid I2C sink current parameters")
    return max(0.0, (vdd_v - v_ol_v) / pullup_ohm * 1000.0)


def calc_i2c_rise_time_ns(pullup_ohm: float, bus_cap_f: float) -> float:
    """Compute NXP UM10204 0.3-0.7 VDD I2C rise time in nanoseconds."""
    if pullup_ohm <= 0 or bus_cap_f <= 0 or not (math.isfinite(pullup_ohm) and math.isfinite(bus_cap_f)):
        raise ValueError("pullup_ohm and bus_cap_f must be positive finite numbers")
    return UM10204_LN_FACTOR * pullup_ohm * bus_cap_f * 1e9


def calc_rc_10_90_rise_time_ns(r_ohm: float, c_farad: float) -> float:
    """Compute standard 10%-90% RC step rise time in nanoseconds."""
    if r_ohm <= 0 or c_farad <= 0 or not (math.isfinite(r_ohm) and math.isfinite(c_farad)):
        raise ValueError("r_ohm and c_farad must be positive finite numbers")
    return RC_10_90_LN_FACTOR * r_ohm * c_farad * 1e9


def calc_parallel_resistance(r1_ohm: float, r2_ohm: float) -> float:
    """Compute parallel equivalent resistance R1 || R2 safely."""
    if r1_ohm <= 0 or r2_ohm <= 0 or not (math.isfinite(r1_ohm) and math.isfinite(r2_ohm)):
        raise ValueError("Resistances must be positive finite numbers")
    return (r1_ohm * r2_ohm) / (r1_ohm + r2_ohm)


def calc_rc_voltage_at_time(vdd_v: float, r_ohm: float, c_farad: float, t_s: float) -> float:
    """Compute V(t) = VDD * (1 - exp(-t / (R * C))) safely."""
    if vdd_v <= 0 or r_ohm <= 0 or c_farad <= 0 or t_s < 0:
        raise ValueError("Invalid RC voltage parameters")
    tau = r_ohm * c_farad
    return vdd_v * (-math.expm1(-t_s / tau))


def calc_can_parallel_termination_ohm(resistors_ohm: list[float]) -> float | None:
    """Compute equivalent CAN bus termination resistance across installed resistors."""
    valid = [r for r in resistors_ohm if isinstance(r, (int, float)) and math.isfinite(r) and r > 0]
    if not valid:
        return None
    inv_sum = sum(1.0 / r for r in valid)
    return 1.0 / inv_sum if inv_sum > 0 else None


def calc_mosfet_conduction_loss_w(i_drain_a: float, r_ds_on_ohm: float) -> float:
    """Compute P_cond = I_D^2 * R_DS(on) in Watts."""
    if i_drain_a < 0 or r_ds_on_ohm < 0:
        raise ValueError("Current and resistance must be non-negative")
    return (i_drain_a ** 2) * r_ds_on_ohm
