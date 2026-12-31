"""[B11] Deterministic Oscilloscope CSV & Universal Waveform Analyzer.

- ID: B11 | Job: Parse 3-column CSV (time_s,sda_v,scl_v) or UniversalWaveform, compute rise time, decode I2C addr & 9th-bit ACK/NACK, downsample
- Depends on: B04 (schemas)
- Test: pytest tests/test_i2c_pipeline.py -v
"""

from __future__ import annotations

import csv
import io
import math
import re
from typing import Any

from analyzers.units import parse_7bit_i2c_addr
from context.schemas import (
    DecodedToken,
    DynamicMetric,
    ProblemDomain,
    UniversalWaveform,
    WaveformAnnotation,
    WaveformChannel,
)

MAX_CSV_ROWS = 60_000
_RISE_VALUE_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(ns|us|µs|μs|ms)?", re.IGNORECASE)


def _measure_rise_time_ns(
    time_us: list[float],
    values: list[float],
    low_frac: float = 0.1,
    high_frac: float = 0.9,
    vdd_ref_v: float | None = None,
) -> tuple[float | None, tuple[float, float] | None]:
    """Compute rise time in ns. When vdd_ref_v is set (UM10204), thresholds use fixed VDD instead of sample extrema."""
    if len(time_us) < 4 or len(values) != len(time_us):
        return None, None
    v_min = min(values)
    v_max = max(values)
    if vdd_ref_v is not None and vdd_ref_v > 0:
        th_lo = low_frac * vdd_ref_v
        th_hi = high_frac * vdd_ref_v
        if v_max < th_hi:
            return None, None
    else:
        span = v_max - v_min
        if span < 0.4:
            return None, None
        th_lo = v_min + low_frac * span
        th_hi = v_min + high_frac * span

    t_lo: float | None = None
    best_ns: float | None = None
    best_window: tuple[float, float] | None = None
    for i in range(1, len(values)):
        prev_v, cur_v = values[i - 1], values[i]
        crossed_lo = prev_v <= th_lo < cur_v
        if crossed_lo:
            frac = (th_lo - prev_v) / (cur_v - prev_v)
            t_lo = time_us[i - 1] + frac * (time_us[i] - time_us[i - 1])
        # Independent check (not elif) so a fast edge crossing BOTH th_lo and th_hi inside one interval interpolates accurately
        if t_lo is not None and prev_v < th_hi <= cur_v:
            frac = (th_hi - prev_v) / (cur_v - prev_v)
            t_hi = time_us[i - 1] + frac * (time_us[i] - time_us[i - 1])
            dt_ns = (t_hi - t_lo) * 1000.0
            if 5.0 <= dt_ns <= 500_000.0:
                if best_ns is None or dt_ns > best_ns:
                    best_ns = dt_ns
                    best_window = (max(0.0, t_lo - 0.5), t_hi + 1.0)
            t_lo = None
        elif not crossed_lo and cur_v < th_lo:
            t_lo = None
    return (round(best_ns, 1) if best_ns is not None else None), best_window


def decode_i2c_first_frame(
    time_us: list[float],
    sda: list[float],
    scl: list[float],
) -> dict[str, Any] | None:
    """Decode first I2C START + 7-bit address + R/W + 9th-bit ACK/NACK from SDA/SCL voltages."""
    n = min(len(time_us), len(sda), len(scl))
    if n < 12:
        return None
    v_hi = max(max(sda[:n]), max(scl[:n]))
    v_lo = min(min(sda[:n]), min(scl[:n]))
    span = v_hi - v_lo
    if span < 0.8:
        return None
    v_mid = v_lo + 0.5 * span
    v_schmitt_lo = v_lo + 0.35 * span
    v_schmitt_hi = v_lo + 0.65 * span

    # Locate START: SDA falls below midpoint while SCL is above midpoint
    start_idx: int | None = None
    for i in range(1, n):
        if scl[i] > v_mid and sda[i - 1] >= v_mid and sda[i] < v_mid:
            start_idx = i
            break
    if start_idx is None:
        return None

    # Sample SDA at each debounced (Schmitt-trigger) SCL rising edge after START
    sampled_bits: list[tuple[float, int]] = []
    scl_was_low = scl[start_idx] < v_schmitt_lo
    for i in range(start_idx + 1, n):
        if scl[i] < v_schmitt_lo:
            scl_was_low = True
        elif scl_was_low and scl[i] >= v_schmitt_hi:
            scl_was_low = False
            sample_idx = i + 1 if (i + 1 < n and scl[i + 1] >= v_mid) else i
            bit_val = 1 if sda[sample_idx] >= v_mid else 0
            sampled_bits.append((time_us[sample_idx], bit_val))
            if len(sampled_bits) >= 9:
                break

    if len(sampled_bits) < 9:
        return None

    addr_val = 0
    for _, b in sampled_bits[:7]:
        addr_val = (addr_val << 1) | b
    rw_bit = sampled_bits[7][1]
    ack_bit = sampled_bits[8][1]
    return {
        "address_hex": f"0x{addr_val:02x}",
        "rw": "R" if rw_bit == 1 else "W",
        "ack": ack_bit == 0,
        "ack_label": "ACK" if ack_bit == 0 else "NACK",
        "start_us": time_us[start_idx],
        "ack_t_us": sampled_bits[8][0],
        "bits": sampled_bits,
    }


def parse_waveform_csv(
    csv_text: str,
    filename: str = "waveform.csv",
    *,
    vdd_v: float = 3.3,
    i2c_spec_limit_ns: float = 1000.0,
) -> tuple[UniversalWaveform | None, list[str]]:
    """Parse standard 3-column (time_s,sda_v,scl_v) or multi-channel oscilloscope CSV safely."""
    warnings: list[str] = []
    cleaned_text = (csv_text or "").lstrip("\ufeff").strip()
    if not cleaned_text:
        return None, ["上傳的波形 CSV 內容為空。"]

    reader = csv.reader(io.StringIO(cleaned_text))
    rows = [r for r in reader if r and any(cell.strip() for cell in r)]
    if len(rows) < 5:
        return None, [f"波形 CSV ({filename}) 資料列過少（需至少 5 列）。"]

    header = [c.strip() for c in rows[0]]
    start_row = 1
    try:
        float(header[0])
        # Headerless CSV fallback
        col_names = [f"CH{i}" for i in range(1, len(header))]
        time_hdr = "time_s"
        start_row = 0
    except ValueError:
        time_hdr = header[0].lower()
        col_names = header[1:]

    if not col_names:
        return None, [f"波形 CSV ({filename}) 至少需要時間欄與 1 個電壓通道欄。"]

    num_ch = min(len(col_names), 4)
    raw_t: list[float] = []
    raw_ch: list[list[float]] = [[] for _ in range(num_ch)]

    for row in rows[start_row : start_row + MAX_CSV_ROWS]:
        if len(row) < 1 + num_ch:
            continue
        try:
            t_val = float(row[0])
            ch_vals = [float(row[1 + k]) for k in range(num_ch)]
        except ValueError:
            continue
        if not math.isfinite(t_val) or not all(math.isfinite(v) for v in ch_vals):
            continue
        raw_t.append(t_val)
        for k in range(num_ch):
            raw_ch[k].append(ch_vals[k])

    if len(raw_t) < 5:
        return None, [f"波形 CSV ({filename}) 有效數值樣本不足，無法計算物理指標。"]

    t0 = raw_t[0]
    span_raw = raw_t[-1] - t0
    hdr_clean = time_hdr.replace(" ", "")
    if "ns" in hdr_clean:
        scale = 1e-3
    elif "us" in hdr_clean or "µs" in hdr_clean or "μs" in hdr_clean:
        scale = 1.0
    elif "ms" in hdr_clean:
        scale = 1000.0
    elif hdr_clean in ("s", "sec", "second", "seconds", "time_s", "t_s", "time(s)", "t(s)") or hdr_clean.endswith(("_s", "(s)", "[s]")):
        scale = 1e6
    elif span_raw > 0 and span_raw < 1.0:
        # Ambiguous unit-less header with sub-second span -> seconds -> microseconds
        scale = 1e6
    else:
        scale = 1.0
    time_us = [round((t - t0) * scale, 4) for t in raw_t]

    joined_hdr = " ".join(col_names).lower()
    domain: ProblemDomain = "generic"
    proto = "通用多通道波形"
    if "sda" in joined_hdr or "scl" in joined_hdr:
        domain = "i2c"
        proto = "I2C 實測波形"
    elif "can" in joined_hdr:
        domain = "can"
        proto = "CAN 差分波形"
    elif any(k in joined_hdr for k in ("vgs", "vds", "gate", "drain")):
        domain = "mosfet"
        proto = "MOSFET 開關波形"

    palette = ("#1D4ED8", "#374151", "#059669", "#D97706")
    channels: list[WaveformChannel] = []
    for k in range(num_ch):
        v_min = min(raw_ch[k])
        v_max = max(raw_ch[k])
        pad = max(0.25, (v_max - v_min) * 0.12)
        channels.append(
            WaveformChannel(
                id=f"ch{k + 1}",
                name=f"CH{k + 1}: {col_names[k]}",
                unit="V",
                color=palette[k % len(palette)],
                y_min=round(v_min - pad, 2),
                y_max=round(v_max + pad, 2),
                values=[round(v, 4) for v in raw_ch[k]],
            )
        )

    rise_10_90, rise_win_10_90 = _measure_rise_time_ns(time_us, raw_ch[0], 0.1, 0.9)
    rise_30_70, rise_win_30_70 = _measure_rise_time_ns(
        time_us,
        raw_ch[0],
        0.3,
        0.7,
        vdd_ref_v=vdd_v if domain == "i2c" else None,
    )
    decoded = decode_i2c_first_frame(time_us, raw_ch[0], raw_ch[1]) if domain == "i2c" and num_ch >= 2 else None
    failed_to_reach_vih = bool(domain == "i2c" and max(raw_ch[0]) < 0.7 * vdd_v)

    metrics: list[DynamicMetric] = []
    annotations: list[WaveformAnnotation] = []
    tokens: list[DecodedToken] = []
    is_fault = failed_to_reach_vih

    # NXP UM10204 specifies I2C t_r strictly between 0.3 VDD and 0.7 VDD (never fall back to 10-90% for I2C badge!)
    primary_rise = rise_30_70 if domain == "i2c" else rise_10_90
    rise_win = rise_win_30_70 if domain == "i2c" else rise_win_10_90

    if failed_to_reach_vih:
        metrics.append(
            DynamicMetric(
                label="SDA 高電平未達 0.7 VDD",
                value=f"峰值 {max(raw_ch[0]):.2f} V",
                subtext=f"低於 V_IH 門檻 {0.7 * vdd_v:.2f} V (VDD={vdd_v:g}V)",
                status="fail",
            )
        )
    elif primary_rise is not None:
        is_slow = domain == "i2c" and primary_rise > i2c_spec_limit_ns
        is_fault = is_fault or is_slow
        metrics.append(
            DynamicMetric(
                label="SDA 上升時間 (UM10204 0.3–0.7 VDD)" if domain == "i2c" else "CH1 上升時間 (10%–90%)",
                value=f"{primary_rise:g} ns",
                subtext=f"參考 10%–90%: {rise_10_90:g} ns（門檻 ≤ {i2c_spec_limit_ns:g} ns）" if (domain == "i2c" and rise_10_90 is not None) else "實測上升沿",
                status="fail" if is_slow else "pass",
            )
        )
        if rise_win:
            annotations.append(
                WaveformAnnotation(
                    start_us=round(rise_win[0], 2),
                    end_us=round(rise_win[1], 2),
                    label=f"Rise Time {primary_rise:g} ns",
                    severity="fail" if is_slow else "pass",
                )
            )
    elif domain == "i2c":
        metrics.append(
            DynamicMetric(
                label="SDA 上升時間 (UM10204 0.3–0.7 VDD)",
                value="未測得交越",
                subtext=f"未同時跨越 0.3–0.7 VDD (VDD={vdd_v:g}V)",
                status="warn",
            )
        )

    if decoded:
        is_fault = is_fault or (not decoded["ack"])
        metrics.append(
            DynamicMetric(
                label="解碼 I2C 地址",
                value=decoded["address_hex"],
                subtext=f"{decoded['rw']} 幀",
                status="pass" if decoded["ack"] else "fail",
            )
        )
        metrics.append(
            DynamicMetric(
                label="第 9 位應答",
                value=decoded["ack_label"],
                subtext="感測器正常拉低" if decoded["ack"] else "感測器無回應 (NACK)",
                status="pass" if decoded["ack"] else "fail",
            )
        )
        tokens.append(DecodedToken(t_us=round(decoded["start_us"], 2), text="START", highlight="normal"))
        tokens.append(
            DecodedToken(
                t_us=round(decoded["ack_t_us"], 2),
                text=f"{decoded['address_hex']}+{decoded['rw']} {decoded['ack_label']}",
                highlight="normal" if decoded["ack"] else "fail",
            )
        )

    wf = UniversalWaveform(
        filename=filename,
        domain=domain,
        protocol_label=proto,
        sample_count=len(raw_t),
        time_us=time_us,
        channels=channels,
        metrics=metrics,
        annotations=annotations,
        decoded_tokens=tokens or None,
        probe_hint=f"實測 CSV：{filename}（{len(raw_t)} 筆取樣）",
        is_fault=is_fault,
    )
    return wf, warnings


def analyze_waveform_metrics(
    wf: UniversalWaveform | None,
    *,
    vdd_v: float = 3.3,
    domain_hint: str | None = None,
) -> dict[str, Any]:
    """Extract deterministic physical metrics using fixed VDD reference and distinct UM10204 vs 10-90% fields."""
    if wf is None:
        return {"has_waveform": False, "warnings": []}

    effective_domain = wf.domain if wf.domain != "generic" else (domain_hint or "generic")
    rise_10_90: float | None = None
    rise_30_70: float | None = None
    rise_window: tuple[float, float] | None = None
    decoded_i2c: dict[str, Any] | None = None
    failed_to_reach_vih = False
    v_peak_v: float | None = None
    has_raw_samples = bool(
        len(wf.time_us) >= 4
        and wf.channels
        and len(wf.channels[0].values) == len(wf.time_us)
    )

    if has_raw_samples:
        v_peak_v = max(wf.channels[0].values)
        rise_10_90, win_10_90 = _measure_rise_time_ns(wf.time_us, wf.channels[0].values, 0.1, 0.9)
        if effective_domain == "i2c":
            failed_to_reach_vih = v_peak_v < 0.7 * vdd_v
            rise_30_70, win_30_70 = _measure_rise_time_ns(
                wf.time_us, wf.channels[0].values, 0.3, 0.7, vdd_ref_v=vdd_v
            )
            rise_window = win_30_70 if win_30_70 is not None else win_10_90
        else:
            rise_30_70, win_30_70 = _measure_rise_time_ns(wf.time_us, wf.channels[0].values, 0.3, 0.7)
            rise_window = win_10_90
        if effective_domain == "i2c" and len(wf.channels) >= 2 and len(wf.channels[1].values) == len(wf.time_us):
            decoded_i2c = decode_i2c_first_frame(wf.time_us, wf.channels[0].values, wf.channels[1].values)

    # Read pre-summarized badges WITHOUT conflating 10-90% summary badges with UM10204 0.3-0.7 VDD!
    metric_um10204_ns: float | None = None
    metric_10_90_ns: float | None = None
    metric_addr: str | None = None
    metric_ack: str | None = None
    for m in wf.metrics:
        lbl = m.label.lower()
        if "上升" in m.label or "rise" in lbl:
            rm = _RISE_VALUE_RE.search(m.value)
            if rm:
                val = float(rm.group(1))
                unit = (rm.group(2) or "ns").lower()
                if unit in ("us", "µs", "μs"):
                    val *= 1000.0
                elif unit == "ms":
                    val *= 1_000_000.0
                if math.isfinite(val) and 0 < val <= 1e9:
                    rounded = round(val, 1)
                    is_explicit_10_90 = any(tag in lbl for tag in ("10%", "10-90", "10–90", "10%–90%"))
                    if is_explicit_10_90:
                        metric_10_90_ns = rounded
                    else:
                        metric_um10204_ns = rounded
        if "地址" in m.label or "addr" in lbl:
            strict_addr = parse_7bit_i2c_addr(m.value)
            if strict_addr:
                metric_addr = strict_addr
        if "應答" in m.label or "ack" in lbl:
            if "nack" in m.value.lower():
                metric_ack = "NACK"
            elif "ack" in m.value.lower():
                metric_ack = "ACK"

    has_substantive_metrics = any(
        v is not None for v in (metric_um10204_ns, metric_10_90_ns, metric_addr, metric_ack)
    )
    if not has_raw_samples and not has_substantive_metrics:
        return {
            "has_waveform": False,
            "empty_waveform_ignored": True,
            "warnings": ["上傳的波形摘要未包含有效取樣點或實測指標，系統維持既有層級，未升格至 Layer 3。"],
        }

    # Sample-less I2C summaries MUST NOT promote unverified client rise-time text into UM10204 PASS/FAIL (stay PENDING)
    um10204_rise = rise_30_70 if has_raw_samples else (None if effective_domain == "i2c" else metric_um10204_ns)
    effective_10_90 = rise_10_90 if has_raw_samples else (metric_10_90_ns if metric_10_90_ns is not None else metric_um10204_ns)
    effective_addr = (decoded_i2c["address_hex"] if decoded_i2c else None) or metric_addr
    effective_ack = (decoded_i2c["ack_label"] if decoded_i2c else None) or metric_ack

    extra_warnings: list[str] = []
    if effective_domain == "i2c" and not has_raw_samples and (metric_um10204_ns is not None or metric_10_90_ns is not None):
        extra_warnings.append("僅收到無取樣點的波形摘要，未經伺服器重算 UM10204 0.3–0.7 VDD；請上傳原始 CSV 進行時序判定。")

    return {
        "has_waveform": True,
        "has_raw_samples": has_raw_samples,
        "filename": wf.filename,
        "domain": effective_domain,
        "vdd_ref_v": vdd_v,
        "v_peak_v": round(v_peak_v, 3) if v_peak_v is not None else None,
        "failed_to_reach_vih": failed_to_reach_vih,
        "is_fault": bool(wf.is_fault or failed_to_reach_vih),
        "rise_time_um10204_ns": um10204_rise,
        "rise_time_10_90_ns": effective_10_90,
        "rise_time_30_70_ns": rise_30_70,
        "rise_window": rise_window or (
            (wf.annotations[0].start_us, wf.annotations[0].end_us) if wf.annotations else None
        ),
        "decoded_addr": effective_addr,
        "decoded_ack": effective_ack,
        "sample_count": wf.sample_count or len(wf.time_us),
        "metrics_summary": [{"label": m.label, "value": m.value, "status": m.status} for m in wf.metrics],
        "warnings": extra_warnings,
    }


def refresh_waveform_i2c_badges(
    wf: UniversalWaveform,
    *,
    vdd_v: float = 3.3,
    i2c_spec_limit_ns: float = 1000.0,
    domain_hint: str | None = None,
) -> UniversalWaveform:
    """Recompute stored I2C rise-time / V_IH badges so /waveform and /analyze never contradict each other."""
    effective_domain = wf.domain if wf.domain != "generic" else (domain_hint or "generic")
    if effective_domain != "i2c":
        return wf

    kept_metrics = [
        m
        for m in wf.metrics
        if "上升" not in m.label
        and "rise" not in m.label.lower()
        and "0.7 vdd" not in m.label.lower()
        and "um10204" not in m.label.lower()
    ]
    new_annotations = [
        a
        for a in wf.annotations
        if "rise time" not in a.label.lower()
        and "rising edge" not in a.label.lower()
        and "上升沿" not in a.label
        and "上升時間" not in a.label
    ]

    has_raw_samples = bool(len(wf.time_us) >= 4 and wf.channels and len(wf.channels[0].values) == len(wf.time_us))
    if not has_raw_samples:
        had_rise_metric = len(kept_metrics) != len(wf.metrics)
        new_metrics: list[DynamicMetric] = []
        if had_rise_metric:
            new_metrics.append(
                DynamicMetric(
                    label="SDA 上升時間 (UM10204 0.3–0.7 VDD)",
                    value="待補原始 CSV",
                    subtext="僅有前端摘要，缺少取樣點無法驗證 UM10204",
                    status="warn",
                )
            )
        new_metrics.extend(kept_metrics)
        is_fault = any(m.status == "fail" for m in kept_metrics)
        return wf.model_copy(update={"metrics": new_metrics, "annotations": new_annotations, "is_fault": is_fault})

    vals = wf.channels[0].values
    rise_10_90, _ = _measure_rise_time_ns(wf.time_us, vals, 0.1, 0.9)
    rise_30_70, rise_win_30_70 = _measure_rise_time_ns(wf.time_us, vals, 0.3, 0.7, vdd_ref_v=vdd_v)
    failed_to_reach_vih = max(vals) < 0.7 * vdd_v
    new_metrics = []
    is_fault = any(m.status == "fail" for m in kept_metrics) or failed_to_reach_vih

    if failed_to_reach_vih:
        new_metrics.append(
            DynamicMetric(
                label="SDA 高電平未達 0.7 VDD",
                value=f"峰值 {max(vals):.2f} V",
                subtext=f"低於 V_IH 門檻 {0.7 * vdd_v:.2f} V (VDD={vdd_v:g}V)",
                status="fail",
            )
        )
    elif rise_30_70 is not None:
        is_slow = rise_30_70 > i2c_spec_limit_ns
        is_fault = is_fault or is_slow
        new_metrics.append(
            DynamicMetric(
                label="SDA 上升時間 (UM10204 0.3–0.7 VDD)",
                value=f"{rise_30_70:g} ns",
                subtext=f"參考 10%–90%: {rise_10_90:g} ns（門檻 ≤ {i2c_spec_limit_ns:g} ns）" if rise_10_90 is not None else "實測上升沿",
                status="fail" if is_slow else "pass",
            )
        )
        if rise_win_30_70:
            new_annotations.insert(
                0,
                WaveformAnnotation(
                    start_us=round(rise_win_30_70[0], 2),
                    end_us=round(rise_win_30_70[1], 2),
                    label=f"Rise Time {rise_30_70:g} ns",
                    severity="fail" if is_slow else "pass",
                ),
            )
    else:
        new_metrics.append(
            DynamicMetric(
                label="SDA 上升時間 (UM10204 0.3–0.7 VDD)",
                value="未測得交越",
                subtext=f"未同時跨越 0.3–0.7 VDD (VDD={vdd_v:g}V)",
                status="warn",
            )
        )

    new_metrics.extend(kept_metrics)
    return wf.model_copy(update={"metrics": new_metrics, "annotations": new_annotations, "is_fault": is_fault})


def downsample_waveform(wf: UniversalWaveform, max_points: int = 1000) -> UniversalWaveform:
    """Uniformly downsample waveform channels to strictly <= max_points while preserving endpoints."""
    cap = max(50, min(max_points, 5000))
    n = len(wf.time_us)
    if n <= cap:
        return wf
    indices = [round(i * (n - 1) / (cap - 1)) for i in range(cap)]
    new_channels = [
        ch.model_copy(update={"values": [ch.values[i] for i in indices if i < len(ch.values)]})
        for ch in wf.channels
    ]
    return wf.model_copy(
        update={
            "time_us": [wf.time_us[i] for i in indices],
            "channels": new_channels,
        }
    )
