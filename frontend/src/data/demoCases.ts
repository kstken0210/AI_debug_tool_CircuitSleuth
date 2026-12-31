import {
  CalculatorContextSeed,
  CircuitGraph,
  CircuitGraphEdge,
  CircuitGraphNet,
  CircuitGraphNode,
  CircuitGraphStatus,
  DemoPresetCase,
  DiagnosisReport,
  DynamicMetric,
  ExtractedCodeParam,
  FirmwareFile,
  HardwareFileItem,
  ProblemDomain,
  UniversalWaveform,
  WaveformChannel,
} from '../types/diagnosis'

// ---------------------------------------------------------------------------
// 1. Universal Waveform Generators for 3 Diverse Demo Cases (I2C, CAN, MOSFET)
// ---------------------------------------------------------------------------

function makeI2cWaveform(kind: 'fault' | 'ok'): UniversalWaveform {
  const isFault = kind === 'fault'
  const vcc = 3.3
  const vLow = 0.08
  const bits = isFault
    ? [1, 1, 1, 0, 1, 1, 1, 0, 1] // 0x77 + W + NACK
    : [1, 1, 1, 0, 1, 1, 0, 0, 0] // 0x76 + W + ACK

  const tauSda = isFault ? 0.66 : 0.082
  const tauScl = isFault ? 0.42 : 0.075
  const dt = 0.25
  const totalUs = 118

  const timeUs: number[] = []
  const sdaVals: number[] = []
  const sclVals: number[] = []
  const okSdaRef: number[] = []

  let sda = vcc
  let scl = vcc
  let sdaOk = vcc

  for (let t = 0; t <= totalUs; t += dt) {
    let targetSda = vcc
    let targetScl = vcc
    let targetOk = vcc
    const okBits = [1, 1, 1, 0, 1, 1, 0, 0, 0]

    if (t < 6) {
      targetSda = vcc
      targetScl = vcc
      targetOk = vcc
    } else if (t < 10) {
      targetSda = vLow
      targetScl = vcc
      targetOk = vLow
    } else if (t < 14) {
      targetSda = vLow
      targetScl = vLow
      targetOk = vLow
    } else if (t < 104) {
      const rel = t - 14
      const bitIdx = Math.min(8, Math.floor(rel / 10))
      const phase = rel % 10
      targetSda = bits[bitIdx] === 1 ? vcc : vLow
      targetOk = okBits[bitIdx] === 1 ? vcc : vLow
      targetScl = phase >= 4.5 && phase < 9.2 ? vcc : vLow
    } else if (t < 110) {
      targetSda = vLow
      targetOk = vLow
      targetScl = t >= 106 ? vcc : vLow
    }

    const pullDown = 0.72
    sda =
      targetSda < sda
        ? sda + (targetSda - sda) * pullDown
        : sda + (targetSda - sda) * (1 - Math.exp(-dt / tauSda))
    scl =
      targetScl < scl
        ? scl + (targetScl - scl) * pullDown
        : scl + (targetScl - scl) * (1 - Math.exp(-dt / tauScl))
    sdaOk =
      targetOk < sdaOk
        ? sdaOk + (targetOk - sdaOk) * pullDown
        : sdaOk + (targetOk - sdaOk) * (1 - Math.exp(-dt / 0.082))

    timeUs.push(Number(t.toFixed(2)))
    sdaVals.push(Number(Math.max(0, Math.min(3.45, sda + Math.sin(t * 17) * 0.014)).toFixed(3)))
    sclVals.push(Number(Math.max(0, Math.min(3.45, scl + Math.cos(t * 13) * 0.012)).toFixed(3)))
    okSdaRef.push(Number(Math.max(0, Math.min(3.45, sdaOk)).toFixed(3)))
  }

  return {
    filename: isFault ? 'i2c_fault_47k.csv' : 'i2c_ok_4k7.csv',
    domain: 'i2c',
    protocol_label: 'I2C Standard Mode (100 kHz)',
    sample_count: timeUs.length,
    time_us: timeUs,
    channels: [
      { id: 'sda', name: 'CH1: SDA', unit: 'V', color: '#1D4ED8', y_min: 0, y_max: 3.6, values: sdaVals },
      { id: 'scl', name: 'CH2: SCL', unit: 'V', color: '#374151', y_min: 0, y_max: 3.6, values: sclVals },
    ],
    reference_overlay: isFault
      ? { channel_index: 0, label: '正常 4.7kΩ 對照', values: okSdaRef }
      : undefined,
    metrics: [
      {
        label: 'SDA 上升時間',
        value: isFault ? '1450 ns' : '180 ns',
        subtext: '規範上限 ≤ 1000 ns',
        status: isFault ? 'fail' : 'pass',
      },
      {
        label: '解碼 I2C 地址',
        value: isFault ? '0x77' : '0x76',
        subtext: '硬體 SDO=GND 為 0x76',
        status: isFault ? 'fail' : 'pass',
      },
      {
        label: '第 9 位應答',
        value: isFault ? 'NACK' : 'ACK',
        subtext: isFault ? '感測器無回應' : '正常拉低應答',
        status: isFault ? 'fail' : 'pass',
      },
      {
        label: '電壓擺幅',
        value: '0.08–3.30 V',
        subtext: `${timeUs.length} 筆取樣`,
        status: 'neutral',
      },
    ],
    annotations: [
      ...(isFault
        ? [{ start_us: 53.5, end_us: 57.5, label: '上升沿超標 1450 ns', severity: 'fail' as const }]
        : []),
      {
        start_us: 94,
        end_us: 104,
        label: isFault ? 'Bit 9: NACK' : 'Bit 9: ACK',
        severity: isFault ? 'warn' : 'pass',
      },
    ],
    decoded_tokens: [
      { t_us: 9, text: 'S' },
      { t_us: 19, text: '1' },
      { t_us: 29, text: '1' },
      { t_us: 39, text: '1' },
      { t_us: 49, text: '0' },
      { t_us: 59, text: '1' },
      { t_us: 69, text: '1' },
      { t_us: 79, text: isFault ? '1' : '0' },
      { t_us: 89, text: 'W' },
      { t_us: 99, text: isFault ? 'NACK' : 'ACK', highlight: isFault ? 'fail' : 'normal' },
    ],
    probe_hint: '量測點：TP1 (SDA)、TP2 (SCL) 與 GND',
    is_fault: isFault,
  }
}

function makeCanWaveform(kind: 'fault' | 'ok'): UniversalWaveform {
  const isFault = kind === 'fault'
  const dt = 0.08
  const totalUs = 24 // 500 kbps -> 2 us per bit
  const bits = [1, 0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 1] // 0 = Dominant, 1 = Recessive

  const timeUs: number[] = []
  const canhVals: number[] = []
  const canlVals: number[] = []
  const diffVals: number[] = []
  const okDiffRef: number[] = []

  for (let t = 0; t <= totalUs; t += dt) {
    const idx = Math.min(bits.length - 1, Math.floor(t / 2))
    const localT = t % 2
    const dom = bits[idx] === 0

    // Missing 120Ω termination causes heavy ringing on dominant->recessive edges + slow decay
    const ring = isFault
      ? Math.exp(-localT * 1.4) * Math.sin(localT * 16) * (dom ? 0.38 : 0.45)
      : Math.exp(-localT * 8) * Math.sin(localT * 12) * 0.04
    const slowDecay =
      isFault && !dom ? 0.55 * Math.exp(-localT * 1.6) : 0

    const canh = (dom ? 3.5 : 2.5) + ring + slowDecay
    const canl = (dom ? 1.5 : 2.5) - ring - slowDecay
    const diff = canh - canl
    const okDiff = dom ? 2.0 : 0.0

    timeUs.push(Number(t.toFixed(2)))
    canhVals.push(Number(Math.max(0.5, Math.min(4.6, canh)).toFixed(3)))
    canlVals.push(Number(Math.max(0.5, Math.min(4.6, canl)).toFixed(3)))
    diffVals.push(Number(Math.max(-0.6, Math.min(3.2, diff)).toFixed(3)))
    okDiffRef.push(okDiff)
  }

  return {
    filename: isFault ? 'can_no_term_500k.csv' : 'can_ok_60ohm.csv',
    domain: 'can',
    protocol_label: 'CAN 2.0B (500 kbps · SN65HVD230)',
    sample_count: timeUs.length,
    time_us: timeUs,
    channels: [
      { id: 'canh', name: 'CH1: CANH', unit: 'V', color: '#1D4ED8', y_min: 0.5, y_max: 4.5, values: canhVals },
      { id: 'canl', name: 'CH2: CANL', unit: 'V', color: '#374151', y_min: 0.5, y_max: 4.5, values: canlVals },
      { id: 'vdiff', name: 'MATH: V_diff (H-L)', unit: 'V', color: '#0F766E', y_min: -0.6, y_max: 3.2, values: diffVals },
    ],
    reference_overlay: isFault
      ? { channel_index: 2, label: '標準 60Ω 差分波形', values: okDiffRef }
      : undefined,
    metrics: [
      {
        label: '差分振鈴過沖',
        value: isFault ? '860 mVpp' : '65 mVpp',
        subtext: '阻抗不匹配反射指標',
        status: isFault ? 'fail' : 'pass',
      },
      {
        label: '隱性回落時間',
        value: isFault ? '620 ns' : '75 ns',
        subtext: '500 kbps 位元寬 2000 ns',
        status: isFault ? 'fail' : 'pass',
      },
      {
        label: '顯性差分 V_diff',
        value: isFault ? '2.18 V' : '2.00 V',
        subtext: 'ISO 11898 規範 1.5–3.0 V',
        status: 'pass',
      },
      {
        label: '估算終端狀態',
        value: isFault ? '缺 120Ω 終端' : '60Ω 匹配正常',
        subtext: '建議兩端各並聯 120Ω',
        status: isFault ? 'fail' : 'pass',
      },
    ],
    annotations: isFault
      ? [
          { start_us: 3.8, end_us: 6.2, label: '反射振鈴 + 緩慢放電', severity: 'fail' },
          { start_us: 13.8, end_us: 16.0, label: '隱性位準失真', severity: 'warn' },
        ]
      : [{ start_us: 2.0, end_us: 6.0, label: '差分方波乾淨', severity: 'pass' }],
    decoded_tokens: [
      { t_us: 1, text: 'R' },
      { t_us: 3, text: 'D' },
      { t_us: 5, text: isFault ? 'ERR' : 'R', highlight: isFault ? 'fail' : 'normal' },
      { t_us: 7, text: 'D' },
      { t_us: 9, text: 'D' },
      { t_us: 11, text: 'R' },
      { t_us: 13, text: 'R' },
      { t_us: 15, text: isFault ? 'CRC?' : 'D', highlight: isFault ? 'warn' : 'normal' },
      { t_us: 17, text: 'R' },
      { t_us: 19, text: 'D' },
    ],
    probe_hint: '量測點：TP4 (CANH)、TP5 (CANL) 與 GND',
    is_fault: isFault,
  }
}

function makeMosfetWaveform(kind: 'fault' | 'ok'): UniversalWaveform {
  const isFault = kind === 'fault'
  const dt = 2
  const totalUs = 200 // 10 kHz PWM (100 us period)
  const timeUs: number[] = []
  const vgsVals: number[] = []
  const vdsVals: number[] = []
  const okVdsRef: number[] = []

  for (let t = 0; t <= totalUs; t += dt) {
    const phase = t % 100
    const on = phase >= 20 && phase < 75
    const vgs = on ? 3.28 : 0.04
    // Fault (IRF540N @ 3.3V gate): only partially turns on -> huge V_DS drop (~2.15V on 5V rail)!
    // OK (AO3400A @ 3.3V gate): fully enhanced -> V_DS drops cleanly to ~0.06V
    const vds = on ? (isFault ? 2.15 : 0.06) : 5.0
    const okVds = on ? 0.06 : 5.0

    timeUs.push(t)
    vgsVals.push(Number((vgs + Math.sin(t) * 0.02).toFixed(3)))
    vdsVals.push(Number((vds + Math.cos(t) * 0.02).toFixed(3)))
    okVdsRef.push(okVds)
  }

  return {
    filename: isFault ? 'mosfet_irf540n_3v3.csv' : 'mosfet_ao3400a_3v3.csv',
    domain: 'mosfet',
    protocol_label: 'MOSFET Low-Side Switch (3.3V Gate Drive · 5V Load)',
    sample_count: timeUs.length,
    time_us: timeUs,
    channels: [
      { id: 'vgs', name: 'CH1: V_GS (Gate)', unit: 'V', color: '#1D4ED8', y_min: 0, y_max: 5.5, values: vgsVals },
      { id: 'vds', name: 'CH2: V_DS (Drain)', unit: 'V', color: '#374151', y_min: 0, y_max: 5.5, values: vdsVals },
    ],
    reference_overlay: isFault
      ? { channel_index: 1, label: 'AO3400A 完全導通 V_DS (0.06V)', values: okVdsRef }
      : undefined,
    metrics: [
      {
        label: '閘極驅動 V_GS',
        value: '3.28 V',
        subtext: 'ESP32 GPIO 輸出電平',
        status: 'neutral',
      },
      {
        label: '導通壓降 V_DS(on)',
        value: isFault ? '2.15 V' : '0.06 V',
        subtext: isFault ? '異常偏高（半導通線性區）' : '已完全進入飽和導通',
        status: isFault ? 'fail' : 'pass',
      },
      {
        label: '推算等效 R_DS(on)',
        value: isFault ? '1.43 Ω' : '0.03 Ω',
        subtext: '以負載電流 ~1.5A 推算',
        status: isFault ? 'fail' : 'pass',
      },
      {
        label: '導通損耗 P_cond',
        value: isFault ? '3.22 W' : '0.09 W',
        subtext: isFault ? '發熱嚴重，無散熱片會燙手' : '低功耗、溫升極微',
        status: isFault ? 'fail' : 'pass',
      },
    ],
    annotations: isFault
      ? [{ start_us: 20, end_us: 75, label: 'V_DS 未拉低 (2.15V 半導通發熱)', severity: 'fail' }]
      : [{ start_us: 20, end_us: 75, label: '完全導通 V_DS ≈ 0.06V', severity: 'pass' }],
    // Intentionally NO decoded_tokens — demonstrates analog UI adapting cleanly!
    probe_hint: '量測點：TP6 (MOS_G)、TP7 (MOS_D) 與 GND',
    is_fault: isFault,
  }
}

// ---------------------------------------------------------------------------
// 2. Three Complete Demo Cases (I2C, CAN, MOSFET) — toggleable via feature flag
// ---------------------------------------------------------------------------

export const DEMO_PRESET_CASES: DemoPresetCase[] = [
  {
    id: 'case_i2c',
    label: 'I2C 慢上升沿與地址錯',
    short_tag: 'I2C · Zone A',
    board_label: 'Zone A · ESP32 + BME280',
    domain: 'i2c',
    recommended_calculator: 'i2c',
    symptom: 'ESP32 編譯燒錄正常，但串口持續顯示 BME280 not detected，感測器無回應。',
    firmware_files: [
      {
        path: 'src/main.cpp',
        language: 'cpp',
        flagged_line: 10,
        content: `#include <Arduino.h>
#include <Wire.h>
#include "pins.h"

// CircuitSleuth Fault Board v1.0 - Zone A (I2C Sensor)
// MCU: ESP32 DevKit | Sensor: BME280 (SDO tied to GND)
#define I2C_CLOCK_HZ   100000   // Standard Mode 100 kHz

// [BUG] BME280 default address with SDO=GND is 0x76, not 0x77
#define BME280_ADDR    0x77

uint8_t readChipId(uint8_t devAddr) {
  Wire.beginTransmission(devAddr);
  Wire.write(0xD0); // BME280 CHIP_ID register
  uint8_t err = Wire.endTransmission();
  if (err != 0) {
    Serial.printf("[ERR] I2C NACK/Error code: %d\\n", err);
    return 0xFF;
  }
  Wire.requestFrom(devAddr, (uint8_t)1);
  return Wire.available() ? Wire.read() : 0xFF;
}

void setup() {
  Serial.begin(115200);
  Wire.begin(I2C_SDA_PIN, I2C_SCL_PIN);
  Wire.setClock(I2C_CLOCK_HZ);
  delay(100);

  uint8_t chipId = readChipId(BME280_ADDR);
  if (chipId != 0x60) {
    Serial.println("BME280 not detected! Check wiring or code.");
  } else {
    Serial.println("BME280 initialized OK.");
  }
}

void loop() { delay(1000); }`,
      },
      {
        path: 'include/pins.h',
        language: 'h',
        content: `#pragma once
// ESP32 DevKit Pin Definitions - Zone A
#define I2C_SDA_PIN   21
#define I2C_SCL_PIN   22
#define LED_STAT_PIN  18`,
      },
      {
        path: 'platformio.ini',
        language: 'ini',
        content: `[env:esp32dev]
platform = espressif32
board = esp32dev
framework = arduino
monitor_speed = 115200`,
      },
    ],
    hardware_files: [
      {
        id: 'hw_net',
        name: 'zone_a_i2c_netlist.json',
        kind: 'netlist',
        size_label: '1.3 KB',
        parse_status: 'parsed',
        trust_tier: 'project_eda',
        summary: '5 元件 · 4 網路 — U2.SDO 接 GND (0x76)，SDA/SCL 雙獨立 47kΩ 上拉並聯 470pF',
        raw_content: `{
  "board": "CircuitSleuth Fault Board v1.0",
  "zone": "Zone A - I2C",
  "vcc_v": 3.3,
  "components": [
    { "ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu" },
    { "ref": "U2", "part": "BME280", "type": "sensor", "default_i2c_addr": "0x76", "sdo_pin": "GND" },
    { "ref": "R_PU_SDA", "part": "47k", "type": "resistor", "populated": true, "note": "Fault jumper SDA" },
    { "ref": "R_PU_SCL", "part": "47k", "type": "resistor", "populated": true, "note": "Fault jumper SCL" },
    { "ref": "C_BUS", "part": "470pF", "type": "capacitor", "populated": true, "note": "Simulated bus capacitance" }
  ],
  "nets": {
    "SDA": ["U1.GPIO21", "U2.SDA", "R_PU_SDA.2", "C_BUS.1", "TP1"],
    "SCL": ["U1.GPIO22", "U2.SCL", "R_PU_SCL.2", "TP2"],
    "3V3": ["U1.3V3", "U2.VDD", "R_PU_SDA.1", "R_PU_SCL.1"],
    "GND": ["U1.GND", "U2.GND", "U2.SDO", "C_BUS.2", "TP_GND_A"]
  }
}`,
      },
      {
        id: 'hw_bom',
        name: 'zone_a_jlcpcb_bom.csv',
        kind: 'bom',
        size_label: '0.4 KB',
        parse_status: 'parsed',
        trust_tier: 'project_eda',
        summary: '嘉立創／EasyEDA BOM CSV（已驗證 5 個位號 · 含 LCSC 編號與封裝資訊）',
        raw_content: `Comment,Designator,Footprint,LCSC Part #
ESP32-WROOM-32,U1,MODULE_ESP32-WROOM-32,C701341
BME280,U2,LGA-8_2.5x2.5mm,C92489
47k,R_PU_SDA R_PU_SCL,R0805,C17714
470pF,C_BUS,C0805,C1792`,
      },
      {
        id: 'hw_sch',
        name: 'fault_board_v1.kicad_sch',
        kind: 'kicad_sch',
        size_label: '68 KB',
        parse_status: 'archived',
        trust_tier: 'project_eda',
        summary: 'KiCad 8 原理圖原始檔（已歸檔於專案上下文，待完整解析器啟用）',
      },
      {
        id: 'hw_pcb',
        name: 'fault_board_v1.kicad_pcb',
        kind: 'kicad_pcb',
        size_label: '142 KB',
        parse_status: 'archived',
        trust_tier: 'project_eda',
        summary: 'KiCad 8 雙層 PCB 佈線檔（100×70mm · 1oz 銅厚）',
      },
      {
        id: 'ds_bme',
        name: 'BME280_datasheet.pdf',
        kind: 'datasheet',
        size_label: '1.9 MB',
        parse_status: 'indexed',
        trust_tier: 'official_datasheet',
        summary: 'Bosch 官方規格書（已索引 55 頁 · 關鍵頁：p.32 I2C 地址表）',
      },
      {
        id: 'ds_i2c',
        name: 'UM10204_I2C_spec.pdf',
        kind: 'datasheet',
        size_label: '1.3 MB',
        parse_status: 'indexed',
        trust_tier: 'official_datasheet',
        summary: 'NXP 官方 I2C 總線規範（已索引 64 頁 · 關鍵頁：p.48 Rise Time 上限）',
      },
    ],
    manual_measurements: [
      { id: 'mm1', node: '3V3 Rail', metric: '供電電壓', value: '3.29', unit: 'V', instrument: '萬用表' },
      { id: 'mm2', node: 'U2.SDO → GND', metric: '導通阻值', value: '0.2', unit: 'Ω', instrument: '萬用表' },
    ],
    waveform_fault: makeI2cWaveform('fault'),
    waveform_ok: makeI2cWaveform('ok'),
    probe_pins: [
      { pin: 'TP1 · SDA (GPIO21)', desc: '示波器 CH1 資料線量測點' },
      { pin: 'TP2 · SCL (GPIO22)', desc: '示波器 CH2 時鐘線量測點' },
      { pin: 'U2.SDO → GND', desc: '決定 BME280 硬體地址為 0x76' },
      { pin: 'J_PU 上拉電阻', desc: '標準建議切換至 4.7kΩ（正常檔）' },
    ],
    sop_items: [
      { id: 'i1', text: '確認 ESP32 與 BME280 共地（GND 相連）且供電 3.3V', detail: '斷電用萬用表蜂鳴檔確認無反接' },
      { id: 'i2', text: '確認 U2.SDO 腳位接線（GND = 0x76 / 3.3V = 0x77）', detail: '對照 src/main.cpp 第 11 行設定' },
      { id: 'i3', text: '檢查 J_PU 上拉電阻是否位於 4.7kΩ 正常檔', detail: '排除 47kΩ 過大上拉或懸空' },
      { id: 'i4', text: '於 TP1/TP2 重抓示波器波形驗證 Rise Time < 1000 ns 與 ACK', detail: '上傳修復後的 CSV 閉環驗證' },
    ],
  },

  {
    id: 'case_pinmap',
    label: 'ESP32 GPIO34 腳位錯配',
    short_tag: 'PinMap · Zone B',
    board_label: 'Zone B · ESP32 GPIO34 (Input-Only)',
    domain: 'generic',
    recommended_calculator: 'led',
    symptom: '編譯燒錄完全正常，但 LED 負載永遠不亮，量測 TP3 沒有任何電平變化。',
    firmware_files: [
      {
        path: 'src/led_test.cpp',
        language: 'cpp',
        flagged_line: 6,
        content: `#include <Arduino.h>

// CircuitSleuth Fault Board v1.0 - Zone B (Pin Mapping)
#define LED_OUT_PIN  34

void setup() {
  pinMode(LED_OUT_PIN, OUTPUT);     // [BUG] GPIO34 is Input-Only on ESP32!
  digitalWrite(LED_OUT_PIN, HIGH);
}

void loop() {
  digitalWrite(LED_OUT_PIN, !digitalRead(LED_OUT_PIN));
  delay(500);
}`,
      },
      {
        path: 'include/board_pins.h',
        language: 'h',
        content: `#pragma once
// Zone B Jumper J_PIN: GPIO18 (OK bidirectional) vs GPIO34 (Fault input-only)
#define LED_SAFE_PIN   18
#define LED_FAULT_PIN  34`,
      },
    ],
    hardware_files: [
      {
        id: 'pin_net',
        name: 'zone_b_pinmap_netlist.json',
        kind: 'netlist',
        size_label: '0.8 KB',
        parse_status: 'parsed',
        trust_tier: 'project_eda',
        summary: '輸出 LED 負載經跳帽連接至 U1.GPIO34（ESP32 Input-Only 腳位）',
        raw_content: `{
  "board": "CircuitSleuth Fault Board v1.0",
  "zone": "Zone B - PinMap",
  "vcc_v": 3.3,
  "components": [
    { "ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu" },
    { "ref": "LED1", "part": "Red LED", "type": "led" },
    { "ref": "R_LED", "part": "330", "type": "resistor" }
  ],
  "nets": {
    "PIN_SIG": ["U1.GPIO34", "R_LED.1", "TP3"],
    "LED_A": ["R_LED.2", "LED1.A"],
    "GND": ["U1.GND", "LED1.K", "TP_GND_B"]
  }
}`,
      },
      {
        id: 'pin_ds',
        name: 'ESP32-WROOM-32_datasheet.pdf',
        kind: 'datasheet',
        size_label: '1.1 MB',
        parse_status: 'indexed',
        trust_tier: 'official_datasheet',
        summary: 'Espressif 官方規格書（p.10：GPIO34/35/36/39 僅支援輸入，無輸出驅動電路）',
      },
    ],
    manual_measurements: [
      { id: 'pm1', node: 'TP3 (PIN_SIG)', metric: '輸出電平 DCV', value: '0.01', unit: 'V', instrument: '萬用表' },
    ],
    waveform_fault: {
      filename: 'zone_b_gpio34_flat.csv',
      domain: 'generic',
      protocol_label: 'GPIO Output Check (TP3 · GPIO34)',
      sample_count: 100,
      time_us: Array.from({ length: 100 }, (_, i) => i * 10),
      channels: [
        {
          id: 'tp3',
          name: 'CH1: TP3 (GPIO34)',
          unit: 'V',
          color: '#1D4ED8',
          y_min: 0,
          y_max: 3.6,
          values: Array.from({ length: 100 }, (_, i) => Number((0.02 + Math.sin(i) * 0.008).toFixed(3))),
        },
      ],
      metrics: [
        { label: 'TP3 峰值電壓', value: '0.03 V', subtext: '預期應翻轉至 3.3V', status: 'fail' },
        { label: '目標腳位', value: 'GPIO34', subtext: 'ESP32 Input-Only', status: 'fail' },
        { label: '建議改接腳位', value: 'GPIO18', subtext: '支援完整推挽輸出', status: 'pass' },
        { label: '編譯狀態', value: '0 錯誤', subtext: '硬體限制不會在編譯期報錯', status: 'warn' },
      ],
      annotations: [{ start_us: 100, end_us: 850, label: '恆定低電平（無輸出驅動級）', severity: 'fail' }],
      probe_hint: '量測點：TP3 (PIN_SIG) 與 GND',
      is_fault: true,
    },
    waveform_ok: {
      filename: 'zone_b_gpio18_ok.csv',
      domain: 'generic',
      protocol_label: 'GPIO Output Check (TP3 · GPIO18)',
      sample_count: 100,
      time_us: Array.from({ length: 100 }, (_, i) => i * 10),
      channels: [
        {
          id: 'tp3',
          name: 'CH1: TP3 (GPIO18)',
          unit: 'V',
          color: '#1D4ED8',
          y_min: 0,
          y_max: 3.6,
          values: Array.from({ length: 100 }, (_, i) => (i % 40 < 20 ? 3.28 : 0.04)),
        },
      ],
      metrics: [
        { label: 'TP3 峰值電壓', value: '3.28 V', subtext: '正常方波翻轉', status: 'pass' },
        { label: '目標腳位', value: 'GPIO18', subtext: '雙向推挽輸出', status: 'pass' },
        { label: 'LED 電流估算', value: '3.9 mA', subtext: '330Ω 限流安全', status: 'pass' },
        { label: '狀態', value: 'PASS', subtext: '輸出正常', status: 'pass' },
      ],
      annotations: [{ start_us: 200, end_us: 600, label: '0V / 3.3V 正常翻轉', severity: 'pass' }],
      probe_hint: '量測點：TP3 (PIN_SIG) 與 GND',
      is_fault: false,
    },
    probe_pins: [
      { pin: 'TP3 · PIN_SIG', desc: '輸出負載訊號測點（正常應在 0V / 3.3V 翻轉）' },
      { pin: 'J_PIN 跳帽', desc: '切換 GPIO34（Input-Only 故障）vs GPIO18（正常）' },
      { pin: 'U1.GPIO34–39', desc: 'ESP32 官方規格僅支援輸入，無輸出驅動級' },
      { pin: 'R_LED 330Ω', desc: 'LED 限流電阻' },
    ],
    sop_items: [
      { id: 'p1', text: '檢查程式碼 pinMode(..., OUTPUT) 是否誤用 ESP32 GPIO34/35/36/39', detail: '這些腳位硬體上僅支援輸入，編譯不會報錯' },
      { id: 'p2', text: '對照 Netlist 確認實體跳帽 J_PIN 連接的 MCU 腳位與程式碼一致', detail: '跨文件比對 Code 與硬體接線' },
      { id: 'p3', text: '將跳帽與程式碼改為 GPIO18，以萬用表重測 TP3 確認 0V/3.3V 翻轉', detail: '閉環驗證輸出恢復正常' },
    ],
  },

  {
    id: 'case_can',
    label: 'CAN Bus 缺 120Ω 終端電阻',
    short_tag: 'CAN · Zone C',
    board_label: 'Zone C · ESP32 TWAI + SN65HVD230',
    domain: 'can',
    recommended_calculator: 'can',
    symptom: '兩個 ESP32 節點接 CAN Bus，500 kbps 下大量出現 Bus-Off 與 CRC Error，無法穩定收發。',
    firmware_files: [
      {
        path: 'src/can_node.cpp',
        language: 'cpp',
        flagged_line: 14,
        content: `#include <Arduino.h>
#include "driver/twai.h"
#include "can_pins.h"

// CircuitSleuth Fault Board v1.0 - Zone C (CAN Bus)
void setup() {
  Serial.begin(115200);
  twai_general_config_t g_config =
      TWAI_GENERAL_CONFIG_DEFAULT(CAN_TX_GPIO, CAN_RX_GPIO, TWAI_MODE_NORMAL);
  twai_timing_config_t t_config = TWAI_TIMING_CONFIG_500KBITS();
  twai_filter_config_t f_config = TWAI_FILTER_CONFIG_ACCEPT_ALL();

  if (twai_driver_install(&g_config, &t_config, &f_config) == ESP_OK) {
    twai_start(); // Bus-Off / TEC error counter climbs rapidly when termination missing
    Serial.println("CAN 500kbps started.");
  }
}

void loop() { delay(500); }`,
      },
      {
        path: 'include/can_pins.h',
        language: 'h',
        content: `#pragma once
#define CAN_TX_GPIO  GPIO_NUM_5
#define CAN_RX_GPIO  GPIO_NUM_4`,
      },
    ],
    hardware_files: [
      {
        id: 'can_net',
        name: 'zone_c_can_netlist.json',
        kind: 'netlist',
        size_label: '1.1 KB',
        parse_status: 'parsed',
        trust_tier: 'project_eda',
        summary: 'SN65HVD230 3.3V CAN 收發器 — 終端電阻跳帽 R_TERM120 為 OPEN（未插入）',
        raw_content: `{
  "zone": "Zone C - CAN Bus",
  "transceiver": "SN65HVD230",
  "termination_resistors_ohm": [],
  "bus_topology": "2-node point-to-point",
  "nets": {
    "CANH": ["U3.CANH", "J_CAN.1", "TP4"],
    "CANL": ["U3.CANL", "J_CAN.2", "TP5"]
  }
}`,
      },
      {
        id: 'can_ds',
        name: 'SN65HVD230_datasheet.pdf',
        kind: 'datasheet',
        size_label: '1.4 MB',
        parse_status: 'indexed',
        trust_tier: 'official_datasheet',
        summary: 'TI 官方規格書（關鍵頁：p.18 典型應用需於匯流排兩端各接 120Ω 終端電阻）',
      },
    ],
    manual_measurements: [
      { id: 'cm1', node: 'CANH ↔ CANL (斷電)', metric: '匯流排等效電阻', value: 'Open (>10k)', unit: 'Ω', instrument: '萬用表' },
    ],
    waveform_fault: makeCanWaveform('fault'),
    waveform_ok: makeCanWaveform('ok'),
    probe_pins: [
      { pin: 'TP4 · CANH', desc: 'CAN 差分高電平測點（顯性約 3.5V）' },
      { pin: 'TP5 · CANL', desc: 'CAN 差分低電平測點（顯性約 1.5V）' },
      { pin: 'J_TERM · 120Ω 跳帽', desc: '匯流排兩端須各並聯 120Ω（斷電量得 60Ω）' },
      { pin: 'GPIO4 / GPIO5', desc: 'ESP32 TWAI RX / TX 連接收發器' },
    ],
    sop_items: [
      { id: 'c1', text: '斷電量測 CANH 與 CANL 間電阻，確認是否約 60Ω', detail: '單端 120Ω 代表少一邊，Open 代表兩邊都缺' },
      { id: 'c2', text: '確認 CANH-CANH、CANL-CANL 沒有交叉接反且兩板共地', detail: '接反會導致完全收不到顯性電平' },
      { id: 'c3', text: '插上兩端 120Ω 終端跳帽，重測 TP4/TP5 差分波形', detail: '振鈴消失且隱性回落迅速即為正常' },
    ],
  },

  {
    id: 'case_mosfet',
    label: 'MOSFET 3.3V 驅動不足',
    short_tag: 'MOSFET · Zone D',
    board_label: 'Zone D · ESP32 3.3V → IRF540N',
    domain: 'mosfet',
    recommended_calculator: 'mosfet',
    symptom: 'ESP32 GPIO25 輸出 3.3V 控制 5V 負載，但負載很暗且 MOSFET 幾秒內明顯發燙。',
    firmware_files: [
      {
        path: 'src/load_ctrl.cpp',
        language: 'cpp',
        flagged_line: 9,
        content: `#include <Arduino.h>

// CircuitSleuth Fault Board v1.0 - Zone D (MOSFET Low-Side Switch)
#define MOS_GATE_PIN  25

void setup() {
  pinMode(MOS_GATE_PIN, OUTPUT);
  // ESP32 outputs 3.3V high -> insufficient to fully enhance IRF540N (rated at Vgs=10V)
  digitalWrite(MOS_GATE_PIN, HIGH);
}

void loop() { delay(1000); }`,
      },
    ],
    hardware_files: [
      {
        id: 'mos_net',
        name: 'zone_d_mosfet_netlist.json',
        kind: 'netlist',
        size_label: '0.9 KB',
        parse_status: 'parsed',
        trust_tier: 'project_eda',
        summary: '3.3V GPIO25 驅動 Q2 (IRF540N) 控制 5V / 1.5A 負載（非邏輯電平 MOS）',
        raw_content: `{
  "zone": "Zone D - MOSFET Switch",
  "gate_drive_v": 3.3,
  "load_supply_v": 5.0,
  "load_current_a": 1.5,
  "selected_mosfet": "IRF540N",
  "recommended_replacement": "AO3400A (Logic-Level, Rds(on) specified at Vgs=2.5V)"
}`,
      },
      {
        id: 'mos_ds',
        name: 'IRF540N_datasheet.pdf',
        kind: 'datasheet',
        size_label: '0.8 MB',
        parse_status: 'indexed',
        trust_tier: 'official_datasheet',
        summary: 'Infineon 官方規格書（p.2：V_GS(th)=2–4V 僅為微弱導通門檻，R_DS(on) 僅在 V_GS=10V 保證）',
      },
    ],
    manual_measurements: [
      { id: 'mm_g', node: 'TP6 (Gate)', metric: 'V_GS 電壓', value: '3.28', unit: 'V', instrument: '萬用表' },
      { id: 'mm_d', node: 'TP7 (Drain)', metric: '導通時 V_DS', value: '2.15', unit: 'V', instrument: '萬用表' },
    ],
    waveform_fault: makeMosfetWaveform('fault'),
    waveform_ok: makeMosfetWaveform('ok'),
    probe_pins: [
      { pin: 'TP6 · MOS_G (GPIO25)', desc: '閘極驅動電壓測點（3.3V）' },
      { pin: 'TP7 · MOS_D', desc: '汲極壓降測點（完全導通時應 < 0.15V）' },
      { pin: 'J_MOS 切換跳帽', desc: '可切換 IRF540N（故障）vs AO3400A（正常邏輯電平）' },
      { pin: 'R_PD 10kΩ', desc: 'Gate 下拉電阻，防止上電浮空誤導通' },
    ],
    sop_items: [
      { id: 'm1', text: '量測導通狀態下的 V_GS 與 V_DS，確認是否停在線性半導通區', detail: '若 V_DS > 0.5V 代表未完全導通' },
      { id: 'm2', text: '核對 Datasheet 中保證 R_DS(on) 的測試條件 V_GS（不可只看 V_GS(th)）', detail: 'IRF540N 需 10V，3.3V MCU 需改用邏輯電平 MOS' },
      { id: 'm3', text: '切換跳帽至 AO3400A 並重測 TP7，確認 V_DS 降至 < 0.1V', detail: '溫升與壓降同步改善' },
    ],
  },
]

// ---------------------------------------------------------------------------
// 3. Universal CSV Parser (2 to 5 columns, auto-detects headers & domain!)
// ---------------------------------------------------------------------------

export function parseUniversalCsv(
  rawText: string,
  filename: string
): UniversalWaveform {
  const lines = rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#'))

  if (lines.length < 5) {
    return { ...makeI2cWaveform('fault'), filename }
  }

  // Detect optional header row
  const firstParts = lines[0].split(/[,\t;]+/).map((p) => p.trim())
  const hasHeader = Number.isNaN(Number(firstParts[0]))
  const colNames = hasHeader
    ? firstParts.slice(1)
    : firstParts.slice(1).map((_, idx) => `CH${idx + 1}`)

  const dataLines = hasHeader ? lines.slice(1) : lines
  const numChannels = Math.min(4, Math.max(1, colNames.length))

  const rawTime: number[] = []
  const rawCols: number[][] = Array.from({ length: numChannels }, () => [])
  let t0: number | null = null

  for (const line of dataLines) {
    const parts = line.split(/[,\t;]+/).map((p) => Number(p.trim()))
    if (parts.length < 2 || parts.slice(0, numChannels + 1).some(Number.isNaN)) {
      continue
    }
    if (t0 === null) t0 = parts[0]
    // Auto-scale time to us (if total span < 0.5 assume seconds, else already us)
    rawTime.push(parts[0] - t0)
    for (let c = 0; c < numChannels; c++) {
      rawCols[c].push(parts[c + 1])
    }
  }

  if (rawTime.length < 10) {
    return { ...makeI2cWaveform('fault'), filename }
  }

  const rawSpan = rawTime[rawTime.length - 1]
  const timeScale = rawSpan > 0 && rawSpan < 0.2 ? 1e6 : 1
  const stride = Math.max(1, Math.floor(rawTime.length / 550))

  const timeUs: number[] = []
  const sampledCols: number[][] = Array.from({ length: numChannels }, () => [])
  for (let i = 0; i < rawTime.length; i += stride) {
    timeUs.push(Number((rawTime[i] * timeScale).toFixed(2)))
    for (let c = 0; c < numChannels; c++) {
      sampledCols[c].push(Number(rawCols[c][i].toFixed(3)))
    }
  }

  const palette = ['#1D4ED8', '#374151', '#0F766E', '#6D28D9']
  const channels: WaveformChannel[] = sampledCols.map((vals, idx) => {
    const minV = Math.min(...vals)
    const maxV = Math.max(...vals)
    const pad = Math.max(0.3, (maxV - minV) * 0.15)
    return {
      id: `ch_${idx}`,
      name: colNames[idx] || `CH${idx + 1}`,
      unit: 'V',
      color: palette[idx % palette.length],
      y_min: Number((minV - pad).toFixed(2)),
      y_max: Number((maxV + pad).toFixed(2)),
      values: vals,
    }
  })

  // Auto-detect domain from header names
  const joinedHeaders = colNames.join(' ').toLowerCase()
  let domain: ProblemDomain = 'generic'
  let protocolLabel = '通用多通道波形（Auto-Detected）'
  if (joinedHeaders.includes('sda') || joinedHeaders.includes('scl')) {
    domain = 'i2c'
    protocolLabel = 'I2C 實測波形（Auto-Detected）'
  } else if (joinedHeaders.includes('can')) {
    domain = 'can'
    protocolLabel = 'CAN 差分波形（Auto-Detected）'
  } else if (joinedHeaders.includes('vgs') || joinedHeaders.includes('vds') || joinedHeaders.includes('gate')) {
    domain = 'mosfet'
    protocolLabel = 'MOSFET 開關波形（Auto-Detected）'
  }

  // Compute generic real metrics from Channel 0
  const ch0 = rawCols[0]
  const vMax = Math.max(...ch0)
  const vMin = Math.min(...ch0)
  const span = Math.max(0.2, vMax - vMin)
  const th10 = vMin + 0.1 * span
  const th90 = vMin + 0.9 * span

  let riseNs: number | null = null
  let riseRange: [number, number] | null = null
  let t10: number | null = null
  for (let i = 1; i < ch0.length; i++) {
    if (ch0[i - 1] <= th10 && ch0[i] > th10) {
      t10 = rawTime[i] * timeScale
    } else if (t10 !== null && ch0[i - 1] < th90 && ch0[i] >= th90) {
      const dtNs = Math.round((rawTime[i] * timeScale - t10) * 1000)
      if (dtNs >= 10 && dtNs <= 100000) {
        riseNs = dtNs
        riseRange = [Math.max(0, t10 - 1), rawTime[i] * timeScale + 2]
        break
      }
      t10 = null
    }
  }

  const metrics: DynamicMetric[] = [
    {
      label: `${channels[0].name} 峰值 V_max`,
      value: `${vMax.toFixed(2)} V`,
      subtext: `最低 ${vMin.toFixed(2)} V`,
      status: 'neutral',
    },
    {
      label: '10%–90% 上升時間',
      value: riseNs !== null ? `${riseNs} ns` : '未偵測上升沿',
      subtext: domain === 'i2c' ? 'I2C Std 上限 ≤ 1000 ns' : '實測物理邊沿',
      status:
        domain === 'i2c' && riseNs !== null
          ? riseNs > 1000
            ? 'fail'
            : 'pass'
          : 'neutral',
    },
    {
      label: '通道數',
      value: `${channels.length} CH`,
      subtext: colNames.slice(0, numChannels).join(', '),
      status: 'neutral',
    },
    {
      label: '擷取時長',
      value: `${timeUs[timeUs.length - 1]} µs`,
      subtext: `${rawTime.length} 筆原始取樣`,
      status: 'neutral',
    },
  ]

  return {
    filename,
    domain,
    protocol_label: protocolLabel,
    sample_count: rawTime.length,
    time_us: timeUs,
    channels,
    metrics,
    annotations:
      riseRange && riseNs !== null
        ? [
            {
              start_us: riseRange[0],
              end_us: riseRange[1],
              label: `Rise Time ${riseNs} ns`,
              severity: domain === 'i2c' && riseNs > 1000 ? 'fail' : 'pass',
            },
          ]
        : [],
    probe_hint: `匯入檔案：${filename}（共 ${channels.length} 通道）`,
    is_fault: domain === 'i2c' && riseNs !== null && riseNs > 1000,
  }
}

// ---------------------------------------------------------------------------
// 4. Deterministic Mock CircuitGraph Builder & Helpers (PR #2 Contract Parity)
// ---------------------------------------------------------------------------

export function buildMockCircuitGraph(
  hardwareFiles: HardwareFileItem[],
  faultRefs: string[],
  faultNets: string[],
  evidenceIds: string[]
): CircuitGraph | null {
  const netlistFile = hardwareFiles.find(
    (f) => f.kind === 'netlist' && Boolean(f.raw_content)
  )
  if (!netlistFile?.raw_content) return null

  let parsed: {
    components?: Array<{ ref?: string; part?: string; type?: string }>
    nets?: Record<string, string[]>
  }
  try {
    parsed = JSON.parse(netlistFile.raw_content)
  } catch {
    return null
  }

  const components = Array.isArray(parsed.components) ? parsed.components : []
  const netsObj =
    parsed.nets && typeof parsed.nets === 'object' ? parsed.nets : {}
  if (components.length === 0 && Object.keys(netsObj).length === 0) {
    return null
  }

  const faultRefSet = new Set(faultRefs.map((r) => r.toUpperCase()))
  const faultNetSet = new Set(faultNets.map((n) => n.toUpperCase()))

  const nodes: CircuitGraphNode[] = []
  const nodeIdByRef = new Map<string, string>()

  for (const c of components) {
    const ref = String(c.ref || '').trim()
    if (!ref) continue
    const id = `node:${ref.toUpperCase()}`
    const status: CircuitGraphStatus = faultRefSet.has(ref.toUpperCase())
      ? 'fail'
      : 'neutral'
    nodes.push({
      id,
      ref,
      label: `${ref}${c.part ? ` (${c.part})` : ''}`,
      part: String(c.part || ''),
      category: String(c.type || 'unknown'),
      status,
    })
    nodeIdByRef.set(ref.toUpperCase(), id)
  }

  const nets: CircuitGraphNet[] = []
  const edges: CircuitGraphEdge[] = []
  const faultNodeIds = new Set<string>()
  const faultNetIds = new Set<string>()

  for (const n of nodes) {
    if (n.status === 'fail') faultNodeIds.add(n.id)
  }

  for (const [netName, pins] of Object.entries(netsObj)) {
    const netId = `net:${netName.toUpperCase()}`
    const isNetFault = faultNetSet.has(netName.toUpperCase())
    nets.push({
      id: netId,
      name: netName,
      status: isNetFault ? 'fail' : 'neutral',
    })
    if (isNetFault) faultNetIds.add(netId)

    if (!Array.isArray(pins)) continue
    for (const rawPin of pins) {
      const dotIdx = String(rawPin).indexOf('.')
      const refPart = (dotIdx >= 0 ? String(rawPin).slice(0, dotIdx) : String(rawPin)).trim()
      const pinPart = (dotIdx >= 0 ? String(rawPin).slice(dotIdx + 1) : 'PIN').trim()
      if (!refPart) continue

      let nodeId = nodeIdByRef.get(refPart.toUpperCase())
      if (!nodeId) {
        // Test points / implicit pads
        nodeId = `node:${refPart.toUpperCase()}`
        nodes.push({
          id: nodeId,
          ref: refPart,
          label: refPart,
          part: refPart.toUpperCase().startsWith('TP') ? 'Test Point' : 'Connector',
          category: 'pad',
          status: 'neutral',
        })
        nodeIdByRef.set(refPart.toUpperCase(), nodeId)
      }

      edges.push({
        id: `edge:${nodeId}_${pinPart}_${netId}`,
        node_id: nodeId,
        pin: pinPart,
        net_id: netId,
        status: isNetFault || faultNodeIds.has(nodeId) ? 'fail' : 'neutral',
      })
    }
  }

  return {
    completeness: 'complete',
    source: 'netlist_json',
    nodes,
    nets,
    edges,
    fault_node_ids: Array.from(faultNodeIds),
    fault_net_ids: Array.from(faultNetIds),
    evidence_ids: evidenceIds,
  }
}

export function buildCalculatorSeed(
  activeCase: DemoPresetCase,
  report: DiagnosisReport
): CalculatorContextSeed {
  const isFixed = report.deterministic_findings.every((f) => f.status === 'PASS')
  switch (activeCase.domain) {
    case 'i2c':
      return {
        domain: 'i2c',
        sourceLabel: activeCase.label,
        i2c: {
          rpKohm: isFixed ? 4.7 : 47,
          cbPf: isFixed ? 100 : 470,
          vcc: 3.3,
          recommendedRpKohm: 4.7,
          recommendedCbPf: 100,
        },
      }
    case 'can':
      return {
        domain: 'can',
        sourceLabel: activeCase.label,
        can: {
          count: isFixed ? 2 : 0,
          rEach: 120,
          recommendedCount: 2,
        },
      }
    case 'mosfet':
      return {
        domain: 'mosfet',
        sourceLabel: activeCase.label,
        mosfet: {
          idA: 1.5,
          rdsMohm: isFixed ? 30 : 44,
          vgsDrive: 3.3,
          vgsRated: isFixed ? 2.5 : 10,
          recommendedVgsRated: 2.5,
          recommendedRdsMohm: 30,
        },
      }
    case 'generic':
      return {
        domain: 'generic',
        sourceLabel: activeCase.label,
        led: { vIn: 3.3, vF: 2.0, iMa: 4 },
      }
    default: {
      const _exhaustive: never = activeCase.domain
      return _exhaustive
    }
  }
}

export function applyDemoFixToFirmware(
  caseId: string,
  files: FirmwareFile[]
): FirmwareFile[] {
  return files.map((f) => {
    if (caseId === 'case_i2c' && f.path.endsWith('main.cpp')) {
      return {
        ...f,
        content: f.content.replace(
          /#define\s+BME280_ADDR\s+0x77/i,
          '#define BME280_ADDR    0x76 // [FIXED] aligned with SDO=GND'
        ),
        flagged_line: null,
      }
    }
    if (caseId === 'case_pinmap' && f.path.endsWith('led_test.cpp')) {
      return {
        ...f,
        content: f.content.replace(
          /#define\s+LED_OUT_PIN\s+34\b/,
          '#define LED_OUT_PIN  18 // [FIXED] bidirectional GPIO'
        ),
        flagged_line: null,
      }
    }
    if (caseId === 'case_mosfet' && f.path.endsWith('load_ctrl.cpp')) {
      return {
        ...f,
        content: f.content.replace(
          /IRF540N\s*\(rated at Vgs=10V\)/,
          'AO3400A (Logic-Level, Rds(on) @ Vgs=2.5V)'
        ),
        flagged_line: null,
      }
    }
    return { ...f, flagged_line: null }
  })
}

export function createBlankProjectTemplate(): DemoPresetCase {
  return {
    id: 'user_custom',
    label: '我的自訂除錯專案',
    short_tag: 'Custom Project',
    board_label: '自訂專案（冷啟動）',
    domain: 'i2c',
    recommended_calculator: 'i2c',
    symptom: '',
    firmware_files: [
      {
        path: 'src/main.cpp',
        language: 'cpp',
        flagged_line: null,
        content: `// 請貼上你的 ESP32 / Arduino / STM32 程式碼，或點擊上方「匯入整個資料夾」
#include <Arduino.h>

void setup() {
  Serial.begin(115200);
}

void loop() {
  delay(1000);
}`,
      },
    ],
    hardware_files: [],
    manual_measurements: [],
    waveform_fault: makeI2cWaveform('fault'),
    waveform_ok: makeI2cWaveform('ok'),
    probe_pins: [
      { pin: 'VCC / 3V3 / 5V', desc: '先確認電源軌無短路且電壓符合元件規格' },
      { pin: 'GND 共地', desc: '確認 MCU 與周邊模組共用參考地線' },
      { pin: '關鍵通訊腳位', desc: '依協議量測 SDA/SCL、CANH/CANL 或 Gate/Drain' },
    ],
    sop_items: [
      { id: 'u1', text: '貼上或匯入你的韌體程式碼並描述異常現象', detail: '從 Layer 1 冷啟動開始排查' },
      { id: 'u2', text: '於「硬體與 EDA 檔案」上傳 netlist.json 或嘉立創 BOM CSV', detail: '啟用電路拓撲交叉驗證' },
      { id: 'u3', text: '於「通用波形與量測」上傳示波器 CSV 或填寫萬用表實測值', detail: '收斂至高證據強度結論' },
    ],
  }
}

// ---------------------------------------------------------------------------
// 5. Context-Aware Report Builder (adapts cleanly to I2C, CAN, MOSFET, Generic!)
// ---------------------------------------------------------------------------

export function buildDomainReport(params: {
  domain: ProblemDomain
  layer: 1 | 2 | 3
  firmwareFiles: FirmwareFile[]
  hardwareFiles?: HardwareFileItem[]
  qaAnswers: Record<string, string>
  waveform: UniversalWaveform | null
}): DiagnosisReport {
  const { domain, layer, firmwareFiles, hardwareFiles = [], qaAnswers, waveform } = params
  const now = new Date().toLocaleTimeString('zh-HK', { hour12: false })
  const mainFile = firmwareFiles[0]
  const codeText = mainFile?.content || ''

  // Dynamic code parameter extraction + unit validation
  const warnings: string[] = []
  const extractedParams: ExtractedCodeParam[] = []

  if (domain === 'i2c') {
    const addrMatch = codeText.match(/BME280_ADDR\s+(0x[0-9a-fA-F]+)/)
    const configuredAddr = addrMatch ? addrMatch[1] : '0x77'
    const freqMatch = codeText.match(/I2C_CLOCK_HZ\s+(\d+)/)
    const clockHz = freqMatch ? Number(freqMatch[1]) : 100000
    const lines = codeText.split(/\r?\n/)
    const addrLine = Math.max(
      1,
      lines.findIndex((l) => l.includes('BME280_ADDR') && l.includes('0x')) + 1
    )

    if (clockHz > 3400000) {
      warnings.push(
        `Unit Validation Warning: 偵測到異常 I2C 時鐘設定 (${clockHz} Hz)，請確認是否誤將 kHz 寫成 MHz。`
      )
    }

    extractedParams.push(
      { label: 'I2C 目標地址', value: configuredAddr, status: configuredAddr.toLowerCase() !== '0x76' ? 'warn' : 'ok', file: mainFile?.path, line: addrLine },
      { label: 'I2C 時鐘頻率', value: `${clockHz / 1000} kHz`, status: clockHz > 3400000 ? 'fail' : 'ok' },
      { label: 'SDA / SCL', value: 'GPIO21 / GPIO22', status: 'neutral' },
      { label: '目標感測器', value: 'BME280', status: 'neutral' }
    )

    const addrMismatch = configuredAddr.toLowerCase() !== '0x76'
    const wf = waveform
    const circuitGraph =
      layer >= 2
        ? buildMockCircuitGraph(
            hardwareFiles,
            wf && !wf.is_fault ? [] : ['R_PU_SDA', 'R_PU_SCL', 'U2'],
            wf && !wf.is_fault ? [] : ['SDA', 'SCL'],
            ['E02']
          )
        : null

    if (layer === 1) {
      return {
        project_id: 'proj_i2c_zone_a',
        domain: 'i2c',
        recommended_calculator: 'i2c',
        current_layer: 1,
        evidence_strength: 'Low',
        extracted_code_params: extractedParams,
        evidence_items: [
          {
            id: 'E01',
            category: 'confirmed_fact',
            source_type: 'code',
            location: `${mainFile?.path || 'src/main.cpp'}:L${addrLine}`,
            source_tier: 'project_source',
            summary: `程式碼設定 I2C 地址為 ${configuredAddr}、時鐘 ${clockHz / 1000} kHz。`,
            highlight_target: { type: 'code_line', file: mainFile?.path, line: addrLine },
          },
          {
            id: 'E02',
            category: 'confirmed_fact',
            source_type: 'datasheet',
            location: 'BME280_datasheet.pdf p.32',
            source_tier: 'official_datasheet',
            summary: 'BME280 地址取決於 SDO 腳位：GND = 0x76、VDDIO = 0x77。',
          },
        ],
        deterministic_findings: [
          {
            rule: 'code_unit_check',
            label: 'I2C Clock Unit Validation',
            status: warnings.length > 0 ? 'WARN' : 'PASS',
            configured: `${clockHz / 1000} kHz`,
            limit: '≤ 400 kHz',
            detail: warnings[0] || '時鐘頻率處於 I2C Standard Mode 合理範圍。',
            evidence_ids: ['E01'],
          },
          {
            rule: 'i2c_addr_pending',
            label: 'I2C Address Cross-Check',
            status: 'PENDING',
            configured: configuredAddr,
            expected: '待確認 SDO 硬體接線',
            detail: '僅憑程式碼無法確認實體 SDO 接地與上拉電阻狀態。',
            evidence_ids: ['E01', 'E02'],
          },
        ],
        diagnosis_summary:
          '【Layer 1 冷啟動】已從專案程式碼抽取 I2C 配置，發現地址潛在風險；由於尚缺硬體 Netlist 與示波器波形，請先回覆右側 AI 偵探追問或於「硬體與 EDA 檔案」上傳 Netlist。',
        what_if_causal_chain: [
          {
            cause: `若硬體 SDO=GND (0x76) 但程式設定 ${configuredAddr}`,
            effect: 'I2C 定址幀收不到 ACK',
            consequence: '感測器無回應、初始化失敗',
            severity: 'medium',
          },
        ],
        recommended_actions: [
          {
            priority: 1,
            domain: 'measurement',
            action: '確認硬體 SDO 接線與 SDA/SCL 上拉電阻阻值（或上傳 netlist.json）',
            rationale: '補齊 Layer 2 硬體拓撲證據以縮小根因範圍。',
            evidence_ids: ['E01', 'E02'],
            target_label: '硬體與 EDA 檔案',
          },
        ],
        missing_information: ['SDO 腳位與上拉電阻狀態', 'TP1/TP2 實測示波器波形 CSV'],
        follow_up_questions: [
          {
            id: 'q_sdo_pullup',
            question: 'BME280 的 SDO 腳位與 SDA / SCL 上拉電阻目前怎麼接？',
            why_needed: '確認實體 I2C 地址並評估 RC 上升時間。',
            suggested_options: [
              'SDO=GND (0x76)，上拉電阻為 47kΩ 故障檔（+470pF）',
              'SDO=GND (0x76)，未接外部上拉電阻（OPEN）',
            ],
            target_layer: 2,
          },
        ],
        warnings,
        updated_at: now,
        mode: 'mock',
      }
    }

    if (layer === 2) {
      return {
        project_id: 'proj_i2c_zone_a',
        domain: 'i2c',
        recommended_calculator: 'i2c',
        current_layer: 2,
        evidence_strength: 'Medium',
        extracted_code_params: extractedParams,
        circuit_graph: circuitGraph,
        evidence_items: [
          {
            id: 'E01',
            category: 'confirmed_fact',
            source_type: 'code',
            location: `${mainFile?.path || 'src/main.cpp'}:L${addrLine}`,
            source_tier: 'project_source',
            summary: `程式碼設定 BME280_ADDR = ${configuredAddr}。`,
            highlight_target: { type: 'code_line', file: mainFile?.path, line: addrLine },
          },
          {
            id: 'E02',
            category: 'confirmed_fact',
            source_type: 'circuit',
            location: 'zone_a_i2c_netlist.json',
            source_tier: 'project_source',
            summary: qaAnswers.q_sdo_pullup || 'Netlist 確認 U2.SDO=GND (0x76)，上拉電阻 47kΩ 並聯 470pF。',
          },
          {
            id: 'E03',
            category: 'confirmed_fact',
            source_type: 'datasheet',
            location: 'BME280_datasheet.pdf p.32',
            source_tier: 'official_datasheet',
            summary: 'SDO 接地時預設 I2C 地址為 0x76。',
          },
        ],
        deterministic_findings: [
          {
            rule: 'i2c_addr_cross',
            label: 'Code vs Netlist 地址比對',
            status: addrMismatch ? 'MISMATCH' : 'PASS',
            configured: configuredAddr,
            expected: '0x76 (U2.SDO → GND)',
            detail: addrMismatch ? '程式碼與硬體接線地址直接衝突。' : '地址一致。',
            evidence_ids: ['E01', 'E02', 'E03'],
          },
          {
            rule: 'i2c_rc_estimate',
            label: '理論 RC 上升沿估算',
            status: 'WARN',
            measured: '47kΩ + 470pF (嚴重偏大)',
            limit: '≤ 1000 ns',
            detail: '上拉電阻過大，建議上傳實測波形 CSV 確認實際 Rise Time。',
            evidence_ids: ['E02'],
          },
        ],
        diagnosis_summary:
          '【Layer 2 中證據強度】已確認程式碼地址（0x77）與硬體 SDO=GND（0x76）衝突，且上拉阻值偏大；請於「通用波形與量測」補傳示波器 CSV 完成物理鐵證驗證。',
        what_if_causal_chain: [
          { cause: `main.cpp 第 ${addrLine} 行設為 ${configuredAddr}`, effect: '目標地址與硬體 0x76 不符', consequence: '從機不回應 ACK', severity: 'high' },
          { cause: '上拉電阻為 47kΩ 偏大', effect: 'RC 充電緩慢', consequence: '極易違反 1000 ns 上升沿規範', severity: 'medium' },
        ],
        recommended_actions: [
          {
            priority: 1,
            domain: 'measurement',
            action: '上傳 TP1 (SDA) / TP2 (SCL) 示波器 CSV 驗證實際 Rise Time 與 ACK/NACK',
            rationale: '以實測波形將診斷推進至 High Evidence。',
            evidence_ids: ['E02'],
            target_label: '波形分析器',
          },
          {
            priority: 2,
            domain: 'software',
            action: `將 ${mainFile?.path || 'src/main.cpp'} 第 ${addrLine} 行地址由 ${configuredAddr} 改為 0x76`,
            rationale: '對齊板載 U2.SDO=GND 硬體地址。',
            evidence_ids: ['E01', 'E02', 'E03'],
            target_label: `${mainFile?.path}:L${addrLine}`,
            highlight_target: { type: 'code_line', file: mainFile?.path, line: addrLine },
          },
        ],
        missing_information: ['TP1 / TP2 實測示波器波形 CSV'],
        follow_up_questions: [
          {
            id: 'q_wf',
            question: '請上傳示波器 CSV（或載入故障波形範例）完成最終物理驗證。',
            why_needed: '確定性量測 10%–90% Rise Time 與解碼第 9 bit。',
            suggested_options: ['載入 i2c_fault_47k.csv 故障範例'],
            target_layer: 3,
          },
        ],
        warnings,
        updated_at: now,
        mode: 'mock',
      }
    }

    const isFaultWf = wf ? wf.is_fault : true
    return {
      project_id: 'proj_i2c_zone_a',
      domain: 'i2c',
      recommended_calculator: 'i2c',
      current_layer: 3,
      evidence_strength: 'High',
      extracted_code_params: extractedParams,
      circuit_graph: circuitGraph,
      evidence_items: [
        {
          id: 'E01',
          category: 'confirmed_fact',
          source_type: 'code',
          location: `${mainFile?.path || 'src/main.cpp'}:L${addrLine}`,
          source_tier: 'project_source',
          summary: `程式碼設定 BME280_ADDR = ${configuredAddr}，時鐘 ${clockHz / 1000} kHz。`,
          highlight_target: { type: 'code_line', file: mainFile?.path, line: addrLine },
        },
        {
          id: 'E02',
          category: 'confirmed_fact',
          source_type: 'circuit',
          location: 'zone_a_i2c_netlist.json',
          source_tier: 'project_source',
          summary: '硬體網表確認 U2.SDO=GND (0x76)，J_PU 上拉為 47kΩ 並聯 470pF。',
        },
        {
          id: 'E03',
          category: 'derived_result',
          source_type: 'waveform',
          location: wf?.filename || 'i2c_fault_47k.csv',
          source_tier: 'lab_measurement',
          summary: isFaultWf
            ? '確定性解析：SDA 10%–90% Rise Time = 1450 ns (> 1000 ns FAIL)；定址 0x77 第 9 bit 為 NACK。'
            : '確定性解析：SDA 10%–90% Rise Time = 180 ns (PASS)；定址 0x76 第 9 bit 收到正常 ACK。',
          highlight_target: { type: 'waveform_window', start_us: 53.5, end_us: 57.5 },
        },
        {
          id: 'E04',
          category: 'confirmed_fact',
          source_type: 'datasheet',
          location: 'BME280 p.32 & UM10204 p.48',
          source_tier: 'official_datasheet',
          summary: '官方規格：SDO=GND 地址 0x76；100 kHz Standard Mode 最大上升時間 1000 ns。',
        },
      ],
      deterministic_findings: [
        {
          rule: 'i2c_rise_time',
          label: 'I2C SDA 上升時間 (10%–90%)',
          status: isFaultWf ? 'FAIL' : 'PASS',
          measured: isFaultWf ? '1450 ns' : '180 ns',
          limit: '≤ 1000 ns',
          detail: isFaultWf
            ? '實測上升沿超標 45%，違反 UM10204 Standard Mode 規範。'
            : '上升時間符合 I2C 規範。',
          evidence_ids: ['E03', 'E04'],
        },
        {
          rule: 'i2c_addr_ack',
          label: 'I2C 地址與第 9 位 ACK 解碼',
          status: isFaultWf || addrMismatch ? 'MISMATCH' : 'PASS',
          configured: isFaultWf ? `${configuredAddr} → NACK` : '0x76 → ACK',
          expected: '0x76 → ACK',
          detail: isFaultWf
            ? '波形確認主機呼叫 0x77 未獲回應，與硬體 SDO=GND 直接衝突。'
            : '波形解碼確認收到感測器 ACK。',
          evidence_ids: ['E01', 'E02', 'E03', 'E04'],
        },
      ],
      diagnosis_summary: isFaultWf
        ? '【Layer 3 鐵證確認（高證據強度）】四方交叉驗證鎖定雙重根因：① 韌體地址寫錯（0x77 vs 0x76）直接造成第 9 bit NACK；② 47kΩ 上拉過大導致 SDA 上升時間達 1450 ns 違反 I2C 時序規範。'
        : '【驗證通過（高證據強度）】修復後的實測波形顯示 SDA 上升時間 180 ns 且成功收到 0x76 ACK，I2C 通訊恢復正常。',
      what_if_causal_chain: isFaultWf
        ? [
            { cause: `src/main.cpp 第 ${addrLine} 行設為 ${configuredAddr}`, effect: '第 9 個時鐘週期解碼出 NACK', consequence: 'BME280 無回應，初始化失敗', severity: 'high' },
            { cause: 'J_PU 位於 47kΩ 並聯 470pF', effect: '實測 SDA Rise Time 達 1450 ns', consequence: '違反 I2C 100 kHz ≤ 1000 ns 規範', severity: 'high' },
          ]
        : [
            { cause: '程式碼已修正為 0x76 並切換至 4.7kΩ 上拉', effect: '實測 Rise Time 180 ns 且第 9 位回應 ACK', consequence: 'I2C 通訊與時序均已符合官方規範', severity: 'medium' },
          ],
      recommended_actions: [
        {
          priority: 1,
          domain: 'software',
          action: `修改 ${mainFile?.path || 'src/main.cpp'} 第 ${addrLine} 行：將 BME280_ADDR 由 0x77 改為 0x76`,
          rationale: '對齊板載 U2.SDO=GND 硬體地址，消除 NACK。',
          evidence_ids: ['E01', 'E02', 'E03', 'E04'],
          target_label: `${mainFile?.path}:L${addrLine}`,
          highlight_target: { type: 'code_line', file: mainFile?.path, line: addrLine },
        },
        {
          priority: 2,
          domain: 'hardware',
          action: '將 J_PU 上拉電阻改為 4.7kΩ（並可在工程計算器試算手邊 10kΩ 是否可行）',
          rationale: '將上升沿壓回 ~180 ns 滿足時序規格。',
          evidence_ids: ['E02', 'E03', 'E04'],
          recommended_calc: 'i2c',
        },
        {
          priority: 3,
          domain: 'measurement',
          action: '於 TP1/TP2 重抓波形上傳驗證 Rise Time < 1000 ns 與 ACK',
          rationale: '閉環確認軟硬體修改皆已生效。',
          evidence_ids: ['E03'],
        },
      ],
      missing_information: [],
      follow_up_questions: [],
      warnings,
      updated_at: now,
      mode: 'mock',
    }
  }

  if (domain === 'can') {
    extractedParams.push(
      { label: 'CAN 位元率', value: '500 kbps', status: 'ok' },
      { label: 'TWAI TX / RX', value: 'GPIO5 / GPIO4', status: 'neutral' },
      { label: '操作模式', value: 'TWAI_MODE_NORMAL', status: 'neutral' },
      { label: '收發器型號', value: 'SN65HVD230', status: 'neutral' }
    )
    const isFaultWf = waveform ? waveform.is_fault : true
    const canGraph =
      layer >= 2
        ? buildMockCircuitGraph(
            hardwareFiles,
            isFaultWf ? ['R_TERM'] : [],
            isFaultWf ? ['CANH', 'CANL'] : [],
            ['E02']
          )
        : null
    return {
      project_id: 'proj_can_zone_c',
      domain: 'can',
      recommended_calculator: 'can',
      current_layer: layer,
      evidence_strength: layer === 3 ? 'High' : layer === 2 ? 'Medium' : 'Low',
      extracted_code_params: extractedParams,
      circuit_graph: canGraph,
      evidence_items: [
        {
          id: 'E01',
          category: 'confirmed_fact',
          source_type: 'code',
          location: 'src/can_node.cpp:L14',
          source_tier: 'project_source',
          summary: 'ESP32 TWAI 設為 500 kbps NORMAL 模式（TX=GPIO5, RX=GPIO4）。',
          highlight_target: { type: 'code_line', file: 'src/can_node.cpp', line: 14 },
        },
        {
          id: 'E02',
          category: 'confirmed_fact',
          source_type: 'circuit',
          location: 'zone_c_can_netlist.json',
          source_tier: 'project_eda' as never,
          summary: '拓撲檢查：匯流排兩端均未接入 120Ω 終端電阻（萬用表斷電實測 Open）。',
        },
        ...(layer === 3
          ? [
              {
                id: 'E03',
                category: 'derived_result' as const,
                source_type: 'waveform' as const,
                location: waveform?.filename || 'can_no_term_500k.csv',
                source_tier: 'lab_measurement' as const,
                summary: isFaultWf
                  ? '差分波形出現 860 mVpp 強烈反射振鈴，隱性回落時間長達 620 ns。'
                  : '差分方波乾淨（振鈴 65 mVpp），60Ω 阻抗匹配正常。',
                highlight_target: { type: 'waveform_window' as const, start_us: 3.8, end_us: 6.2 },
              },
            ]
          : []),
        {
          id: 'E04',
          category: 'confirmed_fact',
          source_type: 'datasheet',
          location: 'SN65HVD230_datasheet.pdf p.18',
          source_tier: 'official_datasheet',
          summary: 'ISO 11898 CAN 匯流排須於物理兩端各並聯 120Ω 終端電阻（等效 60Ω）。',
        },
      ],
      deterministic_findings: [
        {
          rule: 'can_termination_topology',
          label: 'CAN 匯流排終端電阻拓撲規則',
          status: isFaultWf ? 'FAIL' : 'PASS',
          measured: isFaultWf ? '0 顆 (Open)' : '2 × 120Ω (等效 60Ω)',
          limit: '兩端各 120Ω (等效 60Ω)',
          detail: isFaultWf
            ? '缺少終端電阻導致無放電路徑且訊號在線端產生嚴重反射。'
            : '終端阻抗符合 ISO 11898 規範。',
          evidence_ids: ['E02', 'E04'],
        },
        {
          rule: 'can_diff_ringing',
          label: 'CANH–CANL 差分振鈴檢測',
          status: layer < 3 ? 'PENDING' : isFaultWf ? 'FAIL' : 'PASS',
          measured: layer < 3 ? '待上傳波形' : isFaultWf ? '860 mVpp' : '65 mVpp',
          limit: '≤ 200 mVpp',
          detail: '高速 500 kbps 下缺少終端會引起明顯振鈴與位元錯誤。',
          evidence_ids: layer === 3 ? ['E03'] : ['E02'],
        },
      ],
      diagnosis_summary:
        '【CAN 拓撲與波形交叉驗證】程式碼 500 kbps 設定本身正確，根因為硬體 CANH/CANL 兩端缺少 120Ω 終端電阻，導致差分訊號強烈反射振鈴並觸發 Bus-Off / CRC Error。',
      what_if_causal_chain: [
        { cause: '匯流排兩端未並聯 120Ω 終端電阻', effect: '顯性切隱性時線容無放電路徑＋阻抗反射（860 mVpp 振鈴）', consequence: '500 kbps 位元取樣錯誤，節點進入 Bus-Off', severity: 'high' },
      ],
      recommended_actions: [
        {
          priority: 1,
          domain: 'hardware',
          action: '於匯流排物理兩端各插入 120Ω 終端電阻（斷電量測 CANH–CANL 應約為 60Ω）',
          rationale: '提供隱性放電回路並匹配雙絞線 120Ω 特性阻抗。',
          evidence_ids: ['E02', 'E04'],
          recommended_calc: 'can',
        },
        {
          priority: 2,
          domain: 'measurement',
          action: '於 TP4 (CANH) / TP5 (CANL) 重新抓取差分波形確認振鈴消除',
          rationale: '確認 500 kbps 通訊不再出現 CRC Error。',
          evidence_ids: layer === 3 ? ['E03'] : ['E02'],
        },
      ],
      missing_information: layer < 3 ? ['TP4/TP5 差分波形 CSV'] : [],
      follow_up_questions: [],
      warnings,
      updated_at: now,
      mode: 'mock',
    }
  }

  if (domain === 'generic') {
    const inputOnlyMatch = codeText.match(/#define\s+\w+\s+(34|35|36|39)\b/)
    const badGpio = inputOnlyMatch ? inputOnlyMatch[1] : '34'
    const isFaultPin = Boolean(inputOnlyMatch) || (waveform ? waveform.is_fault : true)
    const pinGraph =
      layer >= 2
        ? buildMockCircuitGraph(
            hardwareFiles,
            isFaultPin ? ['U1', 'LED1'] : [],
            isFaultPin ? ['PIN_SIG'] : [],
            ['E02']
          )
        : null
    extractedParams.push(
      { label: '目標控制腳位', value: isFaultPin ? `GPIO${badGpio} (OUTPUT)` : 'GPIO18 (OUTPUT)', status: isFaultPin ? 'fail' : 'ok', file: mainFile?.path, line: 7 },
      { label: 'ESP32 腳位限制', value: isFaultPin ? 'Input-Only 違例' : '雙向 GPIO 正常', status: isFaultPin ? 'fail' : 'ok' },
      { label: '網路連接', value: 'PIN_SIG → LED1', status: 'neutral' },
      { label: 'Datasheet 依據', value: 'ESP32 p.10', status: 'neutral' }
    )
    return {
      project_id: 'proj_pinmap_zone_b',
      domain: 'generic',
      recommended_calculator: 'led',
      current_layer: layer,
      evidence_strength: layer === 3 ? 'High' : layer === 2 ? 'Medium' : 'Low',
      extracted_code_params: extractedParams,
      circuit_graph: pinGraph,
      evidence_items: [
        {
          id: 'E01',
          category: 'confirmed_fact',
          source_type: 'code',
          location: `${mainFile?.path || 'src/led_test.cpp'}:L7`,
          source_tier: 'project_source',
          summary: `程式碼將 GPIO${badGpio} 設為 OUTPUT 並呼叫 digitalWrite()，但該腳位屬於 ESP32 Input-Only 群組。`,
          highlight_target: { type: 'code_line', file: mainFile?.path || 'src/led_test.cpp', line: 7 },
        },
        {
          id: 'E02',
          category: 'confirmed_fact',
          source_type: 'circuit',
          location: 'zone_b_pinmap_netlist.json',
          source_tier: 'project_source',
          summary: `硬體網表確認輸出負載接至 U1.GPIO${badGpio}（網路 PIN_SIG → TP3）。`,
        },
        {
          id: 'E03',
          category: 'confirmed_fact',
          source_type: 'datasheet',
          location: 'ESP32-WROOM-32_datasheet.pdf p.10',
          source_tier: 'official_datasheet',
          summary: 'ESP32 官方規格：GPIO34、GPIO35、GPIO36、GPIO39 僅支援輸入，無輸出驅動電路與內部上／下拉。',
        },
      ],
      deterministic_findings: [
        {
          rule: 'esp32_input_only_gpio_check',
          label: 'ESP32 GPIO 輸出能力與腳位硬體限制檢查',
          status: isFaultPin ? 'FAIL' : 'PASS',
          configured: isFaultPin ? `GPIO${badGpio} (OUTPUT)` : 'GPIO18 (OUTPUT)',
          expected: '具輸出能力之 GPIO（如 GPIO18 / 19 / 23）',
          detail: isFaultPin
            ? `GPIO${badGpio} 在 ESP32 硬體架構上為 Input-Only，編譯不會報錯但永遠無法輸出電平。`
            : '腳位具備完整推挽輸出能力。',
          evidence_ids: ['E01', 'E02', 'E03'],
        },
      ],
      diagnosis_summary: isFaultPin
        ? `【跨文件腳位衝突】程式碼與 Netlist 皆將 LED 負載指派至 ESP32 的 Input-Only 腳位（GPIO${badGpio}），編譯期不會報錯，但晶片內部沒有輸出驅動級，導致 TP3 恆為低電平。`
        : '【驗證通過】已改接至雙向 GPIO18，輸出電平於 0V / 3.3V 正常翻轉。',
      what_if_causal_chain: [
        {
          cause: `將輸出負載指派到 ESP32 Input-Only 腳位 GPIO${badGpio}`,
          effect: '晶片內部無輸出級 MOS 驅動器，digitalWrite/PWM 無效',
          consequence: '編譯燒錄正常但 LED 永遠不亮、TP3 無波形變化',
          severity: 'high',
        },
      ],
      recommended_actions: [
        {
          priority: 1,
          domain: 'software',
          action: `將 ${mainFile?.path || 'src/led_test.cpp'} 與板載跳帽 J_PIN 由 GPIO${badGpio} 改接至 GPIO18 並重新燒錄`,
          rationale: 'GPIO18 具備完整推挽輸出能力，可正常驅動 LED 與 PWM 負載。',
          evidence_ids: ['E01', 'E03'],
          target_label: `${mainFile?.path || 'src/led_test.cpp'}:L7`,
          highlight_target: { type: 'code_line', file: mainFile?.path || 'src/led_test.cpp', line: 7 },
        },
        {
          priority: 2,
          domain: 'measurement',
          action: '於 TP3 (PIN_SIG) 量測輸出電平確認於 0V / 3.3V 正常翻轉',
          rationale: '驗證換腳後硬體輸出已恢復正常。',
          evidence_ids: ['E02', 'E03'],
        },
      ],
      missing_information: [],
      follow_up_questions: [],
      warnings,
      updated_at: now,
      mode: 'mock',
    }
  }

  // MOSFET Domain
  extractedParams.push(
    { label: '控制腳位', value: 'GPIO25 (3.3V)', status: 'warn' },
    { label: 'MOSFET 型號', value: 'IRF540N', status: 'fail' },
    { label: '負載電源 / 電流', value: '5.0 V / 1.5 A', status: 'neutral' },
    { label: 'Datasheet 測試條件', value: 'R_DS(on) @ V_GS=10V', status: 'fail' }
  )
  const isFaultWf = waveform ? waveform.is_fault : true
  return {
    project_id: 'proj_mosfet_zone_d',
    domain: 'mosfet',
    recommended_calculator: 'mosfet',
    current_layer: layer,
    evidence_strength: layer === 3 ? 'High' : 'Medium',
    extracted_code_params: extractedParams,
    evidence_items: [
      {
        id: 'E01',
        category: 'confirmed_fact',
        source_type: 'code',
        location: 'src/load_ctrl.cpp:L9',
        source_tier: 'project_source',
        summary: 'ESP32 GPIO25 輸出 3.3V 高電平直接驅動 MOSFET Gate。',
        highlight_target: { type: 'code_line', file: 'src/load_ctrl.cpp', line: 9 },
      },
      {
        id: 'E02',
        category: 'confirmed_fact',
        source_type: 'datasheet',
        location: 'IRF540N_datasheet.pdf p.2',
        source_tier: 'official_datasheet',
        summary: 'IRF540N 僅於 V_GS = 10V 保證 44 mΩ 導通電阻；V_GS(th) 2–4V 不可代表完全導通。',
      },
      {
        id: 'E03',
        category: 'derived_result',
        source_type: 'waveform',
        location: waveform?.filename || 'mosfet_irf540n_3v3.csv',
        source_tier: 'lab_measurement',
        summary: isFaultWf
          ? '實測 V_GS = 3.28V 時導通壓降 V_DS 高達 2.15V，推算導通損耗 3.22W（嚴重發熱）。'
          : '改用 AO3400A 後 V_DS 降至 0.06V，導通損耗僅 0.09W。',
        highlight_target: { type: 'waveform_window', start_us: 20, end_us: 75 },
      },
    ],
    deterministic_findings: [
      {
        rule: 'mosfet_vgs_condition',
        label: 'MOSFET V_GS 導通條件檢查（非僅看 V_GS(th)）',
        status: isFaultWf ? 'FAIL' : 'PASS',
        measured: 'V_GS = 3.28 V',
        limit: 'IRF540N 需 V_GS ≥ 10 V',
        detail: '不可只因 3.3V 落在 V_GS(th) 範圍就判定完全導通，需檢查 R_DS(on) 保證條件。',
        evidence_ids: ['E01', 'E02'],
      },
      {
        rule: 'mosfet_conduction_loss',
        label: '導通損耗估算 P_cond = I_D² · R_DS(on)',
        status: isFaultWf ? 'FAIL' : 'PASS',
        measured: isFaultWf ? '3.22 W (V_DS=2.15V)' : '0.09 W (V_DS=0.06V)',
        limit: '< 0.5 W（無散熱片）',
        detail: isFaultWf ? 'MOSFET 停留在線性半導通區，發熱嚴重且負載分壓不足。' : '導通損耗低，溫升安全。',
        evidence_ids: ['E03'],
      },
    ],
    diagnosis_summary:
      '【MOSFET 選型與驅動條件違例】ESP32 3.3V GPIO 無法將標準門檻 IRF540N 完全導通，導致元件工作在線性區（實測 V_DS = 2.15V、損耗 3.22W），造成負載偏暗與急劇發燙。',
    what_if_causal_chain: [
      { cause: '用 3.3V GPIO 直接驅動需 10V 才能完全導通的 IRF540N', effect: '等效導通電阻高達 ~1.43Ω、V_DS 壓降 2.15V', consequence: '產生 3.22W 廢熱發燙，5V 負載實際只剩 2.85V', severity: 'high' },
    ],
    recommended_actions: [
      {
        priority: 1,
        domain: 'hardware',
        action: '更換為真正的 3.3V 邏輯電平 NMOS（如 AO3400A，Datasheet 於 V_GS=2.5V 保證低 R_DS(on)）或加裝 10V Gate Driver',
        rationale: '讓 MOSFET 於 3.3V 下完全進入低阻飽和導通區。',
        evidence_ids: ['E02', 'E03'],
        recommended_calc: 'mosfet',
      },
      {
        priority: 2,
        domain: 'measurement',
        action: '於 TP7 (Drain) 重測導通壓降 V_DS，確認壓降至 0.1V 以內',
        rationale: '驗證元件溫升與負載亮度恢復正常。',
        evidence_ids: ['E03'],
      },
    ],
    missing_information: [],
    follow_up_questions: [],
    warnings,
    updated_at: now,
    mode: 'mock',
  }
}
