# Role 1：硬體 Demo PCB 與資料工程負責人（Hardware & Data Owner）

> **所屬專案**：CircuitSleuth（電路偵探）— AI+ Techathon 2027  
> **核心定位**：把真實硬體故障做成「可一鍵切換、可量測、可餵給 AI」的標準實體板與 Ground Truth 數據包。  
> **關鍵原則**：**硬體一次打板到位（4 個故障區，不做 Zone E 短路區），數據交付按優先級分批（先給 Zone A I2C，別讓 AI 隊友空等）。**  
> **總指南參考**：[TEAM_MASTER_GUIDE.md](./TEAM_MASTER_GUIDE.md)

---

## 1. 你負責的範圍（Ownership）

1. **設計與製作 4-in-1「CircuitSleuth Fault Board v1.0」PCB**（僅含 Zone A、B、C、D，**不包含 Zone E 電源短路**）。
2. **撰寫對應的 ESP32 測試韌體（`main.cpp`）**，能配合跳帽重現正常（OK）與故障（Fault）現象。
3. **進 Lab 採集真實實測數據**：示波器波形 CSV、Netlist、官方 Datasheet 與頁碼標註、人工標準答案（`ground_truth.json`）。
4. **為 AI 隊友整理乾淨的輸入包（`demo_data/`）**，並為 UI/Pitch 隊友提供 PCB 頂層圖、測點座標與原生 ChatGPT 對比截圖。

---

## 2. 4-in-1 Demo Error PCB 設計規格（Zone A–D）

建議尺寸 **≤ 100mm × 70mm（2 層板）**，元件優先選 **0805 封裝**（好手焊），使用 **2.54mm 排針＋紅/綠雙色跳帽**（綠色＝正常，紅色＝故障注入）。

### 2.1 四大故障分區規格

| 分區 | 故障類型 | 目標電路與元件 | 正常 vs 故障切換方式（Jumper / DIP） | 必留測試點（附專屬 GND） | 軟體優先級 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Zone A** | **I2C 慢上升沿 + 地址錯誤** | 1 顆 I2C 感測器（推薦 **AHT20 / BME280 / BMP280**，3.3V 供電） | ① SDA/SCL 上拉跳帽三選一：**`4.7kΩ`（OK） / `47kΩ~100kΩ`（Slow） / `OPEN`（無上拉）**<br>② 並聯電容跳帽：**`無`（OK） / `220pF~470pF`（模擬大 \(C_B\)，讓 RC 上升沿波形超明顯）**<br>③ 韌體內可切換正確/錯誤 I2C 地址 | `TP1 (SDA)`<br>`TP2 (SCL)`<br>`TP_GND_A` | **P0（最優先）** |
| **Zone B** | **Pin Mapping / 腳位功能錯配** | 1 路 LED（或 PWM 輸出指示負載 + 限流電阻） | 跳帽二選一：<br>① **OK**：接一般輸出腳（如 `GPIO18`）<br>② **Fault**：接 ESP32 **Input-only 腳位（如 `GPIO34`）**（編譯完全無錯但永遠不亮！）；或與 Code 寫的腳位刻意錯位 | `TP3 (PIN_SIG)`<br>`TP_GND_B` | **P1（加分項）** |
| **Zone C** | **CAN Bus 缺少 120Ω 終端電阻** | 1 顆 3.3V CAN 收發器（推薦 **SN65HVD230**，直連 ESP32 免電平轉換）+ CANH/CANL 排針 | 終端電阻跳帽二選一：<br>① **OK**：插上 **`120Ω`** 終端電阻<br>② **Fault**：拔除（Open） | `TP4 (CANH)`<br>`TP5 (CANL)`<br>`TP_GND_C` | **P2（Phase 2）** |
| **Zone D** | **MOSFET 驅動電壓不足（選錯型號）** | 3.3V ESP32 GPIO 驅動 5V 負載（高亮 LED 串限流電阻或 22Ω–47Ω 功率負載，預留 10kΩ Gate 下拉電阻） | 雙支路跳帽二選一：<br>① **OK**：邏輯電平 NMOS（**AO3400A**，\(V_{GS}=2.5\text{V}\) 低 \(R_{DS(on)}\)）<br>② **Fault**：高門檻 NMOS（**IRF540N**，3.3V 僅半導通、\(V_{DS}\) 壓降大且負載暗/發熱） | `TP6 (MOS_G)`<br>`TP7 (MOS_D)`<br>`TP_GND_D` | **P2（Phase 2）** |

### 2.2 公共底板與保護設計（防翻車必備）
- **主控建議**：使用 **ESP32 DevKit 排母插座（Socket）**（避免自畫 USB-UART / 天線出錯；若壞掉可直接拔換）。
- **供電與保護**：USB-C 5V 輸入 → **500mA PTC 自恢復保險絲** → 3.3V LDO（AMS1117-3.3 或 ME6211）→ **總電源撥動開關** + `PWR_5V` / `PWR_3V3` LED。
- **分區隔離**：每個 Zone 預留電源或訊號隔離跳帽，單獨測 Zone A 時其他區可完全斷開。
- **絲印設計（給 UI 與評審看）**：正面用白框標出 `ZONE A ~ ZONE D`，所有跳帽與測點印上清楚名稱（如 `J_PU: 4.7k / 47k / OPEN`、`TP1: SDA`）。

### 2.3 參考 ESP32 腳位分配建議（可在畫圖時依 DevKit 微調）

| 分區 | 建議 ESP32 腳位 | 功能說明 |
| :--- | :--- | :--- |
| **Zone A (I2C)** | `GPIO21 (SDA)`, `GPIO22 (SCL)` | ESP32 預設 I2C，最標準好對照 |
| **Zone B (Pin Map)** | `GPIO18`（OK） / `GPIO34`（Fault: Input-only） | 驗證 Code vs Netlist + MCU Datasheet 限制 |
| **Zone C (CAN)** | `GPIO4 (CAN_RX)`, `GPIO5 (CAN_TX)` | ESP32 內建 TWAI (CAN) 控制器 |
| **Zone D (MOSFET)** | `GPIO25 (MOS_CTRL)` | 3.3V 數位高電平 / PWM 控制 Gate |

---

## 3. 你交付給 AI 隊友的標準資料契約（`demo_data/`）

**不要等 PCB 打回來才開始！** Day 1–2 先用麵包板搭出 Zone A 交付第一版數據，等 PCB 到貨後再替換成正式板實測波形。

### 3.1 資料夾結構
```text
demo_data/
├── i2c_case/                    # 【P0 必須 Day 3 前交付】
│   ├── main.cpp                 # 含地址錯誤的 ESP32 程式碼
│   ├── netlist.json             # 結構化電路連接（格式見下）
│   ├── waveform_fault.csv       # 故障波形（缺上拉/慢上升沿 + NACK）
│   ├── waveform_ok.csv          # 正常波形對照組
│   ├── datasheet.pdf            # 感測器官方 PDF
│   ├── datasheet_notes.json     # 關鍵規格頁碼（幫 AI 隊友驗收 RAG）
│   ├── ground_truth.json        # 人工標準答案
│   └── chatgpt_baseline.png     # 同一段 code 問原生 ChatGPT 的截圖
├── zone_b_pinmap/               # 【P1】
├── zone_c_can/                  # 【P2】
├── zone_d_mosfet/               # 【P2】
└── board_assets/                # 【給 UI & Pitch 隊友】
    ├── board_top.svg            # PCB 頂層高清圖（或 PNG）
    ├── board_hotspots.json      # 元件與 TP 測點在圖上的座標百分比
    └── lab_photos/              # 實板 + 示波器實拍照片
```

### 3.2 鎖定格式 1：示波器 CSV（`waveform_fault.csv` / `waveform_ok.csv`）
必須先清理掉示波器自帶的多餘表頭，統一成 **3 欄標準格式（單位固定：秒 & 伏特）**：
```csv
time_s,sda_v,scl_v
0.0000000,3.30,3.30
0.0000005,3.28,3.30
0.0000010,0.12,3.29
```
> **抓波小提醒**：示波器採樣率建議 ≥ 1–5 MSa/s（每微秒至少 1–5 個點），確保 10%–90% Rise Time 與每個 SCL 時鐘沿都能精準量到；檔案長度擷取 1–3 幀 I2C 交易即可（約 5,000–50,000 行，避免幾百 MB 巨檔）。

### 3.3 鎖定格式 2：`netlist.json`
```json
{
  "board": "CircuitSleuth Fault Board v1.0",
  "zone": "Zone A - I2C",
  "vcc_v": 3.3,
  "components": [
    {"ref": "U1", "part": "ESP32-WROOM-32", "type": "mcu"},
    {"ref": "U2", "part": "BME280", "type": "sensor", "default_i2c_addr": "0x76"},
    {"ref": "R1", "part": "47k", "type": "resistor", "populated": true, "note": "Fault jumper selected (47k instead of 4.7k)"},
    {"ref": "C1", "part": "470pF", "type": "capacitor", "populated": true, "note": "Simulated bus capacitance"}
  ],
  "nets": {
    "SDA": ["U1.GPIO21", "U2.SDA", "R1.2", "C1.1", "TP1"],
    "SCL": ["U1.GPIO22", "U2.SCL", "TP2"],
    "3V3": ["U1.3V3", "U2.VDD", "R1.1"],
    "GND": ["U1.GND", "U2.GND", "C1.2", "TP_GND_A"]
  }
}
```

### 3.4 鎖定格式 3：`ground_truth.json`（AI 驗收標準答案）
```json
{
  "case_id": "i2c_zone_a_dual_fault",
  "faults": [
    {
      "type": "i2c_address_mismatch",
      "severity": "high",
      "code_file": "main.cpp",
      "code_line": 28,
      "configured_addr": "0x77",
      "expected_addr": "0x76",
      "waveform_observation": "NACK on 9th clock cycle for address 0x77",
      "datasheet_ref": {"doc": "BME280_datasheet.pdf", "page": 32},
      "fix": "Change I2C address in main.cpp line 28 from 0x77 to 0x76 (or pull SDO pin high)"
    },
    {
      "type": "i2c_slow_rise_time",
      "severity": "high",
      "measured_rise_time_ns": 1450,
      "spec_max_rise_time_ns": 1000,
      "bus_mode": "standard_100khz",
      "root_cause": "Pull-up resistor too large (47kΩ) / missing 4.7kΩ pull-up",
      "datasheet_ref": {"doc": "UM10204_I2C_spec.pdf", "page": 48},
      "fix": "Switch pull-up jumper J_PU to 4.7kΩ on SDA and SCL"
    }
  ]
}
```

### 3.5 鎖定格式 4：`board_hotspots.json`（給 UI 隊友做測點高亮）
```json
{
  "image": "board_top.svg",
  "hotspots": [
    {"id": "TP1", "label": "TP1 (SDA)", "zone": "A", "net": "SDA", "x_pct": 24.5, "y_pct": 38.0, "w_pct": 6.0, "h_pct": 6.0},
    {"id": "J_PU", "label": "I2C Pull-up Jumper", "zone": "A", "net": "SDA/SCL", "x_pct": 31.0, "y_pct": 25.0, "w_pct": 10.0, "h_pct": 8.0}
  ]
}
```

---

## 4. 你的 21 天執行清單與驗收門檻

| 天數 | 你的具體任務 | 交付物（交給誰） | 驗收門檻（DoD） |
| :--- | :--- | :--- | :--- |
| **Day 1–2** | ① 選定 Zone A 感測器，用**麵包板**先接出正常版＋故障版，寫 `main.cpp`。<br>② 同步畫 4-Zone PCB 原理圖（Zone A–D，不含 E）。 | `demo_data/i2c_case/` 初版（`main.cpp`, `netlist.json`, `datasheet.pdf`）→ 交給 Role 2 | Role 2 拿到檔案能開始寫 Parser，不用等 PCB 到貨 |
| **Day 3** | ① 進 CityU Lab 抓真實 `waveform_fault.csv` 與 `waveform_ok.csv`。<br>② 寫 `ground_truth.json` 與留存 `chatgpt_baseline.png`。<br>③ 完成 PCB Layout 並送 JLCPCB 打板。 | 完整 `demo_data/i2c_case/` → 交給 Role 2 & Role 3；Gerber 下單截圖 | 示波器 CSV 乾淨符合 3 欄格式，PCB 已下單打板 |
| **Day 4–7** | ① 等待打板期間：整理 Zone B/C/D 的 `datasheet.pdf` 與 `netlist.json` 模板。<br>② 從 EDA 匯出 `board_top.svg` 與初版 `board_hotspots.json`。 | `board_assets/` → 交給 Role 3；其餘 Datasheet → 交給 Role 2 | UI 隊友可用板子圖開始做測點高亮功能 |
| **Day 8–10** | ① PCB 到貨、焊接、逐區上電通電測試（先測電源再插 ESP32）。<br>② 驗證 Zone A–D 每個跳帽切換 OK / Fault 都符合預期。 | 實體可用「CircuitSleuth Fault Board v1.0」+ Lab 實拍照片 | 四個分區都能在 2 秒內用跳帽安全切換正常與故障 |
| **Day 11–13** | ① 用**正式 PCB**重抓 Zone A 高品質實測波形替換麵包板版本。<br>② 補抓 Zone B（Pin Mapping）數據供 P1 加分項使用（有餘裕再抓 C/D）。 | 正式 PCB 實測數據包 → 交給 Role 2 | 正式 PCB 的 CSV 跑過 Role 2 的 `pytest` 100% 通過 |
| **Day 14–16** | 與 Role 2 / Role 3 聯調：確認前端測點高亮位置、波形標註與實體板絲印完全一致。 | 修正後的 `board_hotspots.json` 與硬體演示腳本 | 現場指著板子哪個跳帽，螢幕就精準高亮同一個元件 |
| **Day 17–21** | ① 協助 Role 3 找 CityU EE 同學做 5–10 人實測（準備實板體驗）。<br>② 備齊現場展示硬體包（板子、備用 ESP32、備用跳帽、USB 線、小萬用表）。<br>③ 參與彩排並負責回答評審的純硬體/電路設計提問。 | 完整決賽硬體展示包 | 實體板隨時可安全帶上場展示與給評審把玩 |
