# CircuitSleuth（電路偵探）— 團隊總指南（Team Master Guide）

> **賽事**：香港第 11 屆 AI+ Techathon 2027（賽道：AI + 先進製造與微電子）  
> **專案目錄**：[AI_Debug_tool](file:///c:/Users/kwoks/Desktop/git_code/AI_Debug_tool)  
> **這份文件的用途**：給全體 3 位隊友對齊目標、分工邊界、交接格式、21 天並行排程與 MVP 紅線的**唯一共同參考（Single Source of Truth）**。

---

## 1. 專案一句話定調

> **普通 AI 像百科全書，你問得夠專業它才答得準；CircuitSleuth 是電路偵探——從初學者唯一會給的 Code 冷啟動，主動識別證據缺口、引導補齊接線與實測波形、用確定性 Python 工程計算把波形轉成物理事實，再輸出綁定「代碼行號 ↔ PCB 網路 ↔ 波形區間 ↔ Datasheet 頁碼」的可執行修復動作。**

### 核心拍板（全隊共同遵守）
1. **漸進式入口（Layer 1 → 2 → 3）**：統一後端管線，前端支援從只貼 Code 開始，逐步補齊接線/Netlist 與波形 CSV，直觀展示診斷從 `Low` 收斂到 `High Evidence`。
2. **硬體 4-in-1 一次到位，軟體先打透主線**：自研 1 塊包含 **4 個故障區（Zone A–D，不含 Zone E 電源短路）** 的實體 PCB；軟體 MVP 優先 100% 打透 **Zone A（I2C）**，穩定後再加 **Zone B（Pin Mapping）**，Zone C/D 留作 Phase 2 與簡報擴展展示。
3. **不做 CV 原理圖辨識、不做示波器即時驅動**：原理圖用 `netlist.json` + 靜態 PCB 圖做測點高亮；波形一律讀匯出的標準 3 欄 CSV。
4. **確定性計算先於 LLM，不用假百分比**：數值與規則由 Python 算完再餵給 LLM，經 Pydantic + 語意校驗後輸出，使用 `Evidence Strength`（`High / Medium / Low`）。

---

## 2. 三人團隊定位與個別說明書

| 成員角色 | 核心責任 | 個人詳細指南 |
| :--- | :--- | :--- |
| **Role 1：Hardware & Data Owner** | 設計與製作 4-Zone Demo Error PCB（A–D）、寫 ESP32 測試韌體、進 Lab 抓真實波形與 Netlist、整理 `demo_data/` 與 PCB 測點圖餵給 AI 與 UI | [ROLE_1_HARDWARE_DATA.md](./ROLE_1_HARDWARE_DATA.md) |
| **Role 2：AI Workflow & Backend Owner** | 建置 FastAPI 後端、確定性 Analyzers & Solvers、Context Builder、輕量 Datasheet RAG、受約束 LLM Client + Output Validator、`pytest`、Fallback Cache | [ROLE_2_AI_WORKFLOW.md](./ROLE_2_AI_WORKFLOW.md) |
| **Role 3：UI & Main Pitch Owner** | 實作三欄式偵探工作台 UI（波形/代碼/PCB 測點高亮、離線 HTML 匯出、ChatGPT 對比頁）、執行 CityU 同學實測、主導 Pitch Deck / 講稿 / 彩排 | [ROLE_3_UI_PITCH.md](./ROLE_3_UI_PITCH.md) |

---

## 3. 系統與三人協作總覽圖

```mermaid
flowchart LR
    subgraph R1["Role 1: Hardware & Data"]
        PCB["4-Zone Fault PCB (A:I2C / B:PinMap / C:CAN / D:MOSFET)"]
        DATA["demo_data/ (main.cpp, netlist.json, CSV, Datasheet, ground_truth.json)"]
        ASSETS["board_assets/ (board_top.svg, hotspots.json, ChatGPT截圖)"]
        PCB --> DATA
        PCB --> ASSETS
    end

    subgraph R2["Role 2: AI Workflow & Backend (FastAPI)"]
        ANA["Deterministic Analyzers (Code + Netlist + Waveform CSV)"]
        SOL["I2C / PinMap Solver + Context Builder (證據 ID & 缺口)"]
        RAG["Lightweight Datasheet Index (來源分級 + 頁碼)"]
        LLM["LLM Reasoning + Output Validator + Fallback Cache"]
        ANA --> SOL --> LLM
        RAG --> LLM
    end

    subgraph R3["Role 3: UI & Main Pitch"]
        UI["偵探工作台 (Layer 1->2->3 / 波形 & 測點高亮 / HTML匯出 / 對比頁)"]
        PITCH["CityU 實測數據 + 90s 備用影片 + 6 幕劇 Pitch Deck"]
        UI --> PITCH
    end

    DATA -->|"標準 JSON / CSV 契約"| ANA
    DATA -->|"官方 PDF"| RAG
    LLM -->|"REST API + Structured JSON"| UI
    ASSETS -->|"PCB 頂層圖 & 對比圖"| UI
```

---

## 4. 4-in-1 Demo Error PCB 統一規格摘要（不含 Zone E）

| 分區 | 故障主題 | 切換機制（綠帽 OK / 紅帽 Fault） | MVP 軟體排期 |
| :--- | :--- | :--- | :--- |
| **Zone A** | **I2C 慢上升沿 + 地址錯誤** | 上拉 `4.7kΩ / 47kΩ / OPEN` + 模擬電容 `220–470pF` + 韌體地址 | **P0（主線必完）** |
| **Zone B** | **Pin Mapping 錯配** | 輸出負載切換至 `GPIO18`（OK） vs `GPIO34`（ESP32 Input-only，Fault） | **P1（超前加分）** |
| **Zone C** | **CAN Bus 缺終端電阻** | SN65HVD230 + `120Ω` 跳帽（插上 OK / 拔除 Fault） | **P2（Phase 2）** |
| **Zone D** | **MOSFET 驅動條件不足** | 3.3V 驅動 `AO3400A`（OK） vs `IRF540N`（Fault，高門檻半導通） | **P2（Phase 2）** |

> 公共基礎：ESP32 DevKit 插座、USB-C + 500mA PTC 保險絲 + 3.3V LDO + 電源開關 + 各區獨立隔離跳帽與專屬 `GND` 測試點。**不設計 Zone E 電源短路區**。

---

## 5. 三人關鍵交接點（Handoff Checkpoints）

為了避免「A 等 B、B 等 C」，鎖定以下 **5 個關鍵交接節點**，只要過點就能完全並行：

| 節點 | 時間點 | 誰交給誰 | 交接內容 | 未完成時的並行方案 |
| :--- | :--- | :--- | :--- | :--- |
| **H1** | **Day 3** | Role 1 → Role 2 & 3 | `demo_data/i2c_case/` 完整包（含真實 CSV、`netlist.json`、`ground_truth.json`、`chatgpt_baseline.png`） | Day 1–2 Role 2 先用 Python 合成 CSV 開發 Parser |
| **H2** | **Day 4** | Role 2 → Role 3 | FastAPI Mock API 與鎖定版 `DiagnosisReport` JSON 格式 | Role 3 直接接 Mock API 做前端，不等真正 LLM 完成 |
| **H3** | **Day 7** | Role 1 → Role 3 | `board_assets/`（`board_top.svg` + `board_hotspots.json`） | Role 3 先用佔位圖寫完測點高亮邏輯再替換 SVG |
| **H4** | **Day 12** | Role 2 → Role 3 | 正式後端 API 上線（已通過 `pytest` 與 `/docs` 三層實測） | 聯調期所有接口變動必須三方同步通知 |
| **H5** | **Day 16** | 全隊匯合 | 正式 PCB + 完整系統凍結（Feature Freeze） | Day 17–21 全面轉入防翻車、實測與彩排，不再加新功能 |

---

## 6. 21 天三線並行總排程

| 階段 | Role 1（Hardware & Data） | Role 2（AI Workflow） | Role 3（UI & Main Pitch） | 共同里程碑 |
| :--- | :--- | :--- | :--- | :--- |
| **Day 1–3** | 麵包板抓 I2C 數據 + 畫完 4-Zone PCB 送打板 | Repo 初始化 + Schema + 開始寫 Analyzers | 前端框架 + 三欄靜態版面 + Pitch 大綱 | **M1**：I2C Ground Truth 就緒、PCB 下單 |
| **Day 4–7** | 準備 Zone B/C/D 資料 + 匯出 `board_top.svg` 與座標 | 完成無 LLM 確定性管線（`pytest` 全綠）+ 給 Mock API | 串接 Mock API，完成 Layer 1→2→3 互動與報告卡 | **M2**：確定性後端全綠、前端原型可點 |
| **Day 8–11** | PCB 到貨焊接、四區上電與跳帽驗證 | 完成 Datasheet 輕量 RAG + LLM Client + Output Validator | 完成波形圖、代碼高亮、PCB 測點高亮、ChatGPT 對比頁 | **M3**：實體板可用、AI 引擎跑通 |
| **Day 12–16** | 正式 PCB 重抓波形 + 補 Zone B 數據 + 校對測點位置 | 正式 API 聯調 + *（P1）* 加 Zone B PinMap Solver | 接正式 API 聯調 + 離線 HTML 匯出 + 簡報視覺製作 | **M4（Day 16 Feature Freeze）**：端到端全通 |
| **Day 17–19** | 支援 5–10 人實板實測 + 備齊決賽硬體箱 | 加 Fallback Cache 離線兜底 + 邊界防呆測試 | 完成 CityU 同學實測統計 + 錄製 90 秒備用影片 | **M5**：斷網也能 Demo、實測數據出爐 |
| **Day 20–21** | 參與彩排，準備硬體與電路設計 Q&A | 參與彩排，準備防幻覺與架構技術 Q&A | Pitch Deck 定稿、講稿定稿、主持 3 次計時彩排 | **M6**：準備上台奪獎 |

---

## 7. Repo 目錄與 Git 協作規範

```text
AI_Debug_tool/
├── README.md
├── .gitignore                 # 必須忽略 .env, .venv/, __pycache__/, node_modules/
├── .env.example               # 只放變數名稱，絕不上傳真實 API Key
├── docs/                      # 本目錄：全隊指南與三人分工說明
├── demo_data/                 # Role 1 維護（真實樣本、CSV、Netlist、Board SVG）
├── backend/                   # Role 2 維護（FastAPI + Analyzers + Solver + RAG + AI）
└── frontend/                  # Role 3 維護（Web UI）
```

### 簡單 Git 規則（避免衝突）
- 三人各自主要改自己的資料夾（`demo_data/`、`backend/`、`frontend/`），天然減少 merge conflict。
- 開功能分支開發：`feat/hw-i2c-data`、`feat/ai-i2c-solver`、`feat/ui-workbench`，測過再合併回 `main`。
- **絕對禁止 commit `.env` 或幾百 MB 的超大示波器原始檔**。

---

## 8. 全隊共同紅線（Feature Freeze 前嚴禁觸碰）

1. ❌ **不做 Zone E（電源短路）**，也不在現場進行任何可能燒板的危險操作。
2. ❌ **不寫示波器 / 邏輯分析儀即時硬體驅動**（一律匯入標準 CSV）。
3. ❌ **不做通用原理圖圖片辨識（CV）**（用 `netlist.json` + 預設座標 SVG）。
4. ❌ **不在 Zone A 還沒 100% 跑通聯調前，分心寫 Zone C/D 的軟體或接複雜 Vector DB / Fine-tuning**。
5. ❌ **不在 Day 16 Feature Freeze 後大改核心架構或新增未測試功能**。
