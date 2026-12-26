# Role 2：AI 與後端工程管線負責人（AI Workflow & Backend Owner）

> **所屬專案**：CircuitSleuth（電路偵探）— AI+ Techathon 2027  
> **核心定位**：打造整套「確定性工程計算＋輕量 Datasheet RAG＋受約束 LLM＋輸出校驗」的 FastAPI 後端，證明我們不是 ChatGPT 套殼，而是能駕馭 AI 幻覺的工程管線。  
> **關鍵原則**：**零 LLM 先跑通確定性計算（`pytest` 全綠），再接 LLM 與校驗層；Day 4 先吐 Mock API 讓前端隊友並行開發。**  
> **總指南參考**：[TEAM_MASTER_GUIDE.md](./TEAM_MASTER_GUIDE.md)

---

## 1. 你負責的範圍（Ownership）

1. **FastAPI 後端架構（Modular Monolith）**：管理專案狀態、漸進式證據補料（Layer 1 → 2 → 3）與資料儲存（本地 SQLite / JSON）。
2. **確定性解析與工程求解層（Deterministic Pipeline）**：
   - `code_analyzer.py`（Regex / Tree-sitter 抽腳位、地址、頻率 + **單位防呆檢查**）
   - `circuit_analyzer.py`（解析 `netlist.json`，檢查上拉電阻、Pin 連接與拓撲）
   - `measurement_analyzer.py`（Pandas / NumPy 算 Rise Time + Threshold Crossing 解碼 I2C Address & ACK/NACK）
   - `i2c_solver.py`（公式 \(t_r \approx 0.8473 R_P C_B\)、I2C 100k/400k 規範違例判定、跨來源交叉比對）
   - `context_builder.py`（統一證據編號 `E01, E02...`、分離四種狀態、自動產出**證據缺口清單**）
3. **輕量 Knowledge Base（Datasheet RAG）**：用 PyMuPDF 解析官方 Datasheet，按頁建立關鍵字/型號索引，強制回傳 `source_tier` 與頁碼。
4. **受約束 LLM 推理與校驗層**：統一 `llm_client.py`、Markdown Prompt 模板（`diagnosis.md`）、JSON Schema 結構化輸出、`output_validator.py`（Pydantic + 語意一致性檢查）。
5. **現場防翻車兜底機制**：實作 Demo 預設載入接口與 Fallback Cache（斷網或 API 逾時自動平滑回傳預驗證結果）。

---

## 2. 建議後端目錄結構（`backend/`）

先求小而美，按以下精簡模組組織：

```text
backend/
├── main.py                      # FastAPI 入口、CORS 設定、路由掛載
├── requirements.txt
├── api/
│   ├── projects.py              # 建立專案、漸進補證據、觸發分析
│   └── demo.py                  # 一鍵載入預設 Demo 案例與 Fallback 開關
├── orchestrator/
│   └── pipeline.py              # 串起 Analyzers → Context → Solver + RAG → LLM → Validator
├── analyzers/
│   ├── code_analyzer.py         # 抽 I2C/GPIO 設定與行號 + 單位檢查（擋掉 1000 MHz 等異常）
│   ├── circuit_analyzer.py      # 解析 netlist.json（檢查上拉、Input-only pin 等）
│   └── measurement_analyzer.py  # 讀 CSV 算 Rise Time + 解碼 I2C 地址 & ACK/NACK
├── context/
│   ├── schemas.py               # 統一 Evidence / EngineeringContext / DiagnosisReport Pydantic 模型
│   └── builder.py               # 組裝 Context + 產生 missing_information（證據缺口）
├── engineering/
│   ├── i2c_solver.py            # 【P0 主線】I2C 時序與地址比對 Solver
│   ├── pinmap_solver.py         # 【P1 加分】Zone B Code vs Netlist + ESP32 Input-only 檢查
│   └── rules_ext.py             # 【P2 預留】Zone C CAN 120Ω / Zone D MOSFET Vgs 條件規則
├── knowledge/
│   ├── indexer.py               # PyMuPDF 抽取 PDF 文字並保留頁碼存成 index.json
│   └── retriever.py             # 依型號 + 關鍵字檢索，回傳帶頁碼與信任分級的段落
├── ai/
│   ├── llm_client.py            # 單一 LLM 封裝（API Key、Structured Output、Timeout、Retry、Fallback）
│   ├── reasoning.py             # 填寫 prompt 模板並呼叫 llm_client
│   ├── output_validator.py      # 驗證證據 ID 存在、單位合法、不得違反 Solver 事實
│   └── prompts/
│       └── diagnosis.md         # 嚴格工程診斷規則 Prompt（純指令，不當記憶）
└── tests/
    ├── test_i2c_pipeline.py     # 無 LLM 確定性單元測試（Layer 1/2/3 + 正常波形對照）
    └── test_validator.py        # 測試幻覺攔截（捏造 E99、違反 Solver 結論等）
```

---

## 3. 核心工程規則（不可妥協的技術底線）

1. **確定性計算永遠在 LLM 之前**：Rise Time、NACK 解碼、地址比對、單位檢查（如擋掉 `1000 MHz`）全部由 Python 完成，LLM **只負責綜合證據、生成追問與白話修復步驟**。
2. **拒絕虛假百分比信心值**：統一輸出 `evidence_strength: "High" | "Medium" | "Low"`，且每筆資料強制標註 `category: "confirmed_fact" | "derived_result" | "hypothesis" | "unknown"`。
3. **三層記憶嚴格分離**：
   - `ai/prompts/*.md` = 指令規則（靜態模板）
   - 本地 SQLite / JSON = Project Memory（單一除錯專案從 Layer 1→2→3 的狀態與版本）
   - `knowledge/index.json` = Knowledge Base（跨專案復用的官方 Datasheet 與頁碼）
4. **安全性**：絕不執行用戶上傳的 C/C++ 代碼；上傳檔視為不可信輸入；API Key 僅存在後端 `.env`。

---

## 4. 你交付給前端 UI 隊友的 API 契約

**Day 4 就先開出回傳 Mock JSON 的接口**，讓 Role 3 立刻能接上畫面開發，不用等你寫完真正邏輯。

### 4.1 必備 Endpoints

| Method & Path | 用途 | 輸入 |
| :--- | :--- | :--- |
| `GET /health` | 健康檢查 | 無 |
| `POST /api/projects` | **Layer 1 啟動**：建立專案並送入 Code + 現象描述 | `{"title", "symptom", "code_filename", "code_content", "board_type"}` |
| `POST /api/projects/{id}/evidence` | **Layer 2 / 3 補料**：提交追問回答、上傳 `netlist.json` 或 `waveform.csv` | `multipart/form-data` 或 JSON（`qa_answers`, `netlist_json`, `waveform_csv`） |
| `POST /api/projects/{id}/analyze` | 依目前已有證據重算並產出最新診斷報告 | 無（讀取該專案已累積的所有證據） |
| `GET /api/projects/{id}/waveform` | 回傳降採樣後的波形點＋故障高亮區間（供前端畫圖） | Query: `?max_points=1000` |
| `GET /api/demo/presets` | 列出並一鍵載入預置 Demo 案例（含 Layer 1/2/3 快捷切換） | 無 |

### 4.2 `POST /api/projects/{id}/analyze` 統一回傳 JSON 結構

```json
{
  "project_id": "proj_001",
  "current_layer": 3,
  "evidence_strength": "High",
  "evidence_items": [
    {
      "id": "E01",
      "category": "confirmed_fact",
      "source_type": "code",
      "location": "main.cpp:L28",
      "summary": "Configured I2C target address is 0x77",
      "highlight_target": {"type": "code_line", "line": 28}
    },
    {
      "id": "E02",
      "category": "derived_result",
      "source_type": "waveform",
      "location": "waveform_fault.csv (t=12.4us..13.85us)",
      "summary": "Measured SDA rise time is 1450 ns (> 1000 ns Standard Mode limit); 9th bit NACK detected for 0x77",
      "highlight_target": {"type": "pcb_hotspot", "id": "TP1"}
    },
    {
      "id": "E03",
      "category": "confirmed_fact",
      "source_type": "datasheet",
      "location": "BME280_datasheet.pdf p.32",
      "source_tier": "official_datasheet",
      "summary": "Default I2C address when SDO=GND is 0x76"
    }
  ],
  "deterministic_findings": [
    {"rule": "i2c_rise_time_check", "status": "FAIL", "measured": "1450 ns", "limit": "1000 ns", "evidence_ids": ["E02"]},
    {"rule": "i2c_address_check", "status": "MISMATCH", "configured": "0x77", "expected": "0x76", "evidence_ids": ["E01", "E03"]}
  ],
  "diagnosis_summary": "確認雙重故障：韌體設定的 I2C 地址錯誤導致 NACK，同時 SDA 上拉過大造成上升沿超出 I2C 規範。",
  "what_if_causal_chain": [
    {"cause": "上拉電阻為 47kΩ（缺少 4.7kΩ 上拉）", "effect": "實測 SDA 上升時間達 1450 ns", "consequence": "違反 I2C 100kHz ≤ 1000 ns 時序規範"},
    {"cause": "main.cpp 第 28 行地址設為 0x77", "effect": "波形第 9 個時鐘週期出現 NACK", "consequence": "感測器無回應、讀值失敗"}
  ],
  "recommended_actions": [
    {"priority": 1, "domain": "software", "action": "將 main.cpp 第 28 行 I2C 地址由 0x77 改為 0x76", "evidence_ids": ["E01", "E03"], "target": "main.cpp:L28"},
    {"priority": 2, "domain": "hardware", "action": "將板子 Zone A 跳帽 J_PU 切換至 4.7kΩ 上拉，並重新量測 TP1 (SDA)", "evidence_ids": ["E02"], "target_hotspot": "J_PU"}
  ],
  "missing_information": [],
  "follow_up_questions": [],
  "warnings": []
}
```
> **注意**：在 **Layer 1（只給 Code）** 時，`evidence_strength` 必須為 `"Low"`，`missing_information` 與 `follow_up_questions` 必須有具體可執行的追問（例如「請確認 SDA/SCL 是否接上拉電阻」與「請上傳 TP1/TP2 示波器 CSV」），絕不可偽造高可信度結論。

---

## 5. 你的 21 天執行清單與驗收門檻

| 天數 | 你的具體任務 | 交付物 | 驗收門檻（DoD） |
| :--- | :--- | :--- | :--- |
| **Day 1–3** | ① 完成 Repo 初始化（`backend/`、`.venv`、FastAPI `/health`）。<br>② 定義 `schemas.py`，先用合成 CSV 開始寫 `code_analyzer` 與 `measurement_analyzer`（不用等 Role 1 進完 Lab）。 | 可啟動的 FastAPI 骨架 + 核心 Schema | `http://127.0.0.1:8000/docs` 正常開啟 |
| **Day 4–5** | ① 接入 Role 1 的真實 `demo_data/i2c_case/`。<br>② 完成 `measurement_analyzer`（Rise Time + I2C 解碼）、`circuit_analyzer`、`i2c_solver`、`context_builder`。<br>③ **先開 Mock API 給 Role 3 對接前端**。 | 完整確定性管線 + Mock API 給 Role 3 | Role 3 可開始寫前端；不叫 LLM 就能解析真實 CSV |
| **Day 6–7** | 寫齊 `pytest` 測試（Layer 1 / Layer 2 / Layer 3 / 正常波形 / 單位防呆如 `1000 MHz`），驗證輸出與 `ground_truth.json` 100% 一致。 | `tests/test_i2c_pipeline.py` | **零 LLM 下 `pytest` 全綠** |
| **Day 8–10** | ① 用 PyMuPDF 建 3–5 份官方 Datasheet 帶頁碼索引與關鍵字檢索。<br>② 寫統一 `llm_client.py`、`diagnosis.md` 與 `output_validator.py`。 | 輕量 RAG + 受約束 LLM 推理引擎 | 捏造不存在證據 ID 或違反 Solver 結論時，Validator 能成功攔截 |
| **Day 11–12** | 串接正式 API（拿掉 Mock），在 `/docs` 實測完整 `Layer 1 → 2 → 3` 流程，連跑 5 次檢查穩定度。 | 端到端正式後端 API | 連跑 5 次結論穩定、Layer 1 必追問、Layer 3 必給行號與頁碼 |
| **Day 13–15** | ① 協助 Role 3 完成前後端聯調（含波形降採樣接口與 `target_hotspot` 對應）。<br>② *（P1 加分項）* 主線穩後，加上 **Zone B（Pin Mapping / GPIO34 Input-only）** 的 `pinmap_solver.py`；有餘裕再加 Zone C/D 規則。 | 聯調通過的完整後端（主線 I2C + P1 Zone B） | 前端走完 Layer 1→2→3 零 500 錯誤 |
| **Day 16–18** | ① 加入 **Fallback Cache 模式**（斷網/逾時 8 秒自動降級）與 `/api/demo/presets`。<br>② 壓測並修正邊界錯誤（亂傳空檔、壞 CSV 都要回友善錯誤）。 | 防翻車加固版後端 | 拔網路線仍可穩定走完 Demo 演示 |
| **Day 19–21** | 協助 Role 3 整理架構圖與技術 Q&A 答案（防幻覺機制、Validator 邏輯），參與全流程彩排並負責決賽技術深水區答辯。 | 技術架構說明素材 + Q&A 技術答覆 | 彩排零當機，能用 30 秒講清「為何不是套殼」 |
