# Role 3：前端 UI 與主講簡報負責人（UI & Main Pitch Owner）

> **所屬專案**：CircuitSleuth（電路偵探）— AI+ Techathon 2027  
> **核心定位**：把硬體實板與後端工程實力轉化成「評審 10 秒看懂、一眼驚豔」的偵探工作台 UI，並主導整場比賽的敘事節奏、用戶實測與決賽 Pitch。  
> **關鍵原則**：**UI 要讓「從殘缺 Code 收斂到鐵證」肉眼可見；Pitch 要把技術故事講成「我們駕馭了 AI 的不可靠性」。**  
> **總指南參考**：[TEAM_MASTER_GUIDE.md](./TEAM_MASTER_GUIDE.md)

---

## 1. 你負責的範圍（Ownership）

1. **前端 Web App（偵探工作台 UI）**：
   - 漸進式三層互動流程（`Layer 1: Code` → `Layer 2: 追問/接線` → `Layer 3: 波形 CSV`）
   - 多模態證據視覺化（互動示波器波形圖 + 代碼行號高亮 + **PCB 測點高亮點讀圖**）
   - 結構化診斷報告卡片（Deterministic Facts vs AI 建議分離、`Evidence Strength`、What-if 因果卡片、Datasheet 頁碼標籤）
   - **一鍵匯出離線 HTML 除錯報告**（打包當次波形圖、代碼修改與頁碼引用成單一 `.html` 檔）
   - **「ChatGPT vs CircuitSleuth」一鍵對比頁**（比賽核心殺手鐧畫面）
   - 角落隱藏/快捷「一鍵載入 Demo 預設案例」按鈕（現場零手忙腳亂）
2. **用戶驗證實測（User Study）**：協調找 5–10 位 CityU EE 同學做對照實驗（ChatGPT 組 vs CircuitSleuth 組），整理成簡報數據圖表與真實回饋引述。
3. **主講 Pitch Deck、講稿、備用影片與 Q&A 防禦**：對齊 Techathon 四項 25% 評分標準，統籌 5–8 分鐘現場演示節奏與 90 秒備用錄屏。

---

## 2. 前端 UI 設計藍圖（三欄式偵探工作台）

建議技術棧：**Next.js + Tailwind CSS + Recharts/Plotly**（視覺質感最好、對比賽極加分；若時間非常緊迫才退守 Streamlit）。

```text
+-----------------------------------------------------------------------------------+
| Header: CircuitSleuth | 進度條: [1. Code Clues] -> [2. Circuit] -> [3. Waveform] |
| 右上角按鈕: [一鍵對比 ChatGPT]  [匯出離線 HTML 報告]  [⚡ Demo 快捷載入]           |
+------------------------+-------------------------------+--------------------------+
| 【左欄：偵探對話與補料】| 【中欄：多模態證據檢視器】     | 【右欄：結構化診斷報告】  |
|                        |                               |                          |
| • Layer 1 貼上 Code    | [Tab 1: 實測波形圖]            | 證據強度: [High Evidence]|
| • 偵探追問卡片：       |  SDA/SCL 曲線 + 紅框標註       |                          |
|   "請確認 J_PU 上拉"   |  Rise Time 超標 & NACK 位置    | 1. 確定性事實 (Solver)   |
|   [一鍵回覆 / 傳 Net]  |                               |  • Rise Time: 1450ns FAIL|
| • 上傳 waveform.csv    | [Tab 2: 代碼行號高亮]          |  • Addr: 0x77 vs 0x76    |
|                        |  main.cpp 第 28 行紅底高亮     |                          |
| 狀態徽章：             |                               | 2. What-if 因果對照卡    |
| 每次補料即時刷新右側   | [Tab 3: PCB 測點高亮圖]        |  缺 4.7k -> 慢沿 -> 違例 |
|                        |  Role 1 的 4-Zone 板子頂層圖   |                          |
|                        |  自動閃爍高亮 TP1 / J_PU       | 3. 修復動作清單 (優先序) |
|                        |  點元件顯示網路與作用          |  ① 改代碼 L28 (點跳轉)   |
|                        |                               |  ② 切跳帽 J_PU (點高亮)  |
+------------------------+-------------------------------+--------------------------+
```

### 三個讓評審印象最深的 UX 細節
1. **證據聯動（Cross-highlighting）**：點右側診斷裡的 `E01 main.cpp:L28` 自動切到代碼第 28 行；點 `J_PU` 或 `TP1` 自動切到 PCB 頂層圖並高亮對應元件框。
2. **「ChatGPT vs CircuitSleuth」對比頁**：左半邊貼 Role 1 提供的 `chatgpt_baseline.png`（泛泛的 8 點排查清單），右半邊顯示 CircuitSleuth 精準到行號、實測奈秒數、Datasheet 頁碼的診斷卡片——**不需要多解釋，視覺對比一秒勝出**。
3. **離線 HTML 報告匯出**：點按鈕生成一份自包含 `.html` 檔並下載，證明「項目級歸檔、可復現調試記錄」，不是聊完就散的對話紀錄。

---

## 3. Pitch Deck 結構（10–12 頁，5–8 分鐘 6 幕劇）

每頁精準對應 HK Techathon+ 2027 四大評分維度（各 25%）：

| 幕次 | 頁數 | 核心內容 | 對應評分項 |
| :--- | :--- | :--- | :--- |
| **第 1 幕：痛點與鉤子** | P1–P2 | 用真實 ROV / Drone 燒板與通宵除錯切入：硬體錯不可逆、初學者只會貼 Code 問 AI，拿到泛泛清單依然不知測哪裡。 | Problem & Impact |
| **第 2 幕：核心洞察** | P3 | **「百科全書（普通 AI） vs 電路偵探（CircuitSleuth）」**：從唯一會給的 Code 冷啟動，主動找證據缺口並收斂。 | Innovativeness (25%) |
| **第 3 幕：Live Demo + 對比頁** | P4–P6 | **拿出實體 4-Zone PCB 秀給評審看** → 現場操作 `Layer 1 → 2 → 3`（2.5 分鐘）→ 秀出測點高亮與 HTML 報告 → 切到 **ChatGPT 對比頁**一擊必殺。 | Innovativeness + Team |
| **第 4 幕：防幻覺技術架構** | P7–P8 | 放系統架構圖：強調 **Deterministic Python 計算在 LLM 之前 + 官方 Datasheet 來源分級 + Pydantic 輸出校驗**，我們不是套殼，是「駕馭 AI 的不可靠性」。 | Technology Content (25%) |
| **第 5 幕：實測驗證與商業模式** | P9–P10 | ① 放 5–10 位 CityU EE 同學對照實驗圖表（定位時間縮短、回饋金句）；<br>② 商業路徑：高校 EE/STEM 實驗室 B2B 授權＋VS Code / PlatformIO Freemium 插件；<br>③ 社會影響：降低入門挫敗與燒板電子廢物（E-waste）。 | Commercial (25%) + Social Impact (25%) |
| **第 6 幕：團隊背書與路線圖** | P11–P12 | ① 團隊硬體實戰背書（ROV 全球第 7 EE Lead、Drone 全套 PCB、IEEE IDex 2668、現場這塊自研 4-Zone PCB）；<br>② Phase 2 路線圖（已預留於板子的 CAN / MOSFET / Drone 跨文件 + EDA 生態串接）。 | Team Capability (25%) |

---

## 4. 評審高頻 Q&A 應答速查表

| 評審提問 | 標準應答角度 |
| :--- | :--- |
| **「這跟把資料直接貼給 ChatGPT 有什麼差別？」** | 通用 AI 不會做示波器 CSV 類比 Rise Time 計算、I2C 位元解碼、單位防呆與主動缺口追問；更關鍵的是初學者根本不知道該給什麼證據。我們的壁壘是**工程分析與證據對齊管道**，不是聊天模型本身。 |
| **「AI 幻覺害學生接錯線燒板怎麼辦？」** | 我們把所有數值計算與規則檢查放在 LLM 之前由 Python 確定性完成；所有規格引用綁定官方 Datasheet 頁碼並經 Validator 校驗；資料不足時拒絕猜測並強制要求量測確認。 |
| **「跟 TI CCStudio / SLogic / 見微 EDA 等競品有什麼不同？」** | 儀器 AI 讓已經會除錯的老手調得更快；見微等 EDA 工具是在**打板前**做靜態審圖，看不懂韌體也不懂實測波形。我們切的是**通電後跑不起來的初學者**，做動態的「Code + 波形 + 拓撲 + Datasheet」四方交叉驗證。 |
| **「現在只展示 I2C，擴展性夠嗎？」** | 架構本身是模組化的（Modular Monolith），只要新增對應 Solver 與規則即可擴展。這塊自研實體板已經同步做好 Pin Mapping、CAN 120Ω 與 MOSFET 驅動四個故障區，證明架構可平滑擴充。 |

---

## 5. 你與隊友的依賴對接

- **向 Role 2 拿**：Day 4 拿到 Mock API 與固定 JSON 格式（直接對接前端開發）；Day 12 切換成正式後端 API。
- **向 Role 1 拿**：Day 3 拿到 `chatgpt_baseline.png`；Day 6–7 拿到 `board_top.svg` 與 `board_hotspots.json`（做測點高亮）；Day 10 拿到實體 PCB 與 Lab 照片放進簡報。

---

## 6. 你的 21 天執行清單與驗收門檻

| 天數 | 你的具體任務 | 交付物 | 驗收門檻（DoD） |
| :--- | :--- | :--- | :--- |
| **Day 1–3** | ① 初始化前端專案（`frontend/`），畫出三欄式偵探工作台靜態介面原型。<br>② 擬定 Pitch Deck 12 頁文字大綱並與隊友對齊。 | 前端靜態版面 + Pitch 大綱 | 三人對 UI 流程與簡報故事線達成共識 |
| **Day 4–7** | 串接 Role 2 的 **Mock API**：完成左欄漸進追問互動（Layer 1→2→3）與右欄結構化報告卡片渲染。 | 可互動的前端原型（Mock 數據驅動） | 點擊能走完三層狀態切換，畫面顯示證據強度與修復動作 |
| **Day 8–11** | ① 實作中欄 3 大視覺化：互動波形圖（標註 Rise Time/NACK）、代碼行號高亮、接上 Role 1 的 `board_top.svg` 做**測點高亮點讀圖**。<br>② 完成「ChatGPT vs CircuitSleuth」對比頁。 | 完整多模態視覺化頁面 + 對比頁 | 點報告證據標籤能精準聯動高亮代碼行與 PCB 測點 |
| **Day 12–15** | ① 切換成 Role 2 正式 API 全面聯調。<br>② 實作**一鍵匯出離線 HTML 除錯報告**與「Demo 快捷載入」按鈕。<br>③ 開始製作正式 Pitch Deck 視覺簡報。 | 前後端完整聯通 Web App + 簡報初稿 | 零報錯走完真實 I2C 數據全流程並成功下載 HTML 報告 |
| **Day 16–18** | ① 與 Role 1 一起找 **5–10 位 CityU EE 同學**做對照實測並整理數據圖表。<br>② 錄製 **90 秒 1080p 備用操作影片**。 | 實測數據圖表 + 90 秒備用影片 | 拿到至少 5 份有效對照數據；備用影片清晰流暢 |
| **Day 19–21** | ① 完成 Pitch Deck 定稿與 5–8 分鐘講稿。<br>② 帶領全隊進行至少 **3 次計時彩排**（含拔網路線測試 Fallback 模式與 Q&A 互烤）。 | 定稿 Pitch Deck + 講稿 + Q&A 卡 | 全程不超時、Live Demo 與實體板配合流暢無卡頓 |
