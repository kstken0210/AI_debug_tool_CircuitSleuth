import React, { useCallback, useState } from 'react'
import { WorkbenchSidebar, ToolId } from './components/WorkbenchSidebar'
import { CopilotPanel, ChatMessage } from './components/CopilotPanel'
import { DiagnosisTool } from './components/tools/DiagnosisTool'
import { CodeTool } from './components/tools/CodeTool'
import { HardwareFilesTool } from './components/tools/HardwareFilesTool'
import { WaveformTool } from './components/tools/WaveformTool'
import { CalculatorTool } from './components/tools/CalculatorTool'
import { ChecklistTool, IterationEntry } from './components/tools/ChecklistTool'
import {
  DEMO_PRESET_CASES,
  buildDomainReport,
  parseUniversalCsv,
} from './data/demoCases'
import { getInitialMockFlag, runDiagnosisPipeline } from './services/apiClient'
import {
  DemoPresetCase,
  DiagnosisReport,
  FirmwareFile,
  HardwareFileItem,
  ManualMeasurement,
  UniversalWaveform,
} from './types/diagnosis'
import { exportOfflineHtmlReport } from './utils/exportHtmlReport'

const TOOL_META: Record<ToolId, { title: string; subtitle: string }> = {
  diagnosis: {
    title: '診斷報告總覽',
    subtitle: '整合程式碼、硬體設計檔、實測波形與官方 Datasheet 的結構化結論',
  },
  code: {
    title: '代碼專案瀏覽',
    subtitle: 'VS Code 風格多檔案檢視與編輯，上方參數隨目前問題動態提取',
  },
  hardware: {
    title: '硬體與 EDA 檔案',
    subtitle: '獨立管理 KiCad 原理圖 (.kicad_sch)、PCB (.kicad_pcb)、Netlist 與元件 Datasheet',
  },
  waveform: {
    title: '通用波形與量測',
    subtitle: '通用多通道波形分析（I2C / CAN / MOSFET / 一般訊號）＋ 手動萬用表紀錄',
  },
  calculator: {
    title: '工程計算器',
    subtitle: '參考 KiCad 與 Saturn PCB 的 10 款常用電子與佈線計算工具',
  },
  checklist: {
    title: '除錯 Checklist 與迭代紀錄',
    subtitle: '依當前問題動態生成的排查清單、建議測點與歷史紀錄',
  },
}

function nowTime(): string {
  return new Date().toLocaleTimeString('zh-HK', {
    hour: '2-digit',
    minute: '2-digit',
  })
}

function makeWelcomeMessage(c: DemoPresetCase, layer: 1 | 2 | 3): ChatMessage {
  return {
    id: `m_${Date.now()}`,
    role: 'assistant',
    content:
      layer === 3
        ? `已載入「${c.label}」完整範例（${c.board_label}）。系統已根據 ${c.domain.toUpperCase()} 問題自動切換波形指標、程式碼參數與對應計算器。`
        : `已載入「${c.label}」程式碼（${c.firmware_files.length} 個韌體檔）。目前尚缺硬體與波形證據，你可以點下方卡片快速補齊，或在左側自由探索工具箱。`,
    timestamp: nowTime(),
    links: [
      { label: '診斷報告', tool: 'diagnosis' },
      { label: '波形與量測', tool: 'waveform' },
      { label: '相關計算器', tool: 'calculator', calcId: c.recommended_calculator },
    ],
  }
}

export function App() {
  const initialCase = DEMO_PRESET_CASES[0]

  const [useMock, setUseMock] = useState<boolean>(getInitialMockFlag)
  const [leftCollapsed, setLeftCollapsed] = useState(false)
  const [rightCollapsed, setRightCollapsed] = useState(false)
  const [activeTool, setActiveTool] = useState<ToolId>('diagnosis')
  const [requestedCalcId, setRequestedCalcId] = useState<string | null>(null)

  const [activeCase, setActiveCase] = useState<DemoPresetCase>(initialCase)
  const [symptom, setSymptom] = useState<string>(initialCase.symptom)
  const [firmwareFiles, setFirmwareFiles] = useState<FirmwareFile[]>(
    initialCase.firmware_files
  )
  const [activeCodePath, setActiveCodePath] = useState<string>(
    initialCase.firmware_files[0]?.path || ''
  )
  const [hardwareFiles, setHardwareFiles] = useState<HardwareFileItem[]>(
    initialCase.hardware_files
  )
  const [manualMeasurements, setManualMeasurements] = useState<
    ManualMeasurement[]
  >(initialCase.manual_measurements)
  const [qaAnswers, setQaAnswers] = useState<Record<string, string>>({})
  const [waveform, setWaveform] = useState<UniversalWaveform | null>(
    initialCase.waveform_fault
  )

  const [isAnalyzing, setIsAnalyzing] = useState(false)
  const [report, setReport] = useState<DiagnosisReport>(() =>
    buildDomainReport({
      domain: initialCase.domain,
      layer: 3,
      firmwareFiles: initialCase.firmware_files,
      qaAnswers: {},
      waveform: initialCase.waveform_fault,
    })
  )

  const [messages, setMessages] = useState<ChatMessage[]>(() => [
    makeWelcomeMessage(initialCase, 3),
  ])
  const [iterations, setIterations] = useState<IterationEntry[]>([
    {
      round: 1,
      title: `載入 ${initialCase.label} 完整案例`,
      layer: 3,
      strength: 'High Evidence',
      note: '已完成程式碼、硬體檔與波形四方交叉驗證。',
      time: nowTime(),
    },
  ])

  const appendIteration = (
    title: string,
    layer: 1 | 2 | 3,
    strength: string,
    note: string
  ) => {
    setIterations((prev) => [
      ...prev,
      { round: prev.length + 1, title, layer, strength, note, time: nowTime() },
    ])
  }

  const executeAnalyze = useCallback(
    async (opts: {
      domain?: DemoPresetCase['domain']
      layer: 1 | 2 | 3
      fw?: FirmwareFile[]
      hw?: HardwareFileItem[]
      mm?: ManualMeasurement[]
      qa?: Record<string, string>
      wf?: UniversalWaveform | null
      mockFlag?: boolean
    }) => {
      setIsAnalyzing(true)
      try {
        const nextReport = await runDiagnosisPipeline({
          domain: opts.domain ?? activeCase.domain,
          layer: opts.layer,
          symptom,
          firmwareFiles: opts.fw ?? firmwareFiles,
          hardwareFiles: opts.hw ?? hardwareFiles,
          manualMeasurements: opts.mm ?? manualMeasurements,
          qaAnswers: opts.qa ?? qaAnswers,
          waveform: opts.wf !== undefined ? opts.wf : waveform,
          useMock: opts.mockFlag !== undefined ? opts.mockFlag : useMock,
        })
        setReport(nextReport)
        return nextReport
      } finally {
        setIsAnalyzing(false)
      }
    },
    [
      activeCase.domain,
      symptom,
      firmwareFiles,
      hardwareFiles,
      manualMeasurements,
      qaAnswers,
      waveform,
      useMock,
    ]
  )

  const handleSelectSampleCase = async (caseId: string) => {
    const next =
      DEMO_PRESET_CASES.find((c) => c.id === caseId) || DEMO_PRESET_CASES[0]
    setActiveCase(next)
    setSymptom(next.symptom)
    setFirmwareFiles(next.firmware_files)
    setActiveCodePath(next.firmware_files[0]?.path || '')
    setHardwareFiles(next.hardware_files)
    setManualMeasurements(next.manual_measurements)
    setQaAnswers({})
    setWaveform(next.waveform_fault)

    const res = await executeAnalyze({
      domain: next.domain,
      layer: 3,
      fw: next.firmware_files,
      hw: next.hardware_files,
      mm: next.manual_measurements,
      qa: {},
      wf: next.waveform_fault,
    })
    setMessages([makeWelcomeMessage(next, 3)])
    setIterations([
      {
        round: 1,
        title: `切換範例：${next.label}`,
        layer: 3,
        strength: `${res.evidence_strength} Evidence`,
        note: `工作台已依 ${next.domain.toUpperCase()} 問題動態切換波形指標、程式碼參數與推薦計算器。`,
        time: nowTime(),
      },
    ])
  }

  const handleResetSession = async () => {
    setQaAnswers({})
    setWaveform(null)
    const res = await executeAnalyze({
      domain: activeCase.domain,
      layer: 1,
      qa: {},
      wf: null,
    })
    setMessages([makeWelcomeMessage(activeCase, 1)])
    setIterations([
      {
        round: 1,
        title: '重設為 Layer 1 冷啟動',
        layer: 1,
        strength: `${res.evidence_strength} Evidence`,
        note: '僅保留程式碼，等待補充硬體與波形證據。',
        time: nowTime(),
      },
    ])
    setActiveTool('diagnosis')
  }

  const handleNavigateTool = (
    tool: ToolId,
    opts?: { codeFile?: string; codeLine?: number; calcId?: string }
  ) => {
    if (opts?.codeFile) setActiveCodePath(opts.codeFile)
    if (opts?.codeLine && opts?.codeFile) {
      setFirmwareFiles((prev) =>
        prev.map((f) =>
          f.path === opts.codeFile ? { ...f, flagged_line: opts.codeLine } : f
        )
      )
    }
    if (opts?.calcId) setRequestedCalcId(opts.calcId)
    setActiveTool(tool)
  }

  const handleQuickAnswer = async (answer: string, targetLayer: 2 | 3) => {
    const nextQa = { ...qaAnswers, q_sdo_pullup: answer }
    setQaAnswers(nextQa)
    setMessages((prev) => [
      ...prev,
      { id: `u_${Date.now()}`, role: 'user', content: answer, timestamp: nowTime() },
    ])

    const nextWf = targetLayer === 3 ? activeCase.waveform_fault : waveform
    if (targetLayer === 3) {
      setWaveform(nextWf)
      setActiveTool('waveform')
    }
    const res = await executeAnalyze({
      layer: targetLayer,
      qa: nextQa,
      wf: nextWf,
    })
    appendIteration(
      targetLayer === 2 ? '補充硬體接線線索' : '載入示波器實測波形',
      targetLayer,
      `${res.evidence_strength} Evidence`,
      answer
    )
    setMessages((prev) => [
      ...prev,
      {
        id: `a_${Date.now() + 1}`,
        role: 'assistant',
        content: res.diagnosis_summary,
        timestamp: nowTime(),
        links: [
          { label: '查看診斷報告', tool: 'diagnosis' },
          { label: '波形分析', tool: 'waveform' },
        ],
      },
    ])
  }

  const handleUploadCsv = async (name: string, content: string) => {
    const parsed = parseUniversalCsv(content, name)
    setWaveform(parsed)
    setActiveTool('waveform')
    const res = await executeAnalyze({
      domain: parsed.domain === 'generic' ? activeCase.domain : parsed.domain,
      layer: 3,
      wf: parsed,
    })
    appendIteration(
      `上傳波形 ${name}`,
      3,
      `${res.evidence_strength} Evidence`,
      `自動偵測：${parsed.protocol_label}（${parsed.channels.length} 通道）`
    )
  }

  const handleLoadPresetWaveform = async (kind: 'fault' | 'ok') => {
    const wf = kind === 'fault' ? activeCase.waveform_fault : activeCase.waveform_ok
    setWaveform(wf)
    const res = await executeAnalyze({ layer: 3, wf })
    appendIteration(
      kind === 'fault' ? `載入故障波形 (${wf.filename})` : `載入正常對照 (${wf.filename})`,
      3,
      `${res.evidence_strength} Evidence`,
      wf.protocol_label
    )
  }

  const meta = TOOL_META[activeTool]

  return (
    <div className="flex min-h-screen flex-col bg-white text-[#111827] lg:h-screen lg:flex-row lg:overflow-hidden">
      {/* Left Pane: Soft Grayscale Toolbox + Toggleable Demo Switcher */}
      <WorkbenchSidebar
        collapsed={leftCollapsed}
        activeTool={activeTool}
        activeCaseId={activeCase.id}
        presetCases={DEMO_PRESET_CASES}
        firmwareCount={firmwareFiles.length}
        hardwareCount={hardwareFiles.length}
        waveformLoaded={Boolean(waveform)}
        useMock={useMock}
        onToggleCollapse={() => setLeftCollapsed((v) => !v)}
        onSelectTool={setActiveTool}
        onSelectSampleCase={(id) => void handleSelectSampleCase(id)}
        onResetSession={() => void handleResetSession()}
        onExportHtml={() =>
          exportOfflineHtmlReport(report, firmwareFiles, waveform)
        }
        onToggleMock={() => {
          const next = !useMock
          setUseMock(next)
          void executeAnalyze({ layer: report.current_layer, mockFlag: next })
        }}
      />

      {/* Center Pane: Single-Focus White Canvas */}
      <main className="flex min-w-0 flex-1 flex-col bg-white lg:h-screen lg:overflow-hidden">
        <header className="flex shrink-0 items-center justify-between border-b border-[#EAECEF] px-6 py-4 sm:px-9">
          <div>
            <h1 className="text-lg font-bold tracking-tight text-[#111827]">
              {meta.title}
            </h1>
            <p className="mt-0.5 text-xs text-[#6B7280]">{meta.subtitle}</p>
          </div>
          <span className="hidden rounded-md bg-[#F3F4F6] px-2.5 py-1 font-mono text-[11px] font-medium text-[#4B5563] sm:inline-block">
            {activeCase.board_label}
          </span>
        </header>

        <div className="flex-1 overflow-y-auto px-6 py-7 sm:px-9 sm:py-8">
          <div className="mx-auto max-w-[880px] pb-8">
            {activeTool === 'diagnosis' && (
              <DiagnosisTool
                report={report}
                onNavigateTool={handleNavigateTool}
              />
            )}

            {activeTool === 'code' && (
              <CodeTool
                symptom={symptom}
                files={firmwareFiles}
                activeFilePath={activeCodePath}
                extractedParams={report.extracted_code_params}
                warnings={report.warnings}
                isAnalyzing={isAnalyzing}
                onSelectFile={setActiveCodePath}
                onSymptomChange={setSymptom}
                onUploadFirmwareFiles={(incoming) => {
                  const merged = [
                    ...firmwareFiles.filter(
                      (old) => !incoming.some((n) => n.path === old.path)
                    ),
                    ...incoming,
                  ]
                  setFirmwareFiles(merged)
                  setActiveCodePath(incoming[0].path)
                  void executeAnalyze({ layer: report.current_layer, fw: merged })
                }}
                onUpdateFileContent={(path, content) => {
                  setFirmwareFiles((prev) =>
                    prev.map((f) => (f.path === path ? { ...f, content } : f))
                  )
                }}
                onReanalyze={() =>
                  void executeAnalyze({ layer: report.current_layer })
                }
              />
            )}

            {activeTool === 'hardware' && (
              <HardwareFilesTool
                files={hardwareFiles}
                onUploadHardwareFile={(item) => {
                  const next = [item, ...hardwareFiles]
                  setHardwareFiles(next)
                  void executeAnalyze({
                    layer: Math.max(2, report.current_layer) as 1 | 2 | 3,
                    hw: next,
                  })
                }}
                onRemoveHardwareFile={(id) =>
                  setHardwareFiles((prev) => prev.filter((f) => f.id !== id))
                }
              />
            )}

            {activeTool === 'waveform' && (
              <WaveformTool
                waveform={waveform}
                manualMeasurements={manualMeasurements}
                onUploadCsv={(name, content) => void handleUploadCsv(name, content)}
                onLoadPresetWaveform={(k) => void handleLoadPresetWaveform(k)}
                onAddManualMeasurement={(item) => {
                  const next = [
                    ...manualMeasurements,
                    { ...item, id: `mm_${Date.now()}` },
                  ]
                  setManualMeasurements(next)
                }}
                onRemoveManualMeasurement={(id) =>
                  setManualMeasurements((prev) => prev.filter((m) => m.id !== id))
                }
              />
            )}

            {activeTool === 'calculator' && (
              <CalculatorTool
                recommendedCalcId={report.recommended_calculator}
                requestedCalcId={requestedCalcId}
                onClearRequested={() => setRequestedCalcId(null)}
              />
            )}

            {activeTool === 'checklist' && (
              <ChecklistTool
                sopItems={activeCase.sop_items}
                probePins={activeCase.probe_pins}
                iterations={iterations}
                onExportHtml={() =>
                  exportOfflineHtmlReport(report, firmwareFiles, waveform)
                }
              />
            )}
          </div>
        </div>
      </main>

      {/* Right Pane: AI Detective Copilot Shell */}
      <CopilotPanel
        collapsed={rightCollapsed}
        report={report}
        messages={messages}
        onToggleCollapse={() => setRightCollapsed((v) => !v)}
        onSendMessage={(text) =>
          setMessages((prev) => [
            ...prev,
            { id: `u_${Date.now()}`, role: 'user', content: text, timestamp: nowTime() },
            {
              id: `a_${Date.now() + 1}`,
              role: 'assistant',
              content:
                '（對話外殼預留）接上 Role 2 FastAPI LLM 後端後，系統會結合專案程式碼、KiCad/Netlist、量測數據與 Datasheet 即時回覆並聯動中間工具。',
              timestamp: nowTime(),
              links: [
                { label: '開啟相關計算器', tool: 'calculator', calcId: report.recommended_calculator },
              ],
            },
          ])
        }
        onQuickAnswer={(ans, lv) => void handleQuickAnswer(ans, lv)}
        onAttachFile={(kind, name, content, size) => {
          if (kind === 'csv') {
            void handleUploadCsv(name, content)
          } else if (kind === 'hardware') {
            const item: HardwareFileItem = {
              id: `hw_${Date.now()}`,
              name,
              kind: name.endsWith('.kicad_sch')
                ? 'kicad_sch'
                : name.endsWith('.kicad_pcb')
                  ? 'kicad_pcb'
                  : name.endsWith('.pdf')
                    ? 'datasheet'
                    : 'netlist',
              size_label: `${(size / 1024).toFixed(1)} KB`,
              parse_status: name.endsWith('.json') ? 'parsed' : 'archived',
              trust_tier: name.endsWith('.pdf') ? 'user_upload' : 'project_eda',
              summary: '透過右側副駕附加至硬體與 EDA 檔案區。',
              raw_content: content.slice(0, 8000),
            }
            setHardwareFiles((prev) => [item, ...prev])
            setActiveTool('hardware')
          } else {
            const newFile: FirmwareFile = {
              path: `src/${name}`,
              content,
              language: name.endsWith('.h') ? 'h' : 'cpp',
            }
            setFirmwareFiles((prev) => [...prev, newFile])
            setActiveCodePath(newFile.path)
            setActiveTool('code')
          }
        }}
        onNavigateLink={handleNavigateTool}
      />
    </div>
  )
}

export default App
