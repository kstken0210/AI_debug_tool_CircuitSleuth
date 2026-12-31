import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { CheckCircle2 } from 'lucide-react'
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
  applyDemoFixToFirmware,
  buildCalculatorSeed,
  buildDomainReport,
  createBlankProjectTemplate,
  parseUniversalCsv,
} from './data/demoCases'
import {
  checkBackendHealth,
  getInitialMockFlag,
  runDiagnosisPipeline,
} from './services/apiClient'
import {
  BackendHealthStatus,
  DemoPresetCase,
  DiagnosisReport,
  FirmwareFile,
  HardwareFileItem,
  ManualMeasurement,
  OnboardPullupStatus,
  PipelineDebugTrace,
  UniversalWaveform,
} from './types/diagnosis'
import { generateGroundedCopilotReply } from './utils/copilotResponder'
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
    subtitle: '管理嘉立創 BOM CSV、KiCad 原理圖/PCB、Netlist 拓撲圖與元件 Datasheet',
  },
  waveform: {
    title: '通用波形與量測',
    subtitle: '通用多通道波形分析（I2C / CAN / MOSFET / 一般訊號）＋ 手動萬用表紀錄',
  },
  calculator: {
    title: '工程計算器',
    subtitle: '參考 KiCad 與 Saturn PCB 的 10 款常用工具，會自動帶入目前專案參數',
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

function makeWelcomeMessage(c: DemoPresetCase, layer: 1 | 2 | 3, verified = false): ChatMessage {
  if (c.id === 'user_custom') {
    return {
      id: `m_${Date.now()}`,
      role: 'assistant',
      content:
        '已建立空白除錯專案。請先前往「代碼專案瀏覽」貼上或匯入你的韌體程式碼，或在這裡直接附加 .cpp / .json / .csv 檔案，我會從 Layer 1 冷啟動幫你整理證據缺口。',
      timestamp: nowTime(),
      links: [
        { label: '前往貼上程式碼', tool: 'code' },
        { label: '上傳硬體 / BOM', tool: 'hardware' },
      ],
    }
  }
  if (verified) {
    return {
      id: `m_${Date.now()}`,
      role: 'assistant',
      content: `已完成「${c.label}」修復閉環驗證：已同步套用程式碼修正與修復後的實測對照波形（${c.waveform_ok.filename}），所有確定性檢查均已轉為 PASS。`,
      timestamp: nowTime(),
      links: [
        { label: '查看 PASS 報告', tool: 'diagnosis' },
        { label: '檢視正常波形', tool: 'waveform' },
      ],
    }
  }
  return {
    id: `m_${Date.now()}`,
    role: 'assistant',
    content:
      layer === 1
        ? `已載入「${c.label}」程式碼（Layer 1 冷啟動）。因尚未提供硬體接線／BOM 與波形，為避免幻覺誤判，我先標記為「低證據強度」。你可以點下方問題補充線索，或點擊畫布上方的漸進證據鏈逐層收斂。`
        : layer === 2
          ? `已補齊硬體拓撲與嘉立創 BOM（Layer 2 中證據強度），系統已生成確定性 Circuit Graph 標出問題網路。建議補傳示波器 CSV 完成最終物理驗證。`
          : `已載入「${c.label}」完整證據（Layer 3 高證據強度）。所有數值與引用均已綁定證據 ID，可點報告中的證據編號原位對照，或直接追問「10kΩ 電阻行不行？」。`,
    timestamp: nowTime(),
    links:
      layer === 1
        ? [
            { label: '檢視程式碼', tool: 'code' },
            { label: '查看初步報告', tool: 'diagnosis' },
          ]
        : layer === 2
          ? [
              { label: '查看 Circuit Graph', tool: 'hardware' },
              { label: '前往上傳波形', tool: 'waveform' },
            ]
          : [
              { label: '診斷報告', tool: 'diagnosis' },
              { label: '波形與量測', tool: 'waveform' },
              { label: '帶入計算器', tool: 'calculator', calcId: c.recommended_calculator },
            ],
  }
}

function syncFlaggedLines(
  files: FirmwareFile[],
  report: DiagnosisReport
): FirmwareFile[] {
  const lineByFile = new Map<string, number>()
  for (const ev of report.evidence_items) {
    if (ev.highlight_target?.type === 'code_line') {
      const targetPath = ev.highlight_target.file || files[0]?.path
      if (targetPath && !lineByFile.has(targetPath)) {
        lineByFile.set(targetPath, ev.highlight_target.line)
      }
    }
  }
  if (lineByFile.size === 0) return files
  return files.map((f) =>
    lineByFile.has(f.path) ? { ...f, flagged_line: lineByFile.get(f.path) } : f
  )
}

export function App() {
  const initialCase = DEMO_PRESET_CASES[0]

  const [useMock, setUseMock] = useState<boolean>(getInitialMockFlag)
  const [backendHealth, setBackendHealth] =
    useState<BackendHealthStatus | null>(null)
  const [liveProjectId, setLiveProjectId] = useState<string | null>(null)
  const [pipelineDebug, setPipelineDebug] =
    useState<PipelineDebugTrace | null>(null)

  const [leftCollapsed, setLeftCollapsed] = useState(false)
  const [rightCollapsed, setRightCollapsed] = useState(false)
  const [activeTool, setActiveTool] = useState<ToolId>('diagnosis')
  const [requestedCalcId, setRequestedCalcId] = useState<string | null>(null)
  const [requestedRpOverride, setRequestedRpOverride] = useState<number | null>(
    null
  )

  const [activeCase, setActiveCase] = useState<DemoPresetCase>(initialCase)
  const [symptom, setSymptom] = useState<string>(initialCase.symptom)
  const [firmwareFiles, setFirmwareFiles] = useState<FirmwareFile[]>(
    initialCase.firmware_files
  )
  const [activeCodePath, setActiveCodePath] = useState<string>(
    initialCase.firmware_files[0]?.path || ''
  )
  // Start at Layer 1 Cold Start so the Detective convergence story shines immediately!
  const [hardwareFiles, setHardwareFiles] = useState<HardwareFileItem[]>([])
  const [manualMeasurements, setManualMeasurements] = useState<
    ManualMeasurement[]
  >([])
  const [qaAnswers, setQaAnswers] = useState<Record<string, string>>({})
  const [onboardPullupConfirmed, setOnboardPullupConfirmed] =
    useState<OnboardPullupStatus>('unknown')

  const [waveform, setWaveform] = useState<UniversalWaveform | null>(null)
  const [rawWaveformCsv, setRawWaveformCsv] = useState<string | null>(null)
  const [rawWaveformFilename, setRawWaveformFilename] = useState<string | null>(
    null
  )
  const [rawWaveformFile, setRawWaveformFile] = useState<File | null>(null)
  const [isFixVerified, setIsFixVerified] = useState(false)

  const [isAnalyzing, setIsAnalyzing] = useState(false)
  const centerScrollRef = useRef<HTMLDivElement>(null)
  const [report, setReport] = useState<DiagnosisReport>(() =>
    buildDomainReport({
      domain: initialCase.domain,
      layer: 1,
      firmwareFiles: initialCase.firmware_files,
      hardwareFiles: [],
      qaAnswers: {},
      waveform: null,
    })
  )

  const [messages, setMessages] = useState<ChatMessage[]>(() => [
    makeWelcomeMessage(initialCase, 1),
  ])
  const [iterations, setIterations] = useState<IterationEntry[]>([
    {
      round: 1,
      title: `冷啟動：${initialCase.label}`,
      layer: 1,
      strength: 'Low Evidence',
      note: '僅載入程式碼，系統拒絕瞎猜並主動提出關鍵證據缺口追問。',
      time: nowTime(),
    },
  ])

  useEffect(() => {
    if (centerScrollRef.current) {
      centerScrollRef.current.scrollTop = 0
    }
  }, [activeTool])

  useEffect(() => {
    if (!useMock) {
      void checkBackendHealth().then(setBackendHealth)
    }
  }, [useMock])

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
      existingProjectId?: string | null
      domain?: DemoPresetCase['domain']
      layer: 1 | 2 | 3
      fw?: FirmwareFile[]
      hw?: HardwareFileItem[]
      mm?: ManualMeasurement[]
      qa?: Record<string, string>
      wf?: UniversalWaveform | null
      rawCsv?: string | null
      rawCsvName?: string | null
      rawWfFile?: File | null
      onboardPullup?: OnboardPullupStatus
      mockFlag?: boolean
    }) => {
      setIsAnalyzing(true)
      try {
        const fwInput = opts.fw ?? firmwareFiles
        const pid =
          opts.existingProjectId !== undefined
            ? opts.existingProjectId
            : liveProjectId
        const result = await runDiagnosisPipeline({
          existingProjectId: pid,
          domain: opts.domain ?? activeCase.domain,
          layer: opts.layer,
          symptom,
          firmwareFiles: fwInput,
          hardwareFiles: opts.hw ?? hardwareFiles,
          manualMeasurements: opts.mm ?? manualMeasurements,
          qaAnswers: opts.qa ?? qaAnswers,
          waveform: opts.wf !== undefined ? opts.wf : waveform,
          rawWaveformCsv:
            opts.rawCsv !== undefined ? opts.rawCsv : rawWaveformCsv,
          rawWaveformFilename:
            opts.rawCsvName !== undefined
              ? opts.rawCsvName
              : rawWaveformFilename,
          rawWaveformFile:
            opts.rawWfFile !== undefined ? opts.rawWfFile : rawWaveformFile,
          onboardPullupConfirmed: opts.onboardPullup ?? onboardPullupConfirmed,
          useMock: opts.mockFlag !== undefined ? opts.mockFlag : useMock,
        })
        setReport(result.report)
        setPipelineDebug(result.pipelineDebug)
        if (result.projectId) {
          setLiveProjectId(result.projectId)
        }
        setFirmwareFiles((prev) => syncFlaggedLines(prev, result.report))
        if (result.backendWaveform) {
          setWaveform(result.backendWaveform)
        }
        return result.report
      } finally {
        setIsAnalyzing(false)
      }
    },
    [
      liveProjectId,
      activeCase.domain,
      symptom,
      firmwareFiles,
      hardwareFiles,
      manualMeasurements,
      qaAnswers,
      waveform,
      rawWaveformCsv,
      rawWaveformFilename,
      rawWaveformFile,
      onboardPullupConfirmed,
      useMock,
    ]
  )

  const handleTransitionStage = async (stage: 1 | 2 | 3 | 4) => {
    setIsFixVerified(stage === 4)
    if (stage === 1) {
      setHardwareFiles([])
      setManualMeasurements([])
      setQaAnswers({})
      setOnboardPullupConfirmed('unknown')
      setWaveform(null)
      setRawWaveformCsv(null)
      setRawWaveformFilename(null)
      setRawWaveformFile(null)
      setLiveProjectId(null)
      const res = await executeAnalyze({
        existingProjectId: null,
        layer: 1,
        fw: activeCase.firmware_files,
        hw: [],
        mm: [],
        qa: {},
        wf: null,
        rawCsv: null,
        rawCsvName: null,
        rawWfFile: null,
        onboardPullup: 'unknown',
      })
      setFirmwareFiles(activeCase.firmware_files)
      setMessages((prev) => [...prev, makeWelcomeMessage(activeCase, 1)])
      appendIteration('切換至 Layer 1 代碼冷啟動', 1, `${res.evidence_strength} Evidence`, '僅保留韌體程式碼，待補硬體與波形。')
      return
    }

    if (stage === 2) {
      setHardwareFiles(activeCase.hardware_files)
      setManualMeasurements(activeCase.manual_measurements)
      setWaveform(null)
      setRawWaveformCsv(null)
      setRawWaveformFile(null)
      const res = await executeAnalyze({
        layer: 2,
        fw: activeCase.firmware_files,
        hw: activeCase.hardware_files,
        mm: activeCase.manual_measurements,
        wf: null,
        rawCsv: null,
        rawWfFile: null,
      })
      setFirmwareFiles(activeCase.firmware_files)
      setMessages((prev) => [...prev, makeWelcomeMessage(activeCase, 2)])
      appendIteration('補齊電路 Netlist 與嘉立創 BOM', 2, `${res.evidence_strength} Evidence`, '已生成 Circuit Graph 標記可疑元件與網路。')
      return
    }

    if (stage === 3) {
      setHardwareFiles(activeCase.hardware_files)
      setManualMeasurements(activeCase.manual_measurements)
      setWaveform(activeCase.waveform_fault)
      setRawWaveformCsv(null)
      setRawWaveformFile(null)
      const res = await executeAnalyze({
        layer: 3,
        fw: activeCase.firmware_files,
        hw: activeCase.hardware_files,
        mm: activeCase.manual_measurements,
        wf: activeCase.waveform_fault,
        rawCsv: null,
        rawWfFile: null,
      })
      setFirmwareFiles(activeCase.firmware_files)
      setMessages((prev) => [...prev, makeWelcomeMessage(activeCase, 3)])
      appendIteration('補齊故障實測波形', 3, `${res.evidence_strength} Evidence`, '完成 Code + Netlist + 波形 + Datasheet 四方交叉驗證。')
      return
    }

    // Stage 4: Closed-loop Fix Verification (fixed firmware + OK waveform!)
    const fixedFw = applyDemoFixToFirmware(activeCase.id, activeCase.firmware_files)
    setFirmwareFiles(fixedFw)
    setHardwareFiles(activeCase.hardware_files)
    setManualMeasurements(activeCase.manual_measurements)
    setWaveform(activeCase.waveform_ok)
    setRawWaveformCsv(null)
    setRawWaveformFile(null)
    setLiveProjectId(null)
    await executeAnalyze({
      existingProjectId: null,
      layer: 3,
      fw: fixedFw,
      hw: activeCase.hardware_files,
      mm: activeCase.manual_measurements,
      wf: activeCase.waveform_ok,
      rawCsv: null,
      rawWfFile: null,
    })
    setMessages((prev) => [...prev, makeWelcomeMessage(activeCase, 3, true)])
    appendIteration('修復閉環驗證通過', 3, 'PASS', '已套用修復後程式碼與正常對照波形，所有規則驗證通過。')
  }

  const handleSelectSampleCase = async (caseId: string) => {
    const next =
      DEMO_PRESET_CASES.find((c) => c.id === caseId) || DEMO_PRESET_CASES[0]
    setActiveCase(next)
    setSymptom(next.symptom)
    setFirmwareFiles(next.firmware_files)
    setActiveCodePath(next.firmware_files[0]?.path || '')
    setHardwareFiles([])
    setManualMeasurements([])
    setQaAnswers({})
    setOnboardPullupConfirmed('unknown')
    setWaveform(null)
    setRawWaveformCsv(null)
    setRawWaveformFilename(null)
    setRawWaveformFile(null)
    setLiveProjectId(null)
    setIsFixVerified(false)

    const res = await executeAnalyze({
      existingProjectId: null,
      domain: next.domain,
      layer: 1,
      fw: next.firmware_files,
      hw: [],
      mm: [],
      qa: {},
      wf: null,
      rawCsv: null,
      rawCsvName: null,
      rawWfFile: null,
      onboardPullup: 'unknown',
    })
    setMessages([makeWelcomeMessage(next, 1)])
    setIterations([
      {
        round: 1,
        title: `切換範例（冷啟動）：${next.label}`,
        layer: 1,
        strength: `${res.evidence_strength} Evidence`,
        note: `已依 ${next.domain.toUpperCase()} 場景載入程式碼，待逐層補齊硬體與波形證據。`,
        time: nowTime(),
      },
    ])
    setActiveTool('diagnosis')
  }

  const handleCreateNewProject = async () => {
    const blank = createBlankProjectTemplate()
    setActiveCase(blank)
    setSymptom('')
    setFirmwareFiles(blank.firmware_files)
    setActiveCodePath(blank.firmware_files[0]?.path || '')
    setHardwareFiles([])
    setManualMeasurements([])
    setQaAnswers({})
    setOnboardPullupConfirmed('unknown')
    setWaveform(null)
    setRawWaveformCsv(null)
    setRawWaveformFilename(null)
    setRawWaveformFile(null)
    setLiveProjectId(null)
    setIsFixVerified(false)

    await executeAnalyze({
      existingProjectId: null,
      domain: 'i2c',
      layer: 1,
      fw: blank.firmware_files,
      hw: [],
      mm: [],
      qa: {},
      wf: null,
      rawCsv: null,
      rawCsvName: null,
      rawWfFile: null,
      onboardPullup: 'unknown',
    })
    setMessages([makeWelcomeMessage(blank, 1)])
    setIterations([
      {
        round: 1,
        title: '建立新除錯專案',
        layer: 1,
        strength: 'Low Evidence',
        note: '空白工作區已就緒，請貼上你的程式碼或匯入專案資料夾。',
        time: nowTime(),
      },
    ])
    setActiveTool('code')
  }

  const handleResetSession = async () => {
    await handleTransitionStage(1)
    setActiveTool('diagnosis')
  }

  const handleNavigateTool = (
    tool: ToolId,
    opts?: {
      codeFile?: string
      codeLine?: number
      calcId?: string
      rpOverride?: number
    }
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
    setRequestedRpOverride(opts?.rpOverride ?? null)
    setActiveTool(tool)
  }

  const handleQuickAnswer = async (answer: string, targetLayer: 2 | 3) => {
    const nextQa = { ...qaAnswers, q_sdo_pullup: answer }
    setQaAnswers(nextQa)
    setMessages((prev) => [
      ...prev,
      { id: `u_${Date.now()}`, role: 'user', content: answer, timestamp: nowTime() },
    ])

    const nextHw =
      targetLayer >= 2 && hardwareFiles.length === 0
        ? activeCase.hardware_files
        : hardwareFiles
    if (nextHw !== hardwareFiles) setHardwareFiles(nextHw)

    const nextWf = targetLayer === 3 ? activeCase.waveform_fault : waveform
    if (targetLayer === 3) {
      setWaveform(nextWf)
      setRawWaveformCsv(null)
      setRawWaveformFile(null)
      setIsFixVerified(false)
    }
    const res = await executeAnalyze({
      layer: targetLayer,
      hw: nextHw,
      qa: nextQa,
      wf: nextWf,
      rawCsv: null,
      rawWfFile: null,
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
          targetLayer === 2
            ? { label: '查看 Circuit Graph', tool: 'hardware' }
            : { label: '波形分析', tool: 'waveform' },
        ],
      },
    ])
  }

  const handleSendCopilotMessage = async (text: string) => {
    setMessages((prev) => [
      ...prev,
      { id: `u_${Date.now()}`, role: 'user', content: text, timestamp: nowTime() },
    ])

    const reply = generateGroundedCopilotReply(text, {
      report,
      waveform,
      activeCase,
      onboardPullupConfirmed,
    })

    if (reply.evidencePatch) {
      const nextQa = reply.evidencePatch.qaAnswer
        ? { ...qaAnswers, q_sdo_pullup: reply.evidencePatch.qaAnswer }
        : qaAnswers
      const nextPullup =
        reply.evidencePatch.onboardPullup ?? onboardPullupConfirmed
      const nextLayer =
        reply.evidencePatch.targetLayer ?? (report.current_layer as 1 | 2 | 3)
      const nextHw =
        nextLayer >= 2 && hardwareFiles.length === 0
          ? activeCase.hardware_files
          : hardwareFiles
      setQaAnswers(nextQa)
      setOnboardPullupConfirmed(nextPullup)
      if (nextHw !== hardwareFiles) setHardwareFiles(nextHw)

      const updatedReport = await executeAnalyze({
        layer: nextLayer,
        hw: nextHw,
        qa: nextQa,
        onboardPullup: nextPullup,
      })
      appendIteration(
        '對話補充實測線索',
        nextLayer,
        `${updatedReport.evidence_strength} Evidence`,
        text
      )
    }

    setMessages((prev) => [
      ...prev,
      {
        id: `a_${Date.now() + 1}`,
        role: 'assistant',
        content: reply.content,
        timestamp: nowTime(),
        links: reply.links,
      },
    ])
  }

  const handleUploadCsv = async (
    name: string,
    content: string,
    rawFile?: File
  ) => {
    const parsed = parseUniversalCsv(content, name)
    setWaveform(parsed)
    setRawWaveformCsv(content)
    setRawWaveformFilename(name)
    setRawWaveformFile(rawFile ?? null)
    setIsFixVerified(false)
    setActiveTool('waveform')
    const res = await executeAnalyze({
      domain: parsed.domain === 'generic' ? activeCase.domain : parsed.domain,
      layer: 3,
      wf: parsed,
      rawCsv: content,
      rawCsvName: name,
      rawWfFile: rawFile ?? null,
    })
    appendIteration(
      `上傳波形 ${name}`,
      3,
      `${res.evidence_strength} Evidence`,
      `已解析：${parsed.protocol_label}（${parsed.channels.length} 通道）`
    )
  }

  const handleLoadPresetWaveform = async (kind: 'fault' | 'ok') => {
    const wf = kind === 'fault' ? activeCase.waveform_fault : activeCase.waveform_ok
    setWaveform(wf)
    setRawWaveformCsv(null)
    setRawWaveformFilename(null)
    setRawWaveformFile(null)
    setIsFixVerified(kind === 'ok')
    const res = await executeAnalyze({
      layer: 3,
      wf,
      rawCsv: null,
      rawCsvName: null,
      rawWfFile: null,
    })
    appendIteration(
      kind === 'fault' ? `載入故障波形 (${wf.filename})` : `載入正常對照 (${wf.filename})`,
      3,
      `${res.evidence_strength} Evidence`,
      wf.protocol_label
    )
  }

  const handleToggleMock = async () => {
    const next = !useMock
    setUseMock(next)
    setLiveProjectId(null)
    if (!next) {
      const health = await checkBackendHealth()
      setBackendHealth(health)
    }
    await executeAnalyze({
      existingProjectId: null,
      layer: report.current_layer,
      mockFlag: next,
    })
  }

  const calculatorSeed = useMemo(
    () => buildCalculatorSeed(activeCase, report),
    [activeCase, report]
  )

  const meta = TOOL_META[activeTool]
  const currentStage: 1 | 2 | 3 | 4 = isFixVerified ? 4 : report.current_layer

  return (
    <div className="flex min-h-screen flex-col bg-white text-[#111827] lg:h-screen lg:flex-row lg:overflow-hidden">
      {/* Left Pane: Soft Grayscale Toolbox + New Project + Toggleable Demo Switcher */}
      <WorkbenchSidebar
        collapsed={leftCollapsed}
        activeTool={activeTool}
        activeCaseId={activeCase.id}
        presetCases={DEMO_PRESET_CASES}
        firmwareCount={firmwareFiles.length}
        hardwareCount={hardwareFiles.length}
        waveformLoaded={Boolean(waveform)}
        useMock={useMock}
        backendHealth={backendHealth}
        onToggleCollapse={() => setLeftCollapsed((v) => !v)}
        onSelectTool={setActiveTool}
        onSelectSampleCase={(id) => void handleSelectSampleCase(id)}
        onCreateNewProject={() => void handleCreateNewProject()}
        onResetSession={() => void handleResetSession()}
        onExportHtml={() =>
          exportOfflineHtmlReport(report, firmwareFiles, waveform)
        }
        onToggleMock={() => void handleToggleMock()}
      />

      {/* Center Pane: Single-Focus White Canvas */}
      <main className="flex min-w-0 flex-1 flex-col bg-white lg:h-screen lg:overflow-hidden">
        <header className="flex shrink-0 items-center justify-between border-b border-[#EAECEF] px-6 py-3.5 sm:px-9">
          <div>
            <h1 className="text-lg font-bold tracking-tight text-[#111827]">
              {meta.title}
            </h1>
            <p className="mt-0.5 text-xs text-[#6B7280]">{meta.subtitle}</p>
          </div>
          <div className="hidden items-center gap-2 sm:flex">
            {!useMock && (
              <span
                className={`rounded-md px-2 py-1 font-mono text-[10.5px] font-semibold ${
                  report.mode === 'live'
                    ? 'bg-[#ECFDF5] text-[#047857]'
                    : 'bg-[#FFFBEB] text-[#B45309]'
                }`}
              >
                {report.mode === 'live' ? 'FastAPI Live' : 'Fallback Cache'}
              </span>
            )}
            <span className="rounded-md bg-[#F3F4F6] px-2.5 py-1 font-mono text-[11px] font-medium text-[#4B5563]">
              {activeCase.board_label}
            </span>
          </div>
        </header>

        {/* Minimal Progressive Evidence Convergence Bar (Techathon Demo Storyline!) */}
        {activeCase.id !== 'user_custom' && (
          <div className="flex shrink-0 items-center gap-1 overflow-x-auto border-b border-[#EAECEF] bg-[#FAFBFC] px-6 py-2 sm:px-9">
            <span className="mr-1 shrink-0 whitespace-nowrap text-[10.5px] font-semibold tracking-wider text-[#6B7280] uppercase">
              證據收斂鏈
            </span>
            {(
              [
                { id: 1, label: '1. 代碼冷啟動', tag: 'Low' },
                { id: 2, label: '2. 補齊電路/BOM', tag: 'Mid' },
                { id: 3, label: '3. 波形鐵證', tag: 'High' },
                { id: 4, label: '修復閉環驗證', tag: 'PASS' },
              ] as const
            ).map((s) => {
              const isActive = currentStage === s.id
              const isDone = currentStage > s.id
              return (
                <button
                  key={s.id}
                  type="button"
                  disabled={isAnalyzing}
                  onClick={() => void handleTransitionStage(s.id)}
                  className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md px-2 py-1 text-[11px] font-medium transition-all disabled:opacity-50 ${
                    isActive
                      ? s.id === 4
                        ? 'bg-[#ECFDF5] font-semibold text-[#047857] ring-1 ring-[#A7F3D0]'
                        : 'bg-[#111827] font-semibold text-white'
                      : isDone
                        ? 'bg-[#E5E7EB]/80 text-[#111827] hover:bg-[#D8DCE3]'
                        : 'text-[#6B7280] hover:bg-[#ECEEF2] hover:text-[#111827]'
                  }`}
                >
                  {s.id === 4 && <CheckCircle2 className="h-3 w-3" />}
                  <span>{s.label}</span>
                  <span
                    className={`font-mono text-[9.5px] ${
                      isActive && s.id !== 4 ? 'text-white/70' : 'opacity-70'
                    }`}
                  >
                    {s.tag}
                  </span>
                </button>
              )
            })}
          </div>
        )}

        <div ref={centerScrollRef} className="flex-1 overflow-y-auto px-6 py-7 sm:px-9 sm:py-8">
          <div className="mx-auto max-w-[880px] pb-8">
            {activeTool === 'diagnosis' && (
              <DiagnosisTool
                report={report}
                firmwareFiles={firmwareFiles}
                waveform={waveform}
                pipelineDebug={pipelineDebug}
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
                  setLiveProjectId(null)
                  void executeAnalyze({
                    existingProjectId: null,
                    layer: report.current_layer,
                    fw: merged,
                  })
                }}
                onUpdateFileContent={(path, content) => {
                  setFirmwareFiles((prev) =>
                    prev.map((f) => (f.path === path ? { ...f, content } : f))
                  )
                }}
                onReanalyze={() => {
                  setLiveProjectId(null)
                  void executeAnalyze({
                    existingProjectId: null,
                    layer: report.current_layer,
                  })
                }}
              />
            )}

            {activeTool === 'hardware' && (
              <HardwareFilesTool
                files={hardwareFiles}
                circuitGraph={report.circuit_graph ?? null}
                onboardPullupConfirmed={onboardPullupConfirmed}
                onChangeOnboardPullup={(st) => {
                  setOnboardPullupConfirmed(st)
                  void executeAnalyze({
                    layer: report.current_layer,
                    onboardPullup: st,
                  })
                }}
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
                onUploadCsv={(name, content, file) =>
                  void handleUploadCsv(name, content, file)
                }
                onLoadPresetWaveform={(k) => void handleLoadPresetWaveform(k)}
                onAddManualMeasurement={(item) => {
                  const next = [
                    ...manualMeasurements,
                    { ...item, id: `mm_${Date.now()}` },
                  ]
                  setManualMeasurements(next)
                  void executeAnalyze({
                    layer: Math.max(2, report.current_layer) as 1 | 2 | 3,
                    mm: next,
                  })
                }}
                onRemoveManualMeasurement={(id) => {
                  const next = manualMeasurements.filter((m) => m.id !== id)
                  setManualMeasurements(next)
                  void executeAnalyze({
                    layer: report.current_layer,
                    mm: next,
                  })
                }}
              />
            )}

            {activeTool === 'calculator' && (
              <CalculatorTool
                recommendedCalcId={report.recommended_calculator}
                requestedCalcId={requestedCalcId}
                contextSeed={calculatorSeed}
                customRpOverride={requestedRpOverride}
                onClearRequested={() => {
                  setRequestedCalcId(null)
                  setRequestedRpOverride(null)
                }}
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

      {/* Right Pane: Grounded AI Detective Copilot */}
      <CopilotPanel
        collapsed={rightCollapsed}
        report={report}
        messages={messages}
        onToggleCollapse={() => setRightCollapsed((v) => !v)}
        onSendMessage={(text) => void handleSendCopilotMessage(text)}
        onQuickAnswer={(ans, lv) => void handleQuickAnswer(ans, lv)}
        onAttachFile={(kind, name, content, file) => {
          if (kind === 'csv') {
            void handleUploadCsv(name, content, file)
          } else if (kind === 'hardware') {
            const lower = name.toLowerCase()
            const item: HardwareFileItem = {
              id: `hw_${Date.now()}`,
              name,
              kind: lower.endsWith('.kicad_sch')
                ? 'kicad_sch'
                : lower.endsWith('.kicad_pcb')
                  ? 'kicad_pcb'
                  : lower.endsWith('.pdf')
                    ? 'datasheet'
                    : 'netlist',
              size_label: `${(file.size / 1024).toFixed(1)} KB`,
              parse_status: lower.endsWith('.json')
                ? 'parsed'
                : lower.endsWith('.pdf')
                  ? 'indexed'
                  : 'archived',
              trust_tier: lower.endsWith('.pdf') ? 'user_upload' : 'project_eda',
              summary: '透過右側副駕附加至硬體與 EDA 檔案區。',
              raw_content: lower.endsWith('.pdf') ? undefined : content,
              raw_file: file,
            }
            const next = [item, ...hardwareFiles]
            setHardwareFiles(next)
            setActiveTool('hardware')
            void executeAnalyze({
              layer: Math.max(2, report.current_layer) as 1 | 2 | 3,
              hw: next,
            })
          } else {
            const newFile: FirmwareFile = {
              path: `src/${name}`,
              content,
              language: name.endsWith('.h') ? 'h' : 'cpp',
            }
            const next = [...firmwareFiles, newFile]
            setFirmwareFiles(next)
            setActiveCodePath(newFile.path)
            setActiveTool('code')
            setLiveProjectId(null)
            void executeAnalyze({
              existingProjectId: null,
              layer: report.current_layer,
              fw: next,
            })
          }
        }}
        onNavigateLink={handleNavigateTool}
      />
    </div>
  )
}

export default App
