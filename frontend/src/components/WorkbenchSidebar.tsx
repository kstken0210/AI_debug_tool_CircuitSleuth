import React from 'react'
import {
  ClipboardCheck,
  FileCode2,
  Cpu,
  Activity,
  Calculator,
  ListChecks,
  Download,
  RotateCcw,
  Radio,
  PanelLeftClose,
  PanelLeftOpen,
  FlaskConical,
  Plus,
} from 'lucide-react'
import { ENABLE_SAMPLE_PRESETS } from '../config/features'
import { BackendHealthStatus, DemoPresetCase } from '../types/diagnosis'

export type ToolId =
  | 'diagnosis'
  | 'code'
  | 'hardware'
  | 'waveform'
  | 'calculator'
  | 'checklist'

interface WorkbenchSidebarProps {
  collapsed: boolean
  activeTool: ToolId
  activeCaseId: string
  presetCases: DemoPresetCase[]
  firmwareCount: number
  hardwareCount: number
  waveformLoaded: boolean
  useMock: boolean
  backendHealth: BackendHealthStatus | null
  onToggleCollapse: () => void
  onSelectTool: (tool: ToolId) => void
  onSelectSampleCase: (caseId: string) => void
  onCreateNewProject: () => void
  onResetSession: () => void
  onExportHtml: () => void
  onToggleMock: () => void
}

export const WorkbenchSidebar: React.FC<WorkbenchSidebarProps> = ({
  collapsed,
  activeTool,
  activeCaseId,
  presetCases,
  firmwareCount,
  hardwareCount,
  waveformLoaded,
  useMock,
  backendHealth,
  onToggleCollapse,
  onSelectTool,
  onSelectSampleCase,
  onCreateNewProject,
  onResetSession,
  onExportHtml,
  onToggleMock,
}) => {
  const tools: {
    id: ToolId
    label: string
    icon: React.FC<{ className?: string }>
    badge?: string
  }[] = [
    { id: 'diagnosis', label: '診斷報告總覽', icon: ClipboardCheck },
    {
      id: 'code',
      label: '代碼專案瀏覽',
      icon: FileCode2,
      badge: `${firmwareCount}`,
    },
    {
      id: 'hardware',
      label: '硬體與 EDA 檔案',
      icon: Cpu,
      badge: `${hardwareCount}`,
    },
    {
      id: 'waveform',
      label: '通用波形與量測',
      icon: Activity,
      badge: waveformLoaded ? '已載入' : undefined,
    },
    { id: 'calculator', label: '工程計算器', icon: Calculator },
    { id: 'checklist', label: '除錯 Checklist', icon: ListChecks },
  ]

  if (collapsed) {
    return (
      <aside className="flex w-14 shrink-0 flex-col items-center justify-between border-r border-[#DFE3EA] bg-[#ECEEF2] py-4">
        <div className="flex flex-col items-center gap-2.5">
          <button
            type="button"
            onClick={onToggleCollapse}
            title="展開左側工具箱"
            className="flex h-8 w-8 items-center justify-center rounded-lg text-[#4B5563] hover:bg-[#E0E4EC] hover:text-[#111827]"
          >
            <PanelLeftOpen className="h-4 w-4" />
          </button>
          <div className="my-1 h-px w-6 bg-[#D5D9E2]" />
          {tools.map((t) => {
            const Icon = t.icon
            const active = activeTool === t.id
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => onSelectTool(t.id)}
                title={t.label}
                className={`flex h-9 w-9 items-center justify-center rounded-lg transition-colors ${
                  active
                    ? 'bg-white text-[#111827] shadow-xs ring-1 ring-[#D5D9E2]'
                    : 'text-[#4B5563] hover:bg-[#E2E5EC] hover:text-[#111827]'
                }`}
              >
                <Icon className="h-4 w-4" />
              </button>
            )
          })}
        </div>
        <button
          type="button"
          onClick={onExportHtml}
          title="匯出離線 HTML 報告"
          className="flex h-9 w-9 items-center justify-center rounded-lg text-[#4B5563] hover:bg-[#E2E5EC] hover:text-[#111827]"
        >
          <Download className="h-4 w-4" />
        </button>
      </aside>
    )
  }

  return (
    <aside className="flex w-full shrink-0 flex-col justify-between border-b border-[#DFE3EA] bg-[#ECEEF2] px-4 py-5 lg:h-screen lg:w-[252px] lg:border-r lg:border-b-0">
      <div className="space-y-6 overflow-y-auto pr-0.5">
        {/* Brand */}
        <div className="flex items-center justify-between px-1">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-[15px] font-bold tracking-tight text-[#111827]">
                CircuitSleuth
              </span>
              <span className="rounded bg-[#DFE3EA] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#4B5563]">
                MVP
              </span>
            </div>
            <p className="mt-0.5 text-[11px] text-[#6B7280]">
              軟硬體除錯工作台
            </p>
          </div>
          <button
            type="button"
            onClick={onToggleCollapse}
            title="收合側邊欄"
            className="hidden h-7 w-7 items-center justify-center rounded-md text-[#6B7280] hover:bg-[#E0E4EC] hover:text-[#111827] lg:flex"
          >
            <PanelLeftClose className="h-4 w-4" />
          </button>
        </div>

        {/* New Blank Project Entry */}
        <button
          type="button"
          onClick={onCreateNewProject}
          className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-[#111827] px-3 py-2 text-xs font-semibold text-white transition-colors hover:bg-[#1F2937]"
        >
          <Plus className="h-3.5 w-3.5" />
          <span>新建除錯專案</span>
        </button>

        {/* Toolbox */}
        <div>
          <div className="mb-2 px-2 text-[11px] font-semibold tracking-wider text-[#6B7280] uppercase">
            工程工具箱
          </div>
          <nav aria-label="工程工具箱" className="space-y-1">
            {tools.map((t) => {
              const Icon = t.icon
              const active = activeTool === t.id
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => onSelectTool(t.id)}
                  className={`flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left text-[13px] transition-all ${
                    active
                      ? 'bg-white font-semibold text-[#111827] shadow-[0_1px_2px_rgba(17,24,39,0.06)] ring-1 ring-[#D8DCE3]'
                      : 'font-medium text-[#4B5563] hover:bg-[#E3E6EE] hover:text-[#111827]'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon
                      className={`h-4 w-4 ${
                        active ? 'text-[#111827]' : 'text-[#6B7280]'
                      }`}
                    />
                    <span>{t.label}</span>
                  </span>
                  {t.badge && (
                    <span className="rounded bg-[#E5E7EB] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#374151]">
                      {t.badge}
                    </span>
                  )}
                </button>
              )
            })}
          </nav>
        </div>

        {/* Toggleable Demo Sample Case Switcher (Turn off via ENABLE_SAMPLE_PRESETS=false) */}
        {ENABLE_SAMPLE_PRESETS && (
          <div className="rounded-xl bg-[#E4E7ED]/80 p-3">
            <div className="mb-2 flex items-center justify-between px-0.5">
              <span className="flex items-center gap-1.5 text-[11px] font-semibold text-[#4B5563]">
                <FlaskConical className="h-3.5 w-3.5" />
                Demo 範例切換
              </span>
              <span className="font-mono text-[9.5px] text-[#6B7280]">
                SAMPLE
              </span>
            </div>
            <div className="space-y-1">
              {presetCases.map((c) => {
                const isSelected = activeCaseId === c.id
                return (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => onSelectSampleCase(c.id)}
                    className={`flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-xs transition-colors ${
                      isSelected
                        ? 'bg-white font-semibold text-[#111827] ring-1 ring-[#D5D9E2]'
                        : 'text-[#4B5563] hover:bg-[#DCE0E8] hover:text-[#111827]'
                    }`}
                  >
                    <span className="truncate">{c.label}</span>
                    <span className="ml-1.5 shrink-0 font-mono text-[10px] text-[#6B7280]">
                      {c.domain.toUpperCase()}
                    </span>
                  </button>
                )
              })}
            </div>
          </div>
        )}
      </div>

      {/* Bottom Quiet Actions */}
      <div className="mt-5 space-y-2 border-t border-[#DCE0E8] pt-4">
        <button
          type="button"
          onClick={onExportHtml}
          className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-[#111827] px-3 py-2 text-xs font-semibold text-white transition-colors hover:bg-[#1F2937]"
        >
          <Download className="h-3.5 w-3.5" />
          <span>匯出離線 HTML 報告</span>
        </button>

        <div className="flex items-center justify-between gap-1.5">
          <button
            type="button"
            onClick={onResetSession}
            className="flex flex-1 items-center justify-center gap-1 rounded-lg px-2 py-1.5 text-xs font-medium text-[#4B5563] ring-1 ring-[#D5D9E2] hover:bg-[#E3E6EE] hover:text-[#111827]"
          >
            <RotateCcw className="h-3 w-3" />
            <span>重設</span>
          </button>
          <button
            type="button"
            onClick={onToggleMock}
            title={
              useMock
                ? '目前為本地 Mock 模式，點擊切換連接 FastAPI 後端'
                : backendHealth?.reachable
                  ? `已連線 FastAPI (${backendHealth.api_base})`
                  : '尚未偵測到 FastAPI 後端，自動使用 Fallback Cache'
            }
            className="flex flex-1 items-center justify-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-medium text-[#4B5563] ring-1 ring-[#D5D9E2] hover:bg-[#E3E6EE] hover:text-[#111827]"
          >
            <Radio className="h-3 w-3" />
            <span className="font-mono">{useMock ? 'Mock' : 'FastAPI'}</span>
            {!useMock && (
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  backendHealth?.reachable ? 'bg-emerald-600' : 'bg-amber-500'
                }`}
              />
            )}
          </button>
        </div>
      </div>
    </aside>
  )
}
