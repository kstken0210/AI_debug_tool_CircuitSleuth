import React, { useEffect, useRef, useState } from 'react'
import {
  Send,
  Paperclip,
  PanelRightClose,
  PanelRightOpen,
  ArrowUpRight,
  Sparkles,
} from 'lucide-react'
import { DiagnosisReport } from '../types/diagnosis'
import { ToolId } from './WorkbenchSidebar'
import { CopilotLink, getQuickPromptChips } from '../utils/copilotResponder'

export interface ChatMessage {
  id: string
  role: 'assistant' | 'user'
  content: string
  timestamp: string
  links?: CopilotLink[]
}

interface CopilotPanelProps {
  collapsed: boolean
  report: DiagnosisReport
  messages: ChatMessage[]
  onToggleCollapse: () => void
  onSendMessage: (text: string) => void
  onQuickAnswer: (answer: string, targetLayer: 2 | 3) => void
  onAttachFile: (
    kind: 'code' | 'hardware' | 'csv',
    name: string,
    content: string,
    file: File
  ) => void
  onNavigateLink: (
    tool: ToolId,
    opts?: {
      codeFile?: string
      codeLine?: number
      calcId?: string
      rpOverride?: number
    }
  ) => void
}

const STRENGTH_META: Record<
  DiagnosisReport['evidence_strength'],
  { text: string; pill: string }
> = {
  High: {
    text: '證據強度：高',
    pill: 'bg-[#ECFDF5] text-[#047857] ring-[#A7F3D0]',
  },
  Medium: {
    text: '證據強度：中',
    pill: 'bg-[#FFFBEB] text-[#B45309] ring-[#FDE68A]',
  },
  Low: {
    text: '證據強度：低',
    pill: 'bg-[#FEF2F2] text-[#B91C1C] ring-[#FECACA]',
  },
}

export const CopilotPanel: React.FC<CopilotPanelProps> = ({
  collapsed,
  report,
  messages,
  onToggleCollapse,
  onSendMessage,
  onQuickAnswer,
  onAttachFile,
  onNavigateLink,
}) => {
  const [draft, setDraft] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)
  const messagesEndRef = useRef<HTMLDivElement>(null)
  const strength = STRENGTH_META[report.evidence_strength]

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' })
  }, [messages.length, report.follow_up_questions.length])

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    const trimmed = draft.trim()
    if (!trimmed) return
    onSendMessage(trimmed)
    setDraft('')
  }

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      const content = String(reader.result || '')
      const lower = file.name.toLowerCase()
      if (lower.endsWith('.csv') || lower.endsWith('.vcd')) {
        onAttachFile('csv', file.name, content, file)
      } else if (
        lower.endsWith('.kicad_sch') ||
        lower.endsWith('.kicad_pcb') ||
        lower.endsWith('.net') ||
        lower.endsWith('.json') ||
        lower.endsWith('.pdf')
      ) {
        onAttachFile('hardware', file.name, content, file)
      } else {
        onAttachFile('code', file.name, content, file)
      }
    }
    reader.readAsText(file)
    e.target.value = ''
  }

  if (collapsed) {
    return (
      <aside className="hidden w-12 shrink-0 flex-col items-center border-l border-[#DFE3EA] bg-[#F7F8FA] py-4 lg:flex">
        <button
          type="button"
          onClick={onToggleCollapse}
          title="展開 AI 偵探副駕"
          className="flex h-8 w-8 items-center justify-center rounded-lg text-[#4B5563] hover:bg-[#E5E7EB] hover:text-[#111827]"
        >
          <PanelRightOpen className="h-4 w-4" />
        </button>
      </aside>
    )
  }

  return (
    <aside className="flex w-full shrink-0 flex-col border-t border-[#DFE3EA] bg-[#F7F8FA] lg:h-screen lg:w-[348px] lg:border-t-0 lg:border-l">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-[#E5E7EB] px-4 py-3.5">
        <div className="flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-[#111827]" />
          <span className="text-sm font-bold text-[#111827]">AI 偵探副駕</span>
        </div>
        <div className="flex items-center gap-2">
          <span
            className={`rounded-md px-2 py-0.5 text-[11px] font-semibold ring-1 ${strength.pill}`}
          >
            {strength.text}
          </span>
          <button
            type="button"
            onClick={onToggleCollapse}
            title="收合副駕面板"
            className="hidden h-7 w-7 items-center justify-center rounded-md text-[#6B7280] hover:bg-[#E5E7EB] hover:text-[#111827] lg:flex"
          >
            <PanelRightClose className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Status Strip */}
      <div className="flex items-center justify-between border-b border-[#EAECEF] bg-[#F1F3F6] px-4 py-2 text-[11px] text-[#4B5563]">
        <span>
          領域：{report.domain.toUpperCase()} · Layer {report.current_layer}/3
        </span>
        <span>
          {report.missing_information.length === 0
            ? '證據齊全'
            : `尚缺 ${report.missing_information.length} 項證據`}
        </span>
      </div>

      {/* Messages */}
      <div className="flex-1 space-y-4 overflow-y-auto px-4 py-5">
        {messages.map((msg) => (
          <div
            key={msg.id}
            className={`flex flex-col ${
              msg.role === 'user' ? 'items-end' : 'items-start'
            }`}
          >
            <div
              className={`max-w-[92%] rounded-xl px-3.5 py-2.5 text-[13px] leading-relaxed ${
                msg.role === 'user'
                  ? 'bg-[#E5E7EB] text-[#111827]'
                  : 'bg-white text-[#1F2937] shadow-[0_1px_2px_rgba(17,24,39,0.04)] ring-1 ring-[#E5E7EB]'
              }`}
            >
              <p className="whitespace-pre-wrap">{msg.content}</p>
              {msg.links && msg.links.length > 0 && (
                <div className="mt-2.5 flex flex-wrap gap-1.5 border-t border-[#F0F1F4] pt-2">
                  {msg.links.map((lk) => (
                    <button
                      key={lk.label}
                      type="button"
                      onClick={() =>
                        onNavigateLink(lk.tool, {
                          codeFile: lk.codeFile,
                          codeLine: lk.codeLine,
                          calcId: lk.calcId,
                          rpOverride: lk.rpOverride,
                        })
                      }
                      className="inline-flex items-center gap-1 rounded-md bg-[#F3F4F6] px-2 py-1 text-[11px] font-medium text-[#2563EB] hover:bg-[#E5E7EB]"
                    >
                      <span>{lk.label}</span>
                      <ArrowUpRight className="h-3 w-3" />
                    </button>
                  ))}
                </div>
              )}
            </div>
            <span className="mt-1 px-1 text-[10px] text-[#9CA3AF]">
              {msg.role === 'assistant' ? 'CircuitSleuth' : '你'} · {msg.timestamp}
            </span>
          </div>
        ))}

        {/* Follow-up Card */}
        {report.follow_up_questions.length > 0 && (
          <div className="rounded-xl bg-white p-3.5 shadow-[0_1px_2px_rgba(17,24,39,0.04)] ring-1 ring-[#D8DCE3]">
            <div className="mb-1.5 text-[11px] font-semibold tracking-wide text-[#6B7280] uppercase">
              建議補充下一項證據
            </div>
            {report.follow_up_questions.slice(0, 1).map((q) => (
              <div key={q.id}>
                <p className="text-[13px] font-semibold text-[#111827]">
                  {q.question}
                </p>
                <p className="mt-1 text-[11px] text-[#6B7280]">{q.why_needed}</p>
                <div className="mt-3 space-y-1.5">
                  {q.suggested_options.map((opt) => (
                    <button
                      key={opt}
                      type="button"
                      onClick={() => onQuickAnswer(opt, q.target_layer)}
                      className="block w-full rounded-lg border border-[#E5E7EB] bg-[#F8F9FB] px-3 py-2 text-left text-xs font-medium text-[#111827] hover:border-[#111827] hover:bg-white"
                    >
                      {opt}
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
        <div ref={messagesEndRef} />
      </div>

      {/* Composer with Context-Aware Quick Prompt Chips */}
      <form
        onSubmit={handleSubmit}
        className="border-t border-[#E5E7EB] bg-white p-3.5"
      >
        <div className="mb-2.5 flex flex-wrap gap-1.5">
          {getQuickPromptChips(report).map((chip) => (
            <button
              key={chip}
              type="button"
              onClick={() => onSendMessage(chip)}
              className="rounded-md bg-[#F3F4F6] px-2 py-1 text-left text-[10.5px] font-medium text-[#374151] transition-colors hover:bg-[#E5E7EB] hover:text-[#111827]"
            >
              {chip}
            </button>
          ))}
        </div>

        <div className="flex items-end gap-2 rounded-xl border border-[#D8DCE3] bg-[#FAFBFC] px-3 py-2 focus-within:border-[#111827] focus-within:bg-white">
          <input
            ref={fileRef}
            type="file"
            accept=".c,.cpp,.h,.ino,.kicad_sch,.kicad_pcb,.net,.json,.pdf,.csv,.vcd"
            className="hidden"
            onChange={handleFileChange}
          />
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            title="附加程式碼、KiCad/Netlist、PDF 或波形 CSV"
            className="mb-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[#6B7280] hover:bg-[#E5E7EB] hover:text-[#111827]"
          >
            <Paperclip className="h-4 w-4" />
          </button>

          <textarea
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault()
                handleSubmit(e)
              }
            }}
            rows={1}
            placeholder="輸入追問或補充實測數據..."
            className="max-h-24 flex-1 resize-none bg-transparent py-1 text-xs text-[#111827] placeholder-[#9CA3AF] focus:outline-none"
          />

          <button
            type="submit"
            disabled={!draft.trim()}
            className="mb-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-[#111827] text-white hover:bg-[#1F2937] disabled:bg-[#D1D5DB]"
          >
            <Send className="h-3.5 w-3.5" />
          </button>
        </div>
        <div className="mt-1.5 flex items-center justify-between px-1 text-[10px] text-[#9CA3AF]">
          <span>支援 .cpp / .kicad_sch / .json / .csv / .pdf</span>
          <span>Enter</span>
        </div>
      </form>
    </aside>
  )
}
