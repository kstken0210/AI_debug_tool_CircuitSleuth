import React, { useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Clock,
  ArrowUpRight,
  ChevronDown,
  ChevronRight,
  ShieldCheck,
  Eye,
} from 'lucide-react'
import {
  DiagnosisReport,
  EvidenceItem,
  FirmwareFile,
  PipelineDebugTrace,
  UniversalWaveform,
} from '../../types/diagnosis'
import { ToolId } from '../WorkbenchSidebar'
import { CircuitGraphCard } from '../CircuitGraphCard'
import { WaveformViewer } from '../WaveformViewer'

interface DiagnosisToolProps {
  report: DiagnosisReport
  firmwareFiles: FirmwareFile[]
  waveform: UniversalWaveform | null
  pipelineDebug: PipelineDebugTrace | null
  onNavigateTool: (
    tool: ToolId,
    opts?: { codeFile?: string; codeLine?: number; calcId?: string }
  ) => void
}

const DOMAIN_LABEL: Record<string, string> = {
  software: '軟體修改',
  hardware: '硬體調整',
  measurement: '量測驗證',
}

const InlineCodePeek: React.FC<{
  firmwareFiles: FirmwareFile[]
  file?: string
  line: number
}> = ({ firmwareFiles, file, line }) => {
  const target =
    (file && firmwareFiles.find((f) => f.path === file)) || firmwareFiles[0]
  if (!target) return null
  const allLines = target.content.split(/\r?\n/)
  const startIdx = Math.max(0, line - 4)
  const endIdx = Math.min(allLines.length, line + 3)

  return (
    <div className="overflow-hidden rounded-lg border border-[#E5E7EB] bg-[#F8F9FB] font-mono text-[11.5px]">
      <div className="border-b border-[#E5E7EB] bg-[#F1F3F6] px-3 py-1.5 text-[10.5px] font-semibold text-[#4B5563]">
        {target.path} · 第 {line} 行附近預覽
      </div>
      <div className="py-1.5">
        {allLines.slice(startIdx, endIdx).map((txt, offset) => {
          const ln = startIdx + offset + 1
          const hit = ln === line
          return (
            <div
              key={ln}
              className={`flex gap-3 px-3 py-0.5 ${
                hit
                  ? 'border-l-2 border-[#DC2626] bg-[#FEF2F2] font-semibold text-[#111827]'
                  : 'border-l-2 border-transparent text-[#4B5563]'
              }`}
            >
              <span className="w-5 shrink-0 select-none text-right text-[#9CA3AF]">
                {ln}
              </span>
              <pre className="whitespace-pre-wrap break-all">{txt || ' '}</pre>
            </div>
          )
        })}
      </div>
    </div>
  )
}

export const DiagnosisTool: React.FC<DiagnosisToolProps> = ({
  report,
  firmwareFiles,
  waveform,
  pipelineDebug,
  onNavigateTool,
}) => {
  const [showPipelineDebug, setShowPipelineDebug] = useState(false)
  const [peekedEvidenceId, setPeekedEvidenceId] = useState<string | null>(null)
  const [peekedActionPriority, setPeekedActionPriority] = useState<number | null>(
    null
  )

  const renderEvidencePreview = (ev: EvidenceItem) => {
    if (ev.highlight_target?.type === 'code_line') {
      return (
        <InlineCodePeek
          firmwareFiles={firmwareFiles}
          file={ev.highlight_target.file}
          line={ev.highlight_target.line}
        />
      )
    }
    if (ev.source_type === 'circuit' && report.circuit_graph) {
      return <CircuitGraphCard graph={report.circuit_graph} compact />
    }
    if (ev.highlight_target?.type === 'waveform_window' && waveform) {
      return (
        <div className="rounded-lg border border-[#E5E7EB] bg-white p-3">
          <WaveformViewer waveform={waveform} />
        </div>
      )
    }
    return (
      <div className="rounded-lg border border-[#E5E7EB] bg-[#F8F9FB] px-3.5 py-2.5 text-xs text-[#374151]">
        <strong className="font-mono text-[#111827]">{ev.location}</strong>：
        {ev.summary}
      </div>
    )
  }

  return (
    <div className="space-y-8">
      {/* Core Verdict */}
      <section className="rounded-2xl bg-[#F8F9FB] p-6 ring-1 ring-[#E5E7EB]">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-semibold tracking-wider text-[#6B7280] uppercase">
            核心診斷結論
          </span>
          <span className="font-mono text-[11px] text-[#6B7280]">
            領域：{report.domain.toUpperCase()} · Layer {report.current_layer}/3 ·{' '}
            {report.updated_at}
          </span>
        </div>
        <p className="text-[15px] leading-relaxed font-medium text-[#111827]">
          {report.diagnosis_summary}
        </p>

        {report.warnings.length > 0 && (
          <div className="mt-4 space-y-1.5 rounded-xl border border-[#FDE68A] bg-[#FFFBEB] p-3.5 text-xs text-[#92400E]">
            {report.warnings.map((w, i) => (
              <div key={i} className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{w}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* 1. Prioritized Actions (with Inline Evidence Peek!) */}
      <section>
        <div className="mb-4 flex items-baseline justify-between">
          <h2 className="text-base font-bold text-[#111827]">
            一、建議修復順序
          </h2>
          <span className="text-xs text-[#6B7280]">
            點擊證據編號可原位展開對照，不必離開本頁
          </span>
        </div>

        <div className="space-y-3.5">
          {report.recommended_actions.map((act) => {
            const isCode = act.highlight_target?.type === 'code_line'
            const targetTool: ToolId = isCode
              ? 'code'
              : act.recommended_calc
                ? 'calculator'
                : act.target_label === '硬體與 EDA 檔案'
                  ? 'hardware'
                  : 'waveform'
            const isActionPeeking = peekedActionPriority === act.priority
            const firstEv = report.evidence_items.find((e) =>
              act.evidence_ids.includes(e.id)
            )

            return (
              <div
                key={act.priority}
                className="rounded-xl bg-white p-5 ring-1 ring-[#E5E7EB]"
              >
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="flex h-6 w-6 items-center justify-center rounded-md bg-[#111827] font-mono text-xs font-bold text-white">
                      {act.priority}
                    </span>
                    <span className="rounded bg-[#F3F4F6] px-2 py-0.5 text-xs font-semibold text-[#374151]">
                      {DOMAIN_LABEL[act.domain] || act.domain}
                    </span>
                    <div className="flex flex-wrap items-center gap-1">
                      {act.evidence_ids.map((eid) => (
                        <button
                          key={eid}
                          type="button"
                          onClick={() => {
                            const matched = report.evidence_items.find(
                              (e) => e.id === eid
                            )
                            if (!matched) return
                            setPeekedEvidenceId((prev) =>
                              prev === eid ? null : eid
                            )
                            setPeekedActionPriority(
                              isActionPeeking && peekedEvidenceId === eid
                                ? null
                                : act.priority
                            )
                          }}
                          className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] font-medium transition-colors ${
                            isActionPeeking && peekedEvidenceId === eid
                              ? 'bg-[#111827] text-white'
                              : 'bg-[#F3F4F6] text-[#4B5563] hover:bg-[#E5E7EB] hover:text-[#111827]'
                          }`}
                          title="原位展開此證據"
                        >
                          {eid}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="flex items-center gap-3">
                    {firstEv && (
                      <button
                        type="button"
                        onClick={() => {
                          if (isActionPeeking) {
                            setPeekedActionPriority(null)
                          } else {
                            setPeekedEvidenceId(firstEv.id)
                            setPeekedActionPriority(act.priority)
                          }
                        }}
                        className="inline-flex items-center gap-1 text-xs font-medium text-[#4B5563] hover:text-[#111827]"
                      >
                        <Eye className="h-3.5 w-3.5" />
                        <span>{isActionPeeking ? '收合預覽' : '原位預覽'}</span>
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() =>
                        onNavigateTool(targetTool, {
                          codeFile:
                            act.highlight_target?.type === 'code_line'
                              ? act.highlight_target.file
                              : undefined,
                          codeLine:
                            act.highlight_target?.type === 'code_line'
                              ? act.highlight_target.line
                              : undefined,
                          calcId: act.recommended_calc,
                        })
                      }
                      className="inline-flex items-center gap-1 text-xs font-medium text-[#2563EB] hover:underline"
                    >
                      <span>
                        {targetTool === 'code'
                          ? `開啟代碼 (${act.target_label || '檢視'})`
                          : targetTool === 'calculator'
                            ? '帶入計算器驗證'
                            : targetTool === 'hardware'
                              ? '前往硬體與 EDA 檔案'
                              : '開啟波形與量測'}
                      </span>
                      <ArrowUpRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                <p className="text-sm font-semibold text-[#111827]">
                  {act.action}
                </p>
                <p className="mt-1 text-xs leading-relaxed text-[#4B5563]">
                  {act.rationale}
                </p>

                {isActionPeeking && peekedEvidenceId && (
                  <div className="mt-3.5 border-t border-[#EAECEF] pt-3.5">
                    {(() => {
                      const ev = report.evidence_items.find(
                        (e) => e.id === peekedEvidenceId
                      )
                      return ev ? renderEvidencePreview(ev) : null
                    })()}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      </section>

      {/* 2. Deterministic Solver Checks */}
      <section>
        <div className="mb-4 flex items-baseline justify-between">
          <h2 className="text-base font-bold text-[#111827]">
            二、確定性工程檢查（Python Solver）
          </h2>
          <span className="font-mono text-[11px] text-[#6B7280]">
            確定性計算，不依賴模型猜測
          </span>
        </div>

        <div className="overflow-x-auto rounded-xl border border-[#E5E7EB]">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#E5E7EB] bg-[#F8F9FB] text-[#4B5563]">
                <th className="px-4 py-3 font-semibold">檢查項目</th>
                <th className="px-4 py-3 font-semibold">實測 / 設定值</th>
                <th className="px-4 py-3 font-semibold">規範標準</th>
                <th className="px-4 py-3 font-semibold">判定</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E5E7EB] bg-white">
              {report.deterministic_findings.map((f) => {
                const isBad = f.status === 'FAIL' || f.status === 'MISMATCH'
                const isPass = f.status === 'PASS'
                return (
                  <tr key={f.rule}>
                    <td className="px-4 py-3.5">
                      <div className="font-semibold text-[#111827]">{f.label}</div>
                      <div className="mt-0.5 text-[11px] text-[#6B7280]">
                        {f.detail}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 font-mono text-[#111827]">
                      {f.measured || f.configured || '-'}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-[#4B5563]">
                      {f.limit || f.expected || '-'}
                    </td>
                    <td className="px-4 py-3.5">
                      <span
                        className={`inline-flex items-center gap-1 rounded-md px-2 py-1 font-mono text-[11px] font-semibold ${
                          isPass
                            ? 'bg-[#ECFDF5] text-[#047857]'
                            : isBad
                              ? 'bg-[#FEF2F2] text-[#B91C1C]'
                              : 'bg-[#FFFBEB] text-[#B45309]'
                        }`}
                      >
                        {isPass ? (
                          <CheckCircle2 className="h-3 w-3" />
                        ) : isBad ? (
                          <XCircle className="h-3 w-3" />
                        ) : (
                          <Clock className="h-3 w-3" />
                        )}
                        {f.status}
                      </span>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* 3. Causal Chain */}
      <section>
        <h2 className="mb-4 text-base font-bold text-[#111827]">
          三、因果推導對照
        </h2>
        <div className="space-y-3">
          {report.what_if_causal_chain.map((item, idx) => (
            <div
              key={idx}
              className="grid gap-4 rounded-xl bg-[#F8F9FB] p-4 text-xs ring-1 ring-[#E5E7EB] sm:grid-cols-3"
            >
              <div>
                <div className="mb-1 text-[11px] font-semibold text-[#6B7280]">
                  原因
                </div>
                <div className="font-medium text-[#111827]">{item.cause}</div>
              </div>
              <div>
                <div className="mb-1 text-[11px] font-semibold text-[#6B7280]">
                  訊號表現
                </div>
                <div className="font-medium text-[#374151]">{item.effect}</div>
              </div>
              <div>
                <div className="mb-1 text-[11px] font-semibold text-[#6B7280]">
                  {report.deterministic_findings.every((f) => f.status === 'PASS')
                    ? '驗證結果'
                    : '最終後果'}
                </div>
                <div
                  className={`font-semibold ${
                    report.deterministic_findings.every((f) => f.status === 'PASS')
                      ? 'text-[#047857]'
                      : 'text-[#B91C1C]'
                  }`}
                >
                  {item.consequence}
                </div>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* 4. Evidence Ledger with Inline Peek */}
      <section>
        <h2 className="mb-4 text-base font-bold text-[#111827]">
          四、證據台帳與 Datasheet 引用
        </h2>
        <div className="divide-y divide-[#E5E7EB] rounded-xl border border-[#E5E7EB] bg-white px-5">
          {report.evidence_items.map((ev) => {
            const isOpen = peekedActionPriority === null && peekedEvidenceId === ev.id
            const canPeek =
              ev.highlight_target?.type === 'code_line' ||
              (ev.source_type === 'circuit' && Boolean(report.circuit_graph)) ||
              (ev.highlight_target?.type === 'waveform_window' && Boolean(waveform))

            return (
              <div key={ev.id} className="py-3.5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-[#111827] px-1.5 py-0.5 font-mono text-[11px] font-semibold text-white">
                        {ev.id}
                      </span>
                      <span className="font-mono text-xs font-semibold text-[#111827]">
                        {ev.location}
                      </span>
                      {ev.source_tier === 'official_datasheet' && (
                        <span className="rounded bg-[#ECFDF5] px-1.5 py-0.5 text-[10px] font-semibold text-[#047857]">
                          官方 Datasheet
                        </span>
                      )}
                      <span className="rounded bg-[#F3F4F6] px-2 py-0.5 font-mono text-[10px] text-[#6B7280]">
                        {ev.category}
                      </span>
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-[#4B5563]">
                      {ev.summary}
                    </p>
                  </div>

                  <div className="flex shrink-0 items-center gap-3">
                    {canPeek && (
                      <button
                        type="button"
                        onClick={() => {
                          setPeekedActionPriority(null)
                          setPeekedEvidenceId((prev) =>
                            prev === ev.id ? null : ev.id
                          )
                        }}
                        className="inline-flex items-center gap-1 text-xs font-medium text-[#4B5563] hover:text-[#111827]"
                      >
                        <Eye className="h-3.5 w-3.5" />
                        <span>{isOpen ? '收合' : '原位預覽'}</span>
                      </button>
                    )}
                    {ev.highlight_target?.type === 'code_line' && (
                      <button
                        type="button"
                        onClick={() =>
                          onNavigateTool('code', {
                            codeFile:
                              ev.highlight_target?.type === 'code_line'
                                ? ev.highlight_target.file
                                : undefined,
                            codeLine:
                              ev.highlight_target?.type === 'code_line'
                                ? ev.highlight_target.line
                                : undefined,
                          })
                        }
                        className="text-xs font-medium text-[#2563EB] hover:underline"
                      >
                        完整代碼 →
                      </button>
                    )}
                    {ev.highlight_target?.type === 'waveform_window' && (
                      <button
                        type="button"
                        onClick={() => onNavigateTool('waveform')}
                        className="text-xs font-medium text-[#2563EB] hover:underline"
                      >
                        完整波形 →
                      </button>
                    )}
                  </div>
                </div>

                {isOpen && (
                  <div className="mt-3">{renderEvidencePreview(ev)}</div>
                )}
              </div>
            )
          })}
        </div>
      </section>

      {/* Optional Collapsible Backend 4-Stage Pipeline Verification Trace (Live FastAPI) */}
      {pipelineDebug && (
        <section className="rounded-xl border border-[#E5E7EB] bg-[#F8F9FB]">
          <button
            type="button"
            onClick={() => setShowPipelineDebug((v) => !v)}
            className="flex w-full items-center justify-between px-5 py-3.5 text-left text-xs font-semibold text-[#374151] hover:text-[#111827]"
          >
            <span className="flex items-center gap-2">
              {showPipelineDebug ? (
                <ChevronDown className="h-4 w-4 text-[#6B7280]" />
              ) : (
                <ChevronRight className="h-4 w-4 text-[#6B7280]" />
              )}
              <ShieldCheck className="h-4 w-4 text-[#047857]" />
              <span>後端 4 階段管線驗證紀錄（去識別化 / Datasheet RAG / Validator）</span>
            </span>
            <span className="font-mono text-[11px] text-[#6B7280]">
              {pipelineDebug.execution_mode} · Validator{' '}
              {pipelineDebug.validator_passed ? 'PASS' : 'ADJUSTED'}
            </span>
          </button>

          {showPipelineDebug && (
            <div className="space-y-4 border-t border-[#E5E7EB] bg-white p-5 text-xs">
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="rounded-lg bg-[#F8F9FB] p-3 ring-1 ring-[#E5E7EB]">
                  <div className="text-[10px] text-[#6B7280]">執行模式 / Provider</div>
                  <div className="mt-0.5 font-mono font-semibold text-[#111827]">
                    {pipelineDebug.execution_mode} ({pipelineDebug.provider})
                  </div>
                </div>
                <div className="rounded-lg bg-[#F8F9FB] p-3 ring-1 ring-[#E5E7EB]">
                  <div className="text-[10px] text-[#6B7280]">Output Validator</div>
                  <div className="mt-0.5 font-mono font-semibold text-[#047857]">
                    {pipelineDebug.validator_passed ? 'PASS（全部證據 ID 校驗通過）' : '已安全修正'}
                  </div>
                </div>
                <div className="rounded-lg bg-[#F8F9FB] p-3 ring-1 ring-[#E5E7EB]">
                  <div className="text-[10px] text-[#6B7280]">Datasheet RAG 命中</div>
                  <div className="mt-0.5 font-mono font-semibold text-[#111827]">
                    {pipelineDebug.rag_hits?.length || 0} 筆官方頁碼片段
                  </div>
                </div>
              </div>

              {pipelineDebug.rag_hits && pipelineDebug.rag_hits.length > 0 && (
                <div>
                  <div className="mb-1.5 font-semibold text-[#374151]">
                    Step B · 命中的官方 Datasheet 片段
                  </div>
                  <div className="space-y-1.5">
                    {pipelineDebug.rag_hits.map((hit, idx) => (
                      <div
                        key={idx}
                        className="rounded-lg bg-[#F8F9FB] px-3 py-2 font-mono text-[11px] text-[#374151] ring-1 ring-[#E5E7EB]"
                      >
                        <strong>
                          {hit.doc || hit.title || 'Datasheet'}
                          {hit.page ? ` p.${hit.page}` : ''}
                        </strong>
                        ：{hit.excerpt || hit.content || ''}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {pipelineDebug.validator_notes &&
                pipelineDebug.validator_notes.length > 0 && (
                  <div>
                    <div className="mb-1 font-semibold text-[#374151]">
                      Step D · Validator 校驗備註
                    </div>
                    <ul className="list-disc space-y-0.5 pl-4 text-[11px] text-[#4B5563]">
                      {pipelineDebug.validator_notes.map((n, i) => (
                        <li key={i}>{n}</li>
                      ))}
                    </ul>
                  </div>
                )}
            </div>
          )}
        </section>
      )}
    </div>
  )
}
