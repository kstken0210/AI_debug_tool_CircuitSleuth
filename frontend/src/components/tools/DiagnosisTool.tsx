import React from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Clock,
  ArrowUpRight,
} from 'lucide-react'
import { DiagnosisReport } from '../../types/diagnosis'
import { ToolId } from '../WorkbenchSidebar'

interface DiagnosisToolProps {
  report: DiagnosisReport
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

export const DiagnosisTool: React.FC<DiagnosisToolProps> = ({
  report,
  onNavigateTool,
}) => {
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

      {/* 1. Prioritized Actions */}
      <section>
        <div className="mb-4 flex items-baseline justify-between">
          <h2 className="text-base font-bold text-[#111827]">
            一、建議修復順序
          </h2>
          <span className="text-xs text-[#6B7280]">
            點擊右側連結直接開啟對應工具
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

            return (
              <div
                key={act.priority}
                className="rounded-xl bg-white p-5 ring-1 ring-[#E5E7EB]"
              >
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span className="flex h-6 w-6 items-center justify-center rounded-md bg-[#111827] font-mono text-xs font-bold text-white">
                      {act.priority}
                    </span>
                    <span className="rounded bg-[#F3F4F6] px-2 py-0.5 text-xs font-semibold text-[#374151]">
                      {DOMAIN_LABEL[act.domain] || act.domain}
                    </span>
                    <span className="font-mono text-[11px] text-[#6B7280]">
                      依據：{act.evidence_ids.join(', ')}
                    </span>
                  </div>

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
                          ? '在工程計算器驗證'
                          : targetTool === 'hardware'
                            ? '前往硬體與 EDA 檔案'
                            : '開啟波形與量測'}
                    </span>
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </button>
                </div>

                <p className="text-sm font-semibold text-[#111827]">
                  {act.action}
                </p>
                <p className="mt-1 text-xs leading-relaxed text-[#4B5563]">
                  {act.rationale}
                </p>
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
                  最終後果
                </div>
                <div className="font-semibold text-[#B91C1C]">
                  {item.consequence}
                </div>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* 4. Evidence Ledger */}
      <section>
        <h2 className="mb-4 text-base font-bold text-[#111827]">
          四、證據台帳與 Datasheet 引用
        </h2>
        <div className="divide-y divide-[#E5E7EB] rounded-xl border border-[#E5E7EB] bg-white px-5">
          {report.evidence_items.map((ev) => (
            <div
              key={ev.id}
              className="flex flex-wrap items-start justify-between gap-3 py-3.5"
            >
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
                  className="shrink-0 text-xs font-medium text-[#2563EB] hover:underline"
                >
                  跳轉至代碼 →
                </button>
              )}
              {ev.highlight_target?.type === 'waveform_window' && (
                <button
                  type="button"
                  onClick={() => onNavigateTool('waveform')}
                  className="shrink-0 text-xs font-medium text-[#2563EB] hover:underline"
                >
                  跳轉至波形 →
                </button>
              )}
            </div>
          ))}
        </div>
      </section>
    </div>
  )
}
