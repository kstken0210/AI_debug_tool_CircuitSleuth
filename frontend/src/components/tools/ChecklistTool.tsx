import React, { useState } from 'react'
import { Download } from 'lucide-react'

export interface IterationEntry {
  round: number
  title: string
  layer: 1 | 2 | 3
  strength: string
  note: string
  time: string
}

interface ChecklistToolProps {
  sopItems: { id: string; text: string; detail: string }[]
  probePins: { pin: string; desc: string }[]
  iterations: IterationEntry[]
  onExportHtml: () => void
}

export const ChecklistTool: React.FC<ChecklistToolProps> = ({
  sopItems,
  probePins,
  iterations,
  onExportHtml,
}) => {
  const [checked, setChecked] = useState<Record<string, boolean>>({})

  const toggle = (id: string) =>
    setChecked((prev) => ({ ...prev, [id]: !prev[id] }))

  const doneCount = sopItems.filter((s) => checked[s.id]).length

  return (
    <div className="space-y-8">
      {/* 1. Dynamic Hardware SOP Checklist */}
      <section>
        <div className="mb-3 flex items-baseline justify-between">
          <h2 className="text-base font-bold text-[#111827]">
            一、硬體排查 Checklist（依當前案例動態生成）
          </h2>
          <span className="text-xs text-[#6B7280]">
            已完成 {doneCount} / {sopItems.length}
          </span>
        </div>

        <div className="space-y-2.5">
          {sopItems.map((item) => {
            const isDone = Boolean(checked[item.id])
            return (
              <label
                key={item.id}
                className={`flex cursor-pointer items-start gap-3 rounded-xl border p-4 transition-colors ${
                  isDone
                    ? 'border-[#E5E7EB] bg-[#F8F9FB]'
                    : 'border-[#E5E7EB] bg-white hover:bg-[#FAFBFC]'
                }`}
              >
                <input
                  type="checkbox"
                  checked={isDone}
                  onChange={() => toggle(item.id)}
                  className="mt-0.5 h-4 w-4 rounded border-[#D1D5DB] accent-[#111827]"
                />
                <div>
                  <div
                    className={`text-sm font-medium ${
                      isDone ? 'text-[#6B7280] line-through' : 'text-[#111827]'
                    }`}
                  >
                    {item.text}
                  </div>
                  <div className="mt-0.5 text-xs text-[#6B7280]">
                    {item.detail}
                  </div>
                </div>
              </label>
            )
          })}
        </div>
      </section>

      {/* 2. Probe Points Reference */}
      <section className="rounded-2xl bg-[#F8F9FB] p-6 ring-1 ring-[#E5E7EB]">
        <h2 className="mb-3 text-sm font-bold text-[#111827]">
          二、建議量測點對照
        </h2>
        <div className="grid gap-2.5 text-xs sm:grid-cols-2">
          {probePins.map((p) => (
            <div
              key={p.pin}
              className="rounded-lg bg-white px-3.5 py-2.5 ring-1 ring-[#E5E7EB]"
            >
              <div className="font-mono font-semibold text-[#111827]">
                {p.pin}
              </div>
              <div className="mt-0.5 text-[#4B5563]">{p.desc}</div>
            </div>
          ))}
        </div>
      </section>

      {/* 3. Iteration Timeline */}
      <section>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-bold text-[#111827]">
            三、除錯迭代紀錄
          </h2>
          <button
            type="button"
            onClick={onExportHtml}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#111827] px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-[#1F2937]"
          >
            <Download className="h-3.5 w-3.5" />
            <span>匯出離線 HTML 報告</span>
          </button>
        </div>

        <div className="divide-y divide-[#E5E7EB] rounded-xl border border-[#E5E7EB] bg-white px-5">
          {iterations.map((it) => (
            <div
              key={it.round}
              className="flex flex-wrap items-center justify-between gap-3 py-3.5 text-xs"
            >
              <div>
                <div className="flex items-center gap-2">
                  <span className="rounded bg-[#F3F4F6] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#111827]">
                    Round {it.round}
                  </span>
                  <span className="font-semibold text-[#111827]">{it.title}</span>
                </div>
                <p className="mt-1 text-[#6B7280]">{it.note}</p>
              </div>
              <div className="text-right font-mono text-[11px] text-[#6B7280]">
                <div>Layer {it.layer} · {it.strength}</div>
                <div>{it.time}</div>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  )
}
