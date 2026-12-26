import React, { useState } from 'react'
import { Edit3, Check } from 'lucide-react'

interface CodeViewerProps {
  filename: string
  code: string
  highlightedLine: number | null
  editable?: boolean
  onChangeCode?: (newCode: string) => void
  onFinishEdit?: () => void
}

export const CodeViewer: React.FC<CodeViewerProps> = ({
  filename,
  code,
  highlightedLine,
  editable = true,
  onChangeCode,
  onFinishEdit,
}) => {
  const [isEditing, setIsEditing] = useState(false)
  const lines = code.split(/\r?\n/)

  return (
    <div className="overflow-hidden rounded-xl border border-[#E5E7EB] bg-[#F8F9FB]">
      {/* File Header */}
      <div className="flex items-center justify-between border-b border-[#E5E7EB] bg-[#F1F3F6] px-4 py-2.5">
        <div className="flex items-center gap-2.5">
          <span className="font-mono text-xs font-semibold text-[#111827]">
            {filename}
          </span>
          {highlightedLine && (
            <span className="rounded bg-[#FEF2F2] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#B91C1C] ring-1 ring-[#FECACA]">
              標記第 {highlightedLine} 行
            </span>
          )}
        </div>

        {editable && onChangeCode && (
          <button
            type="button"
            onClick={() => {
              if (isEditing && onFinishEdit) onFinishEdit()
              setIsEditing((v) => !v)
            }}
            className="flex items-center gap-1 rounded-md bg-white px-2.5 py-1 text-xs font-medium text-[#374151] ring-1 ring-[#D8DCE3] transition-colors hover:bg-[#F9FAFB] hover:text-[#111827]"
          >
            {isEditing ? (
              <>
                <Check className="h-3.5 w-3.5" />
                <span>完成編輯</span>
              </>
            ) : (
              <>
                <Edit3 className="h-3.5 w-3.5" />
                <span>編輯程式碼</span>
              </>
            )}
          </button>
        )}
      </div>

      {/* Body */}
      {isEditing && onChangeCode ? (
        <textarea
          value={code}
          onChange={(e) => onChangeCode(e.target.value)}
          spellCheck={false}
          rows={18}
          className="w-full resize-y bg-white p-4 font-mono text-[13px] leading-relaxed text-[#111827] focus:outline-none"
        />
      ) : (
        <div className="max-h-[420px] overflow-auto py-3 font-mono text-[12.5px] leading-relaxed">
          {lines.map((line, idx) => {
            const ln = idx + 1
            const isHighlighted = highlightedLine === ln
            const isComment = line.trim().startsWith('//')
            return (
              <div
                key={ln}
                className={`flex items-start gap-4 px-4 py-0.5 ${
                  isHighlighted
                    ? 'border-l-[3px] border-[#DC2626] bg-[#FEF2F2] text-[#111827]'
                    : 'border-l-[3px] border-transparent hover:bg-[#EFEFF3]'
                }`}
              >
                <span
                  className={`w-6 shrink-0 select-none text-right ${
                    isHighlighted ? 'font-bold text-[#B91C1C]' : 'text-[#9CA3AF]'
                  }`}
                >
                  {ln}
                </span>
                <pre
                  className={`flex-1 whitespace-pre-wrap break-all ${
                    isHighlighted
                      ? 'font-semibold text-[#111827]'
                      : isComment
                        ? 'text-[#6B7280]'
                        : 'text-[#1F2937]'
                  }`}
                >
                  {line || ' '}
                </pre>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
