import React, { useRef, useState } from 'react'
import {
  Upload,
  FileText,
  Cpu,
  BookOpen,
  Trash2,
  CheckCircle2,
  Archive,
} from 'lucide-react'
import { HardwareFileItem, HardwareFileKind } from '../../types/diagnosis'

interface HardwareFilesToolProps {
  files: HardwareFileItem[]
  onUploadHardwareFile: (item: HardwareFileItem) => void
  onRemoveHardwareFile: (id: string) => void
}

const KIND_LABEL: Record<HardwareFileKind, string> = {
  kicad_sch: 'KiCad 原理圖',
  kicad_pcb: 'KiCad PCB',
  netlist: 'Netlist 網表',
  schematic_pdf: '原理圖 PDF',
  bom: 'BOM 清單',
  datasheet: '元件 Datasheet',
}

function detectKind(filename: string, forceDatasheet: boolean): HardwareFileKind {
  if (forceDatasheet) return 'datasheet'
  const lower = filename.toLowerCase()
  if (lower.endsWith('.kicad_sch') || lower.endsWith('.sch')) return 'kicad_sch'
  if (lower.endsWith('.kicad_pcb') || lower.endsWith('.pcb')) return 'kicad_pcb'
  if (lower.endsWith('.net') || lower.endsWith('.json')) return 'netlist'
  if (lower.endsWith('.csv')) return 'bom'
  return 'schematic_pdf'
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

export const HardwareFilesTool: React.FC<HardwareFilesToolProps> = ({
  files,
  onUploadHardwareFile,
  onRemoveHardwareFile,
}) => {
  const edaInputRef = useRef<HTMLInputElement>(null)
  const dsInputRef = useRef<HTMLInputElement>(null)
  const [selectedId, setSelectedId] = useState<string | null>(
    files[0]?.id || null
  )

  const edaFiles = files.filter((f) => f.kind !== 'datasheet')
  const datasheetFiles = files.filter((f) => f.kind === 'datasheet')
  const selected = files.find((f) => f.id === selectedId) || files[0] || null

  const handleUpload = async (
    fileList: FileList | null,
    isDatasheet: boolean
  ) => {
    if (!fileList) return
    for (const file of Array.from(fileList)) {
      const kind = detectKind(file.name, isDatasheet)
      const isText =
        kind === 'netlist' ||
        kind === 'bom' ||
        file.name.endsWith('.kicad_sch') ||
        file.name.endsWith('.kicad_pcb')
      const rawContent = isText ? (await file.text()).slice(0, 12000) : undefined
      const newItem: HardwareFileItem = {
        id: `hw_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        name: file.name,
        kind,
        size_label: formatBytes(file.size),
        parse_status:
          kind === 'netlist'
            ? 'parsed'
            : kind === 'datasheet'
              ? 'indexed'
              : 'archived',
        trust_tier: isDatasheet ? 'user_upload' : 'project_eda',
        summary:
          kind === 'netlist'
            ? '已載入結構化網表，供後端 Circuit Analyzer 解析。'
            : kind === 'datasheet'
              ? '用戶上傳規格書 PDF（交由後端 PyMuPDF 抽取關鍵頁碼）。'
              : `已歸檔 ${KIND_LABEL[kind]} 至專案硬體資料區。`,
        raw_content: rawContent,
      }
      onUploadHardwareFile(newItem)
      setSelectedId(newItem.id)
    }
  }

  return (
    <div className="space-y-8">
      {/* Two Clean Upload Dropzones: EDA/KiCad vs Datasheets */}
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-2xl border border-dashed border-[#CBD5E1] bg-[#F8F9FB] p-5">
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-sm font-bold text-[#111827]">
                <Cpu className="h-4 w-4 text-[#4B5563]" />
                <span>上傳 EDA / 電路設計檔</span>
              </div>
              <p className="mt-1 text-xs text-[#6B7280]">
                支援 KiCad <code className="text-[#374151]">.kicad_sch</code>、<code className="text-[#374151]">.kicad_pcb</code>、<code className="text-[#374151]">netlist.json/.net</code>、原理圖 PDF 與 BOM
              </p>
            </div>
            <input
              ref={edaInputRef}
              type="file"
              multiple
              accept=".kicad_sch,.kicad_pcb,.sch,.pcb,.net,.json,.pdf,.csv"
              className="hidden"
              onChange={(e) => {
                void handleUpload(e.target.files, false)
                e.target.value = ''
              }}
            />
            <button
              type="button"
              onClick={() => edaInputRef.current?.click()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-[#111827] px-3 py-2 text-xs font-semibold text-white hover:bg-[#1F2937]"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>選擇檔案</span>
            </button>
          </div>
        </div>

        <div className="rounded-2xl border border-dashed border-[#CBD5E1] bg-[#F8F9FB] p-5">
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-sm font-bold text-[#111827]">
                <BookOpen className="h-4 w-4 text-[#4B5563]" />
                <span>上傳元件 Datasheet（PDF）</span>
              </div>
              <p className="mt-1 text-xs text-[#6B7280]">
                供後端 PyMuPDF 索引關鍵電氣規格與頁碼，並標記來源信任分級
              </p>
            </div>
            <input
              ref={dsInputRef}
              type="file"
              multiple
              accept=".pdf"
              className="hidden"
              onChange={(e) => {
                void handleUpload(e.target.files, true)
                e.target.value = ''
              }}
            />
            <button
              type="button"
              onClick={() => dsInputRef.current?.click()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-white px-3 py-2 text-xs font-semibold text-[#111827] ring-1 ring-[#D8DCE3] hover:bg-[#F3F4F6]"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>上傳 PDF</span>
            </button>
          </div>
        </div>
      </div>

      {/* Section 1: EDA & KiCad Files Table */}
      <section>
        <div className="mb-3 flex items-baseline justify-between">
          <h2 className="text-sm font-bold text-[#111827]">
            一、電路原理圖、PCB 與 Netlist（{edaFiles.length} 個檔案）
          </h2>
          <span className="text-xs text-[#6B7280]">
            點擊項目檢視詳細內容
          </span>
        </div>

        <div className="divide-y divide-[#E5E7EB] rounded-xl border border-[#E5E7EB] bg-white">
          {edaFiles.map((f) => {
            const active = selected?.id === f.id
            return (
              <div
                key={f.id}
                onClick={() => setSelectedId(f.id)}
                className={`flex cursor-pointer flex-wrap items-center justify-between gap-3 px-4 py-3.5 text-xs transition-colors ${
                  active ? 'bg-[#F8F9FB]' : 'hover:bg-[#FAFBFC]'
                }`}
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <FileText className="h-3.5 w-3.5 shrink-0 text-[#6B7280]" />
                    <span className="font-mono font-semibold text-[#111827]">
                      {f.name}
                    </span>
                    <span className="rounded bg-[#F3F4F6] px-2 py-0.5 text-[10px] font-medium text-[#4B5563]">
                      {KIND_LABEL[f.kind]}
                    </span>
                    <span className="font-mono text-[10px] text-[#9CA3AF]">
                      {f.size_label}
                    </span>
                  </div>
                  <p className="mt-1 text-[#6B7280]">{f.summary}</p>
                </div>

                <div className="flex items-center gap-2.5">
                  {f.parse_status === 'parsed' ? (
                    <span className="inline-flex items-center gap-1 rounded bg-[#ECFDF5] px-2 py-0.5 text-[10px] font-semibold text-[#047857]">
                      <CheckCircle2 className="h-3 w-3" />
                      已解析
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 rounded bg-[#F3F4F6] px-2 py-0.5 text-[10px] font-medium text-[#6B7280]">
                      <Archive className="h-3 w-3" />
                      已歸檔
                    </span>
                  )}
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation()
                      onRemoveHardwareFile(f.id)
                    }}
                    className="text-[#9CA3AF] hover:text-[#B91C1C]"
                    title="移除檔案"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            )
          })}
        </div>
      </section>

      {/* Section 2: Component Datasheets (RAG Knowledge Sources) */}
      <section>
        <h2 className="mb-3 text-sm font-bold text-[#111827]">
          二、已關聯元件 Datasheet（{datasheetFiles.length} 份）
        </h2>
        <div className="divide-y divide-[#E5E7EB] rounded-xl border border-[#E5E7EB] bg-white">
          {datasheetFiles.map((f) => (
            <div
              key={f.id}
              onClick={() => setSelectedId(f.id)}
              className="flex cursor-pointer flex-wrap items-center justify-between gap-3 px-4 py-3.5 text-xs hover:bg-[#FAFBFC]"
            >
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <BookOpen className="h-3.5 w-3.5 shrink-0 text-[#6B7280]" />
                  <span className="font-mono font-semibold text-[#111827]">
                    {f.name}
                  </span>
                  <span
                    className={`rounded px-2 py-0.5 text-[10px] font-semibold ${
                      f.trust_tier === 'official_datasheet'
                        ? 'bg-[#ECFDF5] text-[#047857]'
                        : 'bg-[#F3F4F6] text-[#4B5563]'
                    }`}
                  >
                    {f.trust_tier === 'official_datasheet'
                      ? '官方規格書 Tier 1'
                      : '用戶上傳'}
                  </span>
                  <span className="font-mono text-[10px] text-[#9CA3AF]">
                    {f.size_label}
                  </span>
                </div>
                <p className="mt-1 text-[#6B7280]">{f.summary}</p>
              </div>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation()
                  onRemoveHardwareFile(f.id)
                }}
                className="text-[#9CA3AF] hover:text-[#B91C1C]"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Selected File Structured Preview */}
      {selected && selected.raw_content && (
        <section className="overflow-hidden rounded-xl border border-[#E5E7EB] bg-[#F8F9FB]">
          <div className="flex items-center justify-between border-b border-[#E5E7EB] bg-[#F1F3F6] px-4 py-2.5 text-xs">
            <span className="font-mono font-semibold text-[#111827]">
              檔案預覽：{selected.name}
            </span>
            <span className="text-[11px] text-[#6B7280]">
              {KIND_LABEL[selected.kind]}
            </span>
          </div>
          <pre className="max-h-64 overflow-auto p-4 font-mono text-xs leading-relaxed text-[#1F2937]">
            {selected.raw_content}
          </pre>
        </section>
      )}
    </div>
  )
}
