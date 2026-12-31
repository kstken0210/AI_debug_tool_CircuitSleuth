import React, { useRef, useState } from 'react'
import {
  Upload,
  FileText,
  Cpu,
  BookOpen,
  Trash2,
  CheckCircle2,
  Archive,
  AlertTriangle,
} from 'lucide-react'
import {
  CircuitGraph,
  HardwareFileItem,
  HardwareFileKind,
  OnboardPullupStatus,
} from '../../types/diagnosis'
import { CircuitGraphCard } from '../CircuitGraphCard'

const MAX_UPLOAD_BYTES = 2_000_000

interface HardwareFilesToolProps {
  files: HardwareFileItem[]
  circuitGraph: CircuitGraph | null
  onboardPullupConfirmed: OnboardPullupStatus
  onChangeOnboardPullup: (status: OnboardPullupStatus) => void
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

function renderParseStatusBadge(status: HardwareFileItem['parse_status']) {
  switch (status) {
    case 'parsed':
      return (
        <span className="inline-flex items-center gap-1 rounded bg-[#ECFDF5] px-2 py-0.5 text-[10px] font-semibold text-[#047857]">
          <CheckCircle2 className="h-3 w-3" />
          已解析
        </span>
      )
    case 'indexed':
      return (
        <span className="inline-flex items-center gap-1 rounded bg-[#ECFDF5] px-2 py-0.5 text-[10px] font-semibold text-[#047857]">
          已索引
        </span>
      )
    case 'archived':
      return (
        <span className="inline-flex items-center gap-1 rounded bg-[#F3F4F6] px-2 py-0.5 text-[10px] font-medium text-[#6B7280]">
          <Archive className="h-3 w-3" />
          已歸檔
        </span>
      )
    case 'unparsed':
      return (
        <span className="inline-flex items-center gap-1 rounded bg-[#FFFBEB] px-2 py-0.5 text-[10px] font-semibold text-[#B45309]">
          <AlertTriangle className="h-3 w-3" />
          未解析
        </span>
      )
    case 'unsupported':
      return (
        <span className="inline-flex items-center gap-1 rounded bg-[#FEF2F2] px-2 py-0.5 text-[10px] font-semibold text-[#B91C1C]">
          不支援
        </span>
      )
    default: {
      const _exhaustive: never = status
      return _exhaustive
    }
  }
}

export const HardwareFilesTool: React.FC<HardwareFilesToolProps> = ({
  files,
  circuitGraph,
  onboardPullupConfirmed,
  onChangeOnboardPullup,
  onUploadHardwareFile,
  onRemoveHardwareFile,
}) => {
  const edaInputRef = useRef<HTMLInputElement>(null)
  const dsInputRef = useRef<HTMLInputElement>(null)
  const [uploadWarning, setUploadWarning] = useState<string | null>(null)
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
    setUploadWarning(null)
    for (const file of Array.from(fileList)) {
      if (file.size > MAX_UPLOAD_BYTES && !isDatasheet) {
        setUploadWarning(
          `檔案 ${file.name} 超過後端 2 MB 上限（${formatBytes(file.size)}），未送出截斷內容以免解析失敗。`
        )
        continue
      }
      const kind = detectKind(file.name, isDatasheet)
      const isText =
        kind === 'netlist' ||
        kind === 'bom' ||
        file.name.toLowerCase().endsWith('.kicad_sch') ||
        file.name.toLowerCase().endsWith('.kicad_pcb')
      const rawContent = isText ? await file.text() : undefined
      const newItem: HardwareFileItem = {
        id: `hw_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        name: file.name,
        kind,
        size_label: formatBytes(file.size),
        parse_status:
          kind === 'netlist' || kind === 'bom'
            ? 'parsed'
            : kind === 'datasheet'
              ? 'indexed'
              : 'archived',
        trust_tier: isDatasheet ? 'user_upload' : 'project_eda',
        summary:
          kind === 'netlist'
            ? '已完整讀取結構化網表，將以 multipart/form-data 送交後端 Circuit Graph 解析。'
            : kind === 'bom'
              ? '嘉立創／EasyEDA BOM CSV，將以 multipart/form-data 送交後端驗證位號與阻值。'
              : kind === 'datasheet'
                ? '用戶上傳規格書 PDF（交由後端 PyMuPDF 抽取關鍵頁碼）。'
                : `已歸檔 ${KIND_LABEL[kind]} 至專案硬體資料區。`,
        raw_content: rawContent,
        raw_file: file,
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
                原生支援 <strong className="text-[#374151]">嘉立創 JLCEDA / EasyEDA BOM CSV</strong>（自動解析位號與阻值）、<code className="text-[#374151]">netlist.json</code>、KiCad <code className="text-[#374151]">.kicad_sch/.kicad_pcb</code>（上限 2 MB）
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

      {uploadWarning && (
        <div className="flex items-start gap-2 rounded-xl border border-[#FDE68A] bg-[#FFFBEB] p-3.5 text-xs text-[#92400E]">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{uploadWarning}</span>
        </div>
      )}

      {/* Deterministic Pin-to-Net Circuit Graph (Generated from netlist.json) */}
      {circuitGraph && <CircuitGraphCard graph={circuitGraph} />}

      {/* Hardware Safety Gate: On-board Pull-up Confirmation (Matches Backend Validator) */}
      <section className="flex flex-wrap items-center justify-between gap-3 rounded-xl bg-[#F8F9FB] px-5 py-3.5 ring-1 ring-[#E5E7EB]">
        <div>
          <div className="text-xs font-bold text-[#111827]">
            安全確認：感測器模組是否已內建上拉電阻？（後端安全閘門）
          </div>
          <p className="mt-0.5 text-[11px] text-[#6B7280]">
            後端 Output Validator 會依此決定是否授權建議修改實體上拉電阻，避免重複並聯。
          </p>
        </div>
        <div className="flex items-center gap-1 rounded-lg bg-[#EAECEF] p-1 text-xs">
          {(
            [
              { id: 'unknown', label: '尚未確認' },
              { id: 'no', label: '無內建上拉' },
              { id: 'yes', label: '已內建上拉' },
            ] as const
          ).map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => onChangeOnboardPullup(opt.id)}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                onboardPullupConfirmed === opt.id
                  ? 'bg-white font-semibold text-[#111827] shadow-xs'
                  : 'text-[#6B7280] hover:text-[#111827]'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </section>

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
                  {renderParseStatusBadge(f.parse_status)}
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
