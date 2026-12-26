import React, { useMemo, useRef, useState } from 'react'
import {
  Folder,
  FolderOpen,
  FileCode2,
  Upload,
  FolderUp,
  RefreshCw,
  AlertTriangle,
} from 'lucide-react'
import { ExtractedCodeParam, FirmwareFile } from '../../types/diagnosis'
import { CodeViewer } from '../CodeViewer'

interface CodeToolProps {
  symptom: string
  files: FirmwareFile[]
  activeFilePath: string
  extractedParams: ExtractedCodeParam[]
  warnings: string[]
  isAnalyzing: boolean
  onSelectFile: (path: string) => void
  onSymptomChange: (val: string) => void
  onUploadFirmwareFiles: (incoming: FirmwareFile[]) => void
  onUpdateFileContent: (path: string, content: string) => void
  onReanalyze: () => void
}

export const CodeTool: React.FC<CodeToolProps> = ({
  symptom,
  files,
  activeFilePath,
  extractedParams,
  warnings,
  isAnalyzing,
  onSelectFile,
  onSymptomChange,
  onUploadFirmwareFiles,
  onUpdateFileContent,
  onReanalyze,
}) => {
  const filesInputRef = useRef<HTMLInputElement>(null)
  const folderInputRef = useRef<HTMLInputElement>(null)
  const [collapsedDirs, setCollapsedDirs] = useState<Record<string, boolean>>({})

  const activeFile =
    files.find((f) => f.path === activeFilePath) || files[0] || null

  // Group firmware files into VS Code-like folder tree
  const groupedTree = useMemo(() => {
    const folders: Record<string, FirmwareFile[]> = {}
    const rootFiles: FirmwareFile[] = []
    for (const f of files) {
      const idx = f.path.indexOf('/')
      if (idx === -1) {
        rootFiles.push(f)
      } else {
        const dir = f.path.slice(0, idx)
        if (!folders[dir]) folders[dir] = []
        folders[dir].push(f)
      }
    }
    return { folders, rootFiles }
  }, [files])

  const readFileList = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return
    const allowed = ['.c', '.cpp', '.cc', '.h', '.hpp', '.ino', '.ini', '.txt', '.cmake']
    const loaded: FirmwareFile[] = []

    for (const file of Array.from(fileList)) {
      const lower = file.name.toLowerCase()
      if (!allowed.some((ext) => lower.endsWith(ext))) continue
      const text = await file.text()
      const relPath =
        (file as File & { webkitRelativePath?: string }).webkitRelativePath ||
        `src/${file.name}`
      const cleanPath = relPath.replace(/^[^/]+\//, '') || file.name
      const lang: FirmwareFile['language'] = lower.endsWith('.h') || lower.endsWith('.hpp')
        ? 'h'
        : lower.endsWith('.ini')
          ? 'ini'
          : 'cpp'
      loaded.push({
        path: cleanPath,
        content: text,
        language: lang,
      })
    }

    if (loaded.length > 0) {
      onUploadFirmwareFiles(loaded)
    }
  }

  const paramColor = (s?: string) =>
    s === 'fail'
      ? 'text-[#B91C1C]'
      : s === 'warn'
        ? 'text-[#B45309]'
        : s === 'ok'
          ? 'text-[#047857]'
          : 'text-[#111827]'

  return (
    <div className="space-y-6">
      {/* Dynamic Context-Aware Extracted Parameters Strip */}
      {extractedParams.length > 0 && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {extractedParams.map((p) => (
            <div
              key={p.label}
              className="rounded-xl bg-[#F8F9FB] px-4 py-3 ring-1 ring-[#E5E7EB]"
            >
              <div className="text-[11px] text-[#6B7280]">{p.label}</div>
              <div className={`mt-1 font-mono text-sm font-bold ${paramColor(p.status)}`}>
                {p.value}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Warnings */}
      {warnings.length > 0 && (
        <div className="rounded-xl border border-[#FDE68A] bg-[#FFFBEB] p-4 text-xs text-[#92400E]">
          {warnings.map((w, i) => (
            <div key={i} className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{w}</span>
            </div>
          ))}
        </div>
      )}

      {/* Symptom Memo */}
      <div>
        <label className="mb-1.5 block text-xs font-semibold text-[#374151]">
          問題現象備註
        </label>
        <textarea
          value={symptom}
          onChange={(e) => onSymptomChange(e.target.value)}
          rows={2}
          className="w-full resize-none rounded-xl border border-[#D8DCE3] bg-[#FAFBFC] px-3.5 py-2.5 text-sm text-[#111827] focus:border-[#111827] focus:bg-white focus:outline-none"
        />
      </div>

      {/* VS Code-Style Firmware Project Explorer */}
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-semibold text-[#374151]">
            韌體專案資料夾（共 {files.length} 個檔案）
          </span>
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={filesInputRef}
              type="file"
              multiple
              accept=".c,.cpp,.cc,.h,.hpp,.ino,.ini,.txt"
              className="hidden"
              onChange={(e) => {
                void readFileList(e.target.files)
                e.target.value = ''
              }}
            />
            <input
              ref={folderInputRef}
              type="file"
              multiple
              // @ts-expect-error webkitdirectory is standard in Chromium/Edge/Firefox
              webkitdirectory=""
              className="hidden"
              onChange={(e) => {
                void readFileList(e.target.files)
                e.target.value = ''
              }}
            />
            <button
              type="button"
              onClick={() => folderInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#F3F4F6] px-3 py-1.5 text-xs font-medium text-[#374151] hover:bg-[#E5E7EB] hover:text-[#111827]"
            >
              <FolderUp className="h-3.5 w-3.5" />
              <span>匯入整個資料夾</span>
            </button>
            <button
              type="button"
              onClick={() => filesInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#F3F4F6] px-3 py-1.5 text-xs font-medium text-[#374151] hover:bg-[#E5E7EB] hover:text-[#111827]"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>新增程式碼檔</span>
            </button>
            <button
              type="button"
              disabled={isAnalyzing}
              onClick={onReanalyze}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#111827] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#1F2937] disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isAnalyzing ? 'animate-spin' : ''}`} />
              <span>重新分析</span>
            </button>
          </div>
        </div>

        <div className="grid overflow-hidden rounded-xl border border-[#E5E7EB] bg-white md:grid-cols-12">
          {/* Inner Left File Tree */}
          <div className="border-b border-[#E5E7EB] bg-[#F8F9FB] p-3 md:col-span-4 md:border-r md:border-b-0 lg:col-span-3">
            <div className="mb-2 px-1.5 text-[10px] font-semibold tracking-wider text-[#6B7280] uppercase">
              EXPLORER
            </div>

            <div className="space-y-1 text-xs">
              {Object.entries(groupedTree.folders).map(([dir, dirFiles]) => {
                const isClosed = Boolean(collapsedDirs[dir])
                return (
                  <div key={dir}>
                    <button
                      type="button"
                      onClick={() =>
                        setCollapsedDirs((prev) => ({
                          ...prev,
                          [dir]: !prev[dir],
                        }))
                      }
                      className="flex w-full items-center gap-1.5 rounded-md px-1.5 py-1 text-left font-medium text-[#374151] hover:bg-[#ECEEF2]"
                    >
                      {isClosed ? (
                        <Folder className="h-3.5 w-3.5 text-[#6B7280]" />
                      ) : (
                        <FolderOpen className="h-3.5 w-3.5 text-[#6B7280]" />
                      )}
                      <span className="font-mono">{dir}/</span>
                    </button>

                    {!isClosed && (
                      <div className="mt-0.5 ml-3 space-y-0.5 border-l border-[#E2E5EB] pl-2">
                        {dirFiles.map((f) => {
                          const base = f.path.split('/').pop() || f.path
                          const isSelected = activeFile?.path === f.path
                          return (
                            <button
                              key={f.path}
                              type="button"
                              onClick={() => onSelectFile(f.path)}
                              className={`flex w-full items-center justify-between rounded-md px-2 py-1 text-left font-mono text-[12px] transition-colors ${
                                isSelected
                                  ? 'bg-[#E5E7EB] font-semibold text-[#111827]'
                                  : 'text-[#4B5563] hover:bg-[#EFEFF3] hover:text-[#111827]'
                              }`}
                            >
                              <span className="flex items-center gap-1.5 truncate">
                                <FileCode2 className="h-3.5 w-3.5 shrink-0 text-[#6B7280]" />
                                <span className="truncate">{base}</span>
                              </span>
                              {f.flagged_line && (
                                <span
                                  className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#DC2626]"
                                  title={`第 ${f.flagged_line} 行標記`}
                                />
                              )}
                            </button>
                          )
                        })}
                      </div>
                    )}
                  </div>
                )
              })}

              {groupedTree.rootFiles.map((f) => {
                const isSelected = activeFile?.path === f.path
                return (
                  <button
                    key={f.path}
                    type="button"
                    onClick={() => onSelectFile(f.path)}
                    className={`flex w-full items-center justify-between rounded-md px-2 py-1 text-left font-mono text-[12px] transition-colors ${
                      isSelected
                        ? 'bg-[#E5E7EB] font-semibold text-[#111827]'
                        : 'text-[#4B5563] hover:bg-[#EFEFF3] hover:text-[#111827]'
                    }`}
                  >
                    <span className="flex items-center gap-1.5 truncate">
                      <FileCode2 className="h-3.5 w-3.5 shrink-0 text-[#6B7280]" />
                      <span className="truncate">{f.path}</span>
                    </span>
                    {f.flagged_line && (
                      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#DC2626]" />
                    )}
                  </button>
                )
              })}
            </div>
          </div>

          {/* Inner Right Code Editor / Viewer */}
          <div className="md:col-span-8 lg:col-span-9">
            {activeFile ? (
              <div className="[&>div]:rounded-none [&>div]:border-0">
                <CodeViewer
                  filename={activeFile.path}
                  code={activeFile.content}
                  highlightedLine={activeFile.flagged_line ?? null}
                  onChangeCode={(next) =>
                    onUpdateFileContent(activeFile.path, next)
                  }
                  onFinishEdit={onReanalyze}
                />
              </div>
            ) : (
              <div className="p-10 text-center text-xs text-[#6B7280]">
                請從左側選擇或匯入程式碼檔案
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
