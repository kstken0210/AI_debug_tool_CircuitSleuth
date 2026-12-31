import React, { useRef, useState } from 'react'
import { Upload, FileSpreadsheet, Plus, Trash2 } from 'lucide-react'
import { ManualMeasurement, UniversalWaveform } from '../../types/diagnosis'
import { WaveformViewer } from '../WaveformViewer'
import { ENABLE_SAMPLE_PRESETS } from '../../config/features'

interface WaveformToolProps {
  waveform: UniversalWaveform | null
  manualMeasurements: ManualMeasurement[]
  onUploadCsv: (name: string, content: string, rawFile?: File) => void
  onLoadPresetWaveform: (kind: 'fault' | 'ok') => void
  onAddManualMeasurement: (item: Omit<ManualMeasurement, 'id'>) => void
  onRemoveManualMeasurement: (id: string) => void
}

export const WaveformTool: React.FC<WaveformToolProps> = ({
  waveform,
  manualMeasurements,
  onUploadCsv,
  onLoadPresetWaveform,
  onAddManualMeasurement,
  onRemoveManualMeasurement,
}) => {
  const csvRef = useRef<HTMLInputElement>(null)
  const [node, setNode] = useState('')
  const [metric, setMetric] = useState('')
  const [value, setValue] = useState('')
  const [unit, setUnit] = useState('V')

  const handleFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => onUploadCsv(file.name, String(reader.result || ''), file)
    reader.readAsText(file)
    e.target.value = ''
  }

  const handleAddManual = (e: React.FormEvent) => {
    e.preventDefault()
    if (!node.trim() || !value.trim()) return
    onAddManualMeasurement({
      node: node.trim(),
      metric: metric.trim() || '實測值',
      value: value.trim(),
      unit,
      instrument: '萬用表',
    })
    setNode('')
    setMetric('')
    setValue('')
  }

  return (
    <div className="space-y-8">
      {/* Upload & Preset Strip */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8F9FB] px-5 py-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-white text-[#374151] ring-1 ring-[#E5E7EB]">
            <FileSpreadsheet className="h-4 w-4" />
          </div>
          <div>
            <div className="text-sm font-semibold text-[#111827]">
              {waveform ? waveform.filename : '尚未載入示波器 / 邏輯分析儀 CSV'}
            </div>
            <div className="text-xs text-[#6B7280]">
              {waveform
                ? waveform.probe_hint
                : '支援任意 2–5 欄 CSV（自動辨識 I2C / CAN / MOSFET / 通用多通道）'}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={csvRef}
            type="file"
            accept=".csv,.txt,.vcd"
            className="hidden"
            onChange={handleFile}
          />
          <button
            type="button"
            onClick={() => csvRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#111827] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#1F2937]"
          >
            <Upload className="h-3.5 w-3.5" />
            <span>上傳 CSV</span>
          </button>

          {ENABLE_SAMPLE_PRESETS && (
            <>
              <button
                type="button"
                onClick={() => onLoadPresetWaveform('fault')}
                className="rounded-lg bg-white px-3 py-2 text-xs font-medium text-[#374151] ring-1 ring-[#D8DCE3] hover:bg-[#F3F4F6] hover:text-[#111827]"
              >
                載入故障波形
              </button>
              <button
                type="button"
                onClick={() => onLoadPresetWaveform('ok')}
                className="rounded-lg bg-white px-3 py-2 text-xs font-medium text-[#374151] ring-1 ring-[#D8DCE3] hover:bg-[#F3F4F6] hover:text-[#111827]"
              >
                載入正常對照
              </button>
            </>
          )}
        </div>
      </div>

      {/* Universal Waveform Canvas */}
      {waveform ? (
        <WaveformViewer waveform={waveform} />
      ) : (
        <div className="rounded-2xl bg-[#F8F9FB] px-8 py-14 text-center ring-1 ring-[#E5E7EB]">
          <p className="text-sm font-semibold text-[#111827]">
            通用多通道波形分析器（自動依問題切換指標）
          </p>
          <p className="mx-auto mt-1.5 max-w-md text-xs text-[#6B7280]">
            上傳 I2C、CAN、MOSFET 或一般類比訊號 CSV，系統會自動根據欄位與當前問題動態顯示對應通道、指標與標註區間。
          </p>
        </div>
      )}

      {/* Manual Multimeter Measurements (For students without oscilloscopes!) */}
      <section className="rounded-2xl bg-[#F8F9FB] p-6 ring-1 ring-[#E5E7EB]">
        <div className="mb-4">
          <h2 className="text-sm font-bold text-[#111827]">
            手動萬用表 / 儀器量測紀錄（會一併送交 AI 分析）
          </h2>
          <p className="mt-0.5 text-xs text-[#6B7280]">
            手邊沒有示波器也沒關係，直接填寫量到的電壓、阻值或電流，幫助系統縮小排查範圍。
          </p>
        </div>

        <form onSubmit={handleAddManual} className="mb-4 grid gap-2 sm:grid-cols-12">
          <input
            type="text"
            value={node}
            onChange={(e) => setNode(e.target.value)}
            placeholder="測點（例：TP7 Drain / CANH-CANL）"
            className="rounded-lg border border-[#D8DCE3] bg-white px-3 py-2 text-xs text-[#111827] focus:border-[#111827] focus:outline-none sm:col-span-4"
          />
          <input
            type="text"
            value={metric}
            onChange={(e) => setMetric(e.target.value)}
            placeholder="項目（例：導通壓降 V_DS）"
            className="rounded-lg border border-[#D8DCE3] bg-white px-3 py-2 text-xs text-[#111827] focus:border-[#111827] focus:outline-none sm:col-span-3"
          />
          <input
            type="text"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="數值"
            className="rounded-lg border border-[#D8DCE3] bg-white px-3 py-2 font-mono text-xs text-[#111827] focus:border-[#111827] focus:outline-none sm:col-span-2"
          />
          <select
            value={unit}
            onChange={(e) => setUnit(e.target.value)}
            className="rounded-lg border border-[#D8DCE3] bg-white px-2 py-2 font-mono text-xs text-[#111827] focus:border-[#111827] focus:outline-none sm:col-span-1"
          >
            <option value="V">V</option>
            <option value="mV">mV</option>
            <option value="Ω">Ω</option>
            <option value="kΩ">kΩ</option>
            <option value="mA">mA</option>
            <option value="A">A</option>
            <option value="kHz">kHz</option>
          </select>
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1 rounded-lg bg-[#111827] px-3 py-2 text-xs font-semibold text-white hover:bg-[#1F2937] sm:col-span-2"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>新增</span>
          </button>
        </form>

        {manualMeasurements.length > 0 && (
          <div className="divide-y divide-[#E5E7EB] rounded-xl border border-[#E5E7EB] bg-white px-4">
            {manualMeasurements.map((m) => (
              <div
                key={m.id}
                className="flex items-center justify-between py-2.5 text-xs"
              >
                <div className="flex flex-wrap items-center gap-3">
                  <span className="font-mono font-semibold text-[#111827]">
                    {m.node}
                  </span>
                  <span className="text-[#6B7280]">{m.metric}</span>
                  <span className="rounded bg-[#F3F4F6] px-2 py-0.5 font-mono font-semibold text-[#111827]">
                    {m.value} {m.unit}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => onRemoveManualMeasurement(m.id)}
                  className="text-[#9CA3AF] hover:text-[#B91C1C]"
                  title="刪除"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  )
}
