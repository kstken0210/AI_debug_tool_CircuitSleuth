import React, { useEffect, useState } from 'react'
import { ArrowLeft, CheckCircle2, XCircle, AlertTriangle } from 'lucide-react'
import { CalculatorContextSeed } from '../../types/diagnosis'

export type CalcId =
  | 'i2c'
  | 'can'
  | 'mosfet'
  | 'regulator'
  | 'led'
  | 'divider'
  | 'rc'
  | 'trace'
  | 'smd'
  | 'reactance'

type CalcCategory = 'all' | 'bus' | 'power' | 'pcb'

interface CalcCatalogItem {
  id: CalcId
  name: string
  category: Exclude<CalcCategory, 'all'>
  formula: string
  desc: string
  ref: string
}

const CATALOG: CalcCatalogItem[] = [
  {
    id: 'i2c',
    name: 'I2C 上拉與上升沿',
    category: 'bus',
    formula: 't_r ≈ 0.8473 · R_P · C_B',
    desc: '驗證上拉電阻與匯流排電容是否滿足 100k / 400k 規範與 3mA 灌電流上限。',
    ref: 'UM10204',
  },
  {
    id: 'can',
    name: 'CAN Bus 終端並聯阻抗',
    category: 'bus',
    formula: 'R_eq = 1 / Σ(1/R_i)',
    desc: '檢查匯流排兩端 120Ω 並聯等效阻抗（標準 60Ω），排除單端或多接錯誤。',
    ref: 'ISO 11898',
  },
  {
    id: 'rc',
    name: 'RC 低通濾波與時間常數',
    category: 'bus',
    formula: 'f_c = 1 / (2πRC)',
    desc: '計算截止頻率、時間常數 τ 與 10%–90% 階躍上升時間。',
    ref: '通用訊號',
  },
  {
    id: 'mosfet',
    name: 'MOSFET 導通損耗與驅動',
    category: 'power',
    formula: 'P_cond = I_D² · R_DS(on)',
    desc: '計算導通壓降、發熱功耗與估計結溫，檢查 V_GS 是否滿足邏輯電平驅動。',
    ref: '功率開關',
  },
  {
    id: 'regulator',
    name: 'LDO / 穩壓器回饋分壓',
    category: 'power',
    formula: 'V_out = V_ref (1 + R1/R2)',
    desc: '計算可調 LDO / Buck 輸出電壓與線性穩壓器散熱功耗。',
    ref: 'KiCad Regulators',
  },
  {
    id: 'led',
    name: 'LED 限流電阻與功率',
    category: 'power',
    formula: 'R = (V_in - V_f) / I_f',
    desc: '計算限流電阻阻值、消耗功率與建議 SMD 封裝（0603 / 0805 / 1206）。',
    ref: '基礎電路',
  },
  {
    id: 'divider',
    name: '電阻分壓與歐姆定律',
    category: 'power',
    formula: 'V_out = V_in · R2 / (R1+R2)',
    desc: '快速計算 ADC 採樣分壓輸出電壓、靜態分壓電流與電阻功率。',
    ref: '基礎電路',
  },
  {
    id: 'trace',
    name: 'PCB 走線寬度與載流',
    category: 'pcb',
    formula: 'IPC-2221: I = k · ΔT^0.44 · A^0.725',
    desc: '依電流、銅厚（1oz / 2oz）與容許溫升算出外層與內層所需最小線寬。',
    ref: 'KiCad / Saturn PCB',
  },
  {
    id: 'smd',
    name: 'SMD 電阻絲印解碼',
    category: 'pcb',
    formula: '472 → 4.7kΩ · 4R7 → 4.7Ω',
    desc: '輸入 3 碼、4 碼或 R 標記法 SMD 絲印，即時解碼實際阻值。',
    ref: 'KiCad Color/SMD',
  },
  {
    id: 'reactance',
    name: '容抗 / 感抗與 LC 諧振',
    category: 'pcb',
    formula: 'X_C = 1/(2πfC) · X_L = 2πfL',
    desc: '計算指定頻率下的電抗值、LC 諧振頻率，附 IPC-2221 電氣間距速查。',
    ref: 'Saturn PCB',
  },
]

interface CalculatorToolProps {
  recommendedCalcId?: string
  requestedCalcId?: string | null
  contextSeed?: CalculatorContextSeed
  customRpOverride?: number | null
  onClearRequested?: () => void
}

export const CalculatorTool: React.FC<CalculatorToolProps> = ({
  recommendedCalcId,
  requestedCalcId,
  contextSeed,
  customRpOverride,
  onClearRequested,
}) => {
  const [selectedCalc, setSelectedCalc] = useState<CalcId | null>(null)
  const [category, setCategory] = useState<CalcCategory>('all')
  const [activeRpOverride, setActiveRpOverride] = useState<number | null>(null)

  // Jump straight into a specific calculator when triggered from Diagnosis / Copilot
  useEffect(() => {
    if (requestedCalcId && CATALOG.some((c) => c.id === requestedCalcId)) {
      setSelectedCalc(requestedCalcId as CalcId)
      if (customRpOverride !== undefined && customRpOverride !== null) {
        setActiveRpOverride(customRpOverride)
      } else {
        setActiveRpOverride(null)
      }
      onClearRequested?.()
    }
  }, [requestedCalcId, customRpOverride, onClearRequested])

  if (!selectedCalc) {
    const filtered =
      category === 'all'
        ? CATALOG
        : CATALOG.filter((c) => c.category === category)

    return (
      <div className="space-y-6">
        {/* Category Filter Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-1.5 rounded-xl bg-[#F1F3F6] p-1">
            {(
              [
                { id: 'all', label: `全部 (${CATALOG.length})` },
                { id: 'bus', label: '匯流排與訊號' },
                { id: 'power', label: '功率與類比' },
                { id: 'pcb', label: 'PCB 與元件' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setCategory(tab.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                  category === tab.id
                    ? 'bg-white font-semibold text-[#111827] shadow-xs'
                    : 'text-[#6B7280] hover:text-[#111827]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <span className="text-xs text-[#6B7280]">
            參考 KiCad PCB Calculator 與 Saturn PCB Toolkit 常用項目
          </span>
        </div>

        {/* Clean Calculator Hub Grid */}
        <div className="grid gap-3.5 sm:grid-cols-2">
          {filtered.map((item) => {
            const isRecommended = item.id === recommendedCalcId
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSelectedCalc(item.id)}
                className={`group flex flex-col justify-between rounded-xl border p-5 text-left transition-all ${
                  isRecommended
                    ? 'border-[#111827] bg-[#F8F9FB] ring-1 ring-[#111827]'
                    : 'border-[#E5E7EB] bg-white hover:border-[#9CA3AF] hover:bg-[#FAFBFC]'
                }`}
              >
                <div>
                  <div className="mb-1.5 flex items-center justify-between gap-2">
                    <span className="text-sm font-bold text-[#111827]">
                      {item.name}
                    </span>
                    {isRecommended ? (
                      <span className="rounded bg-[#111827] px-2 py-0.5 text-[10px] font-semibold text-white">
                        與本案相關
                      </span>
                    ) : (
                      <span className="rounded bg-[#F3F4F6] px-2 py-0.5 font-mono text-[10px] text-[#6B7280]">
                        {item.ref}
                      </span>
                    )}
                  </div>
                  <p className="text-xs leading-relaxed text-[#4B5563]">
                    {item.desc}
                  </p>
                </div>

                <div className="mt-4 flex items-center justify-between border-t border-[#EFEFEF] pt-3">
                  <code className="font-mono text-[11px] text-[#6B7280]">
                    {item.formula}
                  </code>
                  <span className="text-xs font-medium text-[#2563EB] group-hover:underline">
                    開啟 →
                  </span>
                </div>
              </button>
            )
          })}
        </div>
      </div>
    )
  }

  const meta = CATALOG.find((c) => c.id === selectedCalc)!

  return (
    <div className="space-y-6">
      {/* Sub-calculator Header Breadcrumb */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#EAECEF] pb-4">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => setSelectedCalc(null)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#F3F4F6] px-3 py-1.5 text-xs font-medium text-[#374151] hover:bg-[#E5E7EB] hover:text-[#111827]"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>全部計算器</span>
          </button>
          <div>
            <h2 className="text-base font-bold text-[#111827]">{meta.name}</h2>
            <code className="font-mono text-[11px] text-[#6B7280]">
              {meta.formula}
            </code>
          </div>
        </div>
        <span className="rounded bg-[#F3F4F6] px-2.5 py-1 font-mono text-[11px] text-[#4B5563]">
          {meta.ref}
        </span>
      </div>

      {/* Render Active Calculator */}
      {selectedCalc === 'i2c' && (
        <I2cCalc seed={contextSeed?.i2c} sourceLabel={contextSeed?.sourceLabel} rpOverride={activeRpOverride} />
      )}
      {selectedCalc === 'can' && (
        <CanCalc seed={contextSeed?.can} sourceLabel={contextSeed?.sourceLabel} />
      )}
      {selectedCalc === 'mosfet' && (
        <MosfetCalc seed={contextSeed?.mosfet} sourceLabel={contextSeed?.sourceLabel} />
      )}
      {selectedCalc === 'regulator' && <RegulatorCalc />}
      {selectedCalc === 'led' && <LedCalc />}
      {selectedCalc === 'divider' && <DividerCalc />}
      {selectedCalc === 'rc' && <RcCalc />}
      {selectedCalc === 'trace' && <TraceWidthCalc />}
      {selectedCalc === 'smd' && <SmdDecodeCalc />}
      {selectedCalc === 'reactance' && <ReactanceCalc />}
    </div>
  )
}

/* ========================================================================== */
/* Shared tiny UI helper                                                      */
/* ========================================================================== */

const StatusRow: React.FC<{ label: string; pass: boolean; text?: string }> = ({
  label,
  pass,
  text,
}) => (
  <div className="flex items-center justify-between rounded-lg bg-white px-3.5 py-2.5 text-xs ring-1 ring-[#E5E7EB]">
    <span className="font-medium text-[#374151]">{label}</span>
    <span
      className={`inline-flex items-center gap-1 rounded px-2 py-0.5 font-mono text-[11px] font-semibold ${
        pass ? 'bg-[#ECFDF5] text-[#047857]' : 'bg-[#FEF2F2] text-[#B91C1C]'
      }`}
    >
      {pass ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
      {text || (pass ? 'PASS' : 'FAIL')}
    </span>
  </div>
)

/* ========================================================================== */
/* 1. I2C Pull-Up & Rise Time                                                 */
/* ========================================================================== */
const I2cCalc: React.FC<{
  seed?: CalculatorContextSeed['i2c']
  sourceLabel?: string
  rpOverride?: number | null
}> = ({ seed, sourceLabel, rpOverride }) => {
  const [rp, setRp] = useState(rpOverride ?? seed?.rpKohm ?? 4.7)
  const [cb, setCb] = useState(seed?.cbPf ?? 100)
  const [vcc, setVcc] = useState(seed?.vcc ?? 3.3)

  useEffect(() => {
    if (rpOverride !== null && rpOverride !== undefined) {
      setRp(rpOverride)
    } else if (seed) {
      setRp(seed.rpKohm)
      setCb(seed.cbPf)
      setVcc(seed.vcc)
    }
  }, [seed, rpOverride])

  const trNs = Math.round(0.8473 * rp * cb)
  const iolMa = Number((vcc / rp).toFixed(2))

  return (
    <div className="space-y-5">
      {seed && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-[#F8F9FB] px-4 py-3 text-xs ring-1 ring-[#E5E7EB]">
          <span className="text-[#374151]">
            已帶入目前專案參數：<strong>{sourceLabel || 'Zone A I2C'}</strong>
            {rpOverride !== null && rpOverride !== undefined
              ? `（試算覆蓋為 ${rpOverride} kΩ）`
              : `（${seed.rpKohm} kΩ / ${seed.cbPf} pF）`}
          </span>
          <button
            type="button"
            onClick={() => {
              setRp(seed.recommendedRpKohm)
              setCb(seed.recommendedCbPf)
            }}
            className="rounded-lg bg-[#111827] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#1F2937]"
          >
            套用建議修復值 ({seed.recommendedRpKohm}kΩ / {seed.recommendedCbPf}pF)
          </button>
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        {[
          { l: '故障 47kΩ / 470pF', r: 47, c: 470 },
          { l: '常見 10kΩ / 100pF', r: 10, c: 100 },
          { l: '標準 4.7kΩ / 100pF', r: 4.7, c: 100 },
          { l: '快速 2.2kΩ / 100pF', r: 2.2, c: 100 },
        ].map((p) => (
          <button
            key={p.l}
            type="button"
            onClick={() => {
              setRp(p.r)
              setCb(p.c)
            }}
            className="rounded-lg bg-[#F3F4F6] px-3 py-1.5 text-xs font-medium text-[#374151] hover:bg-[#E5E7EB]"
          >
            {p.l}
          </button>
        ))}
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <div className="space-y-5 rounded-xl bg-white p-5 ring-1 ring-[#E5E7EB]">
          <div>
            <div className="mb-1.5 flex justify-between text-xs font-semibold">
              <span>上拉電阻 R_P (kΩ)</span>
              <span className="font-mono">{rp} kΩ</span>
            </div>
            <input type="range" min={1} max={68} step={0.1} value={rp} onChange={(e) => setRp(Number(e.target.value))} className="w-full accent-[#111827]" />
          </div>
          <div>
            <div className="mb-1.5 flex justify-between text-xs font-semibold">
              <span>匯流排總電容 C_B (pF)</span>
              <span className="font-mono">{cb} pF</span>
            </div>
            <input type="range" min={20} max={500} step={10} value={cb} onChange={(e) => setCb(Number(e.target.value))} className="w-full accent-[#111827]" />
          </div>
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold">供電 V_CC：</span>
            {[3.3, 5.0].map((v) => (
              <button key={v} type="button" onClick={() => setVcc(v)} className={`rounded-md px-3 py-1 font-mono text-xs font-semibold ${vcc === v ? 'bg-[#111827] text-white' : 'bg-[#F3F4F6] text-[#374151]'}`}>
                {v.toFixed(1)}V
              </button>
            ))}
          </div>
        </div>

        <div className="space-y-4 rounded-xl bg-[#F8F9FB] p-5 ring-1 ring-[#E5E7EB]">
          <div>
            <div className="text-xs text-[#6B7280]">估算上升時間 t_r</div>
            <div className="mt-1 font-mono text-3xl font-bold text-[#111827]">
              {trNs.toLocaleString()} <span className="text-base font-medium text-[#6B7280]">ns</span>
            </div>
            <div className="font-mono text-xs text-[#6B7280]">灌電流 I_OL ≈ {iolMa} mA</div>
          </div>
          <div className="space-y-2">
            <StatusRow label="Standard Mode (100 kHz ≤ 1000 ns)" pass={trNs <= 1000} />
            <StatusRow label="Fast Mode (400 kHz ≤ 300 ns)" pass={trNs <= 300} />
            <StatusRow label="灌電流安全 (≤ 3.0 mA)" pass={iolMa <= 3.0} />
          </div>
        </div>
      </div>
    </div>
  )
}

/* ========================================================================== */
/* 2. CAN Bus Termination                                                     */
/* ========================================================================== */
const CanCalc: React.FC<{
  seed?: CalculatorContextSeed['can']
  sourceLabel?: string
}> = ({ seed, sourceLabel }) => {
  const [count, setCount] = useState(seed?.count ?? 2)
  const [rEach, setREach] = useState(seed?.rEach ?? 120)

  useEffect(() => {
    if (seed) {
      setCount(seed.count)
      setREach(seed.rEach)
    }
  }, [seed])

  const req = count === 0 ? Infinity : Number((rEach / count).toFixed(1))
  const isOk = req >= 54 && req <= 66

  return (
    <div className="space-y-5">
      {seed && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-[#F8F9FB] px-4 py-3 text-xs ring-1 ring-[#E5E7EB]">
          <span className="text-[#374151]">
            已帶入目前專案參數：<strong>{sourceLabel || 'Zone C CAN'}</strong>（目前 {seed.count} 顆終端電阻）
          </span>
          <button
            type="button"
            onClick={() => setCount(seed.recommendedCount)}
            className="rounded-lg bg-[#111827] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#1F2937]"
          >
            套用建議修復值 ({seed.recommendedCount} × 120Ω)
          </button>
        </div>
      )}
      <div className="grid gap-6 md:grid-cols-2">
      <div className="space-y-5 rounded-xl bg-white p-5 ring-1 ring-[#E5E7EB]">
        <div>
          <div className="mb-2 text-xs font-semibold">匯流排上接入的終端電阻數量</div>
          <div className="grid grid-cols-4 gap-2">
            {[0, 1, 2, 3].map((n) => (
              <button
                key={n}
                type="button"
                onClick={() => setCount(n)}
                className={`rounded-lg py-2 font-mono text-xs font-semibold ${count === n ? 'bg-[#111827] text-white' : 'bg-[#F3F4F6] text-[#374151]'}`}
              >
                {n} 顆
              </button>
            ))}
          </div>
        </div>
        <div>
          <label className="mb-1.5 block text-xs font-semibold">單顆電阻阻值（Ω）</label>
          <input type="number" value={rEach} onChange={(e) => setREach(Math.max(1, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-2 font-mono text-sm" />
        </div>
      </div>

      <div className="space-y-4 rounded-xl bg-[#F8F9FB] p-5 ring-1 ring-[#E5E7EB]">
        <div>
          <div className="text-xs text-[#6B7280]">斷電萬用表量測等效電阻 R_eq (CANH–CANL)</div>
          <div className="mt-1 font-mono text-3xl font-bold text-[#111827]">
            {Number.isFinite(req) ? `${req} Ω` : 'OPEN (∞)'}
          </div>
        </div>
        <StatusRow
          label="ISO 11898 標準範圍 (54–66 Ω)"
          pass={isOk}
          text={count === 0 ? '缺終端' : count === 1 ? '少一端' : count > 2 ? '過重載' : '60Ω 正常'}
        />
      </div>
      </div>
    </div>
  )
}

/* ========================================================================== */
/* 3. MOSFET Conduction Loss & Gate Drive                                     */
/* ========================================================================== */
const MosfetCalc: React.FC<{
  seed?: CalculatorContextSeed['mosfet']
  sourceLabel?: string
}> = ({ seed, sourceLabel }) => {
  const [idA, setIdA] = useState(seed?.idA ?? 1.5)
  const [rdsMohm, setRdsMohm] = useState(seed?.rdsMohm ?? 44)
  const [vgsDrive, setVgsDrive] = useState(seed?.vgsDrive ?? 3.3)
  const [vgsRated, setVgsRated] = useState(seed?.vgsRated ?? 10)
  const [rthJa, setRthJa] = useState(62)

  useEffect(() => {
    if (seed) {
      setIdA(seed.idA)
      setRdsMohm(seed.rdsMohm)
      setVgsDrive(seed.vgsDrive)
      setVgsRated(seed.vgsRated)
    }
  }, [seed])

  const underDriven = vgsDrive < vgsRated
  const effectiveRdsOhm = (rdsMohm / 1000) * (underDriven ? 25 : 1)
  const pCond = Number((idA * idA * effectiveRdsOhm).toFixed(2))
  const vdsDrop = Number((idA * effectiveRdsOhm).toFixed(2))
  const tjEst = Math.round(25 + pCond * rthJa)

  return (
    <div className="space-y-5">
      {seed && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-[#F8F9FB] px-4 py-3 text-xs ring-1 ring-[#E5E7EB]">
          <span className="text-[#374151]">
            已帶入目前專案參數：<strong>{sourceLabel || 'Zone D MOSFET'}</strong>（V_GS={seed.vgsDrive}V / 規格 {seed.vgsRated}V）
          </span>
          <button
            type="button"
            onClick={() => {
              setVgsRated(seed.recommendedVgsRated)
              setRdsMohm(seed.recommendedRdsMohm)
            }}
            className="rounded-lg bg-[#111827] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#1F2937]"
          >
            套用邏輯電平 AO3400A
          </button>
        </div>
      )}
      <div className="grid gap-6 md:grid-cols-2">
      <div className="space-y-4 rounded-xl bg-white p-5 ring-1 ring-[#E5E7EB]">
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="mb-1 block text-xs font-semibold">負載電流 I_D (A)</label>
            <input type="number" step="0.1" value={idA} onChange={(e) => setIdA(Math.max(0, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
          </div>
          <div>
            <label className="mb-1 block text-xs font-semibold">額定 R_DS(on) (mΩ)</label>
            <input type="number" value={rdsMohm} onChange={(e) => setRdsMohm(Math.max(1, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
          </div>
          <div>
            <label className="mb-1 block text-xs font-semibold">實際驅動 V_GS (V)</label>
            <input type="number" step="0.1" value={vgsDrive} onChange={(e) => setVgsDrive(Math.max(0, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
          </div>
          <div>
            <label className="mb-1 block text-xs font-semibold">規格保證 V_GS (V)</label>
            <input type="number" step="0.5" value={vgsRated} onChange={(e) => setVgsRated(Math.max(1, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
          </div>
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold">熱阻 R_θJA (°C/W，TO-220 無散熱片約 62)</label>
          <input type="number" value={rthJa} onChange={(e) => setRthJa(Math.max(1, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
      </div>

      <div className="space-y-3 rounded-xl bg-[#F8F9FB] p-5 ring-1 ring-[#E5E7EB]">
        {underDriven && (
          <div className="flex items-start gap-2 rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-xs text-[#B91C1C]">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>實際驅動 {vgsDrive}V 低於 Datasheet 保證條件 {vgsRated}V！元件可能停在線性半導通區導致急劇發熱。</span>
          </div>
        )}
        <div className="grid grid-cols-2 gap-3">
          <div className="rounded-lg bg-white p-3 ring-1 ring-[#E5E7EB]">
            <div className="text-[11px] text-[#6B7280]">導通損耗 P_cond</div>
            <div className="mt-0.5 font-mono text-xl font-bold text-[#111827]">{pCond} W</div>
          </div>
          <div className="rounded-lg bg-white p-3 ring-1 ring-[#E5E7EB]">
            <div className="text-[11px] text-[#6B7280]">導通壓降 V_DS</div>
            <div className="mt-0.5 font-mono text-xl font-bold text-[#111827]">{vdsDrop} V</div>
          </div>
        </div>
        <StatusRow label="V_GS 滿足規格書導通條件" pass={!underDriven} />
        <StatusRow label={`估計結溫 T_j ≈ ${tjEst}°C (室溫 25°C)`} pass={tjEst < 110} />
      </div>
      </div>
    </div>
  )
}

/* ========================================================================== */
/* 4. LDO / Regulator Feedback (KiCad Regulators)                             */
/* ========================================================================== */
const RegulatorCalc: React.FC = () => {
  const [vRef, setVRef] = useState(1.25)
  const [r1, setR1] = useState(10)
  const [r2, setR2] = useState(6.04)
  const [vIn, setVIn] = useState(5.0)
  const [iLoadMa, setILoadMa] = useState(250)

  const vOut = Number((vRef * (1 + r1 / Math.max(0.01, r2))).toFixed(2))
  const pDissW = Number((Math.max(0, vIn - vOut) * (iLoadMa / 1000)).toFixed(2))

  return (
    <div className="grid gap-6 md:grid-cols-2">
      <div className="grid grid-cols-2 gap-3 rounded-xl bg-white p-5 ring-1 ring-[#E5E7EB]">
        <div>
          <label className="mb-1 block text-xs font-semibold">V_ref (V，如 1.25 / 0.8)</label>
          <input type="number" step="0.05" value={vRef} onChange={(e) => setVRef(Number(e.target.value))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold">輸入電壓 V_in (V)</label>
          <input type="number" step="0.1" value={vIn} onChange={(e) => setVIn(Number(e.target.value))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold">上回饋電阻 R1 (kΩ)</label>
          <input type="number" step="0.1" value={r1} onChange={(e) => setR1(Number(e.target.value))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold">下回饋電阻 R2 (kΩ)</label>
          <input type="number" step="0.1" value={r2} onChange={(e) => setR2(Number(e.target.value))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
        <div className="col-span-2">
          <label className="mb-1 block text-xs font-semibold">負載電流 I_load (mA)</label>
          <input type="number" value={iLoadMa} onChange={(e) => setILoadMa(Number(e.target.value))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
      </div>

      <div className="space-y-4 rounded-xl bg-[#F8F9FB] p-5 ring-1 ring-[#E5E7EB]">
        <div>
          <div className="text-xs text-[#6B7280]">計算輸出電壓 V_out</div>
          <div className="mt-1 font-mono text-3xl font-bold text-[#111827]">{vOut} V</div>
          <div className="mt-1 font-mono text-xs text-[#6B7280]">LDO 線性壓差散熱功耗：{pDissW} W</div>
        </div>
        <StatusRow label="輸入電壓高於輸出 (V_in > V_out)" pass={vIn > vOut} />
        <StatusRow label="無散熱片功耗安全 (< 0.8 W)" pass={pDissW < 0.8} />
      </div>
    </div>
  )
}

/* ========================================================================== */
/* 5. LED Current-Limiting Resistor                                           */
/* ========================================================================== */
const LedCalc: React.FC = () => {
  const [vIn, setVIn] = useState(3.3)
  const [vF, setVF] = useState(2.0)
  const [iMa, setIMa] = useState(10)

  const rOhm = Math.max(0, Math.round(((vIn - vF) / Math.max(0.1, iMa)) * 1000))
  const pMw = Math.max(0, Number(((vIn - vF) * iMa).toFixed(1)))
  const pkg = pMw < 50 ? '0603 (1/10W)' : pMw < 100 ? '0805 (1/8W)' : '1206 (1/4W)'

  return (
    <div className="grid gap-6 md:grid-cols-2">
      <div className="space-y-4 rounded-xl bg-white p-5 ring-1 ring-[#E5E7EB]">
        <div>
          <label className="mb-1 block text-xs font-semibold">電源電壓 V_in (V)</label>
          <input type="number" step="0.1" value={vIn} onChange={(e) => setVIn(Number(e.target.value))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold">LED 順向壓降 V_f (V，紅約 2.0V / 藍白約 3.0V)</label>
          <input type="number" step="0.1" value={vF} onChange={(e) => setVF(Number(e.target.value))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold">目標電流 I_f (mA)</label>
          <input type="number" value={iMa} onChange={(e) => setIMa(Number(e.target.value))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
      </div>

      <div className="space-y-3 rounded-xl bg-[#F8F9FB] p-5 ring-1 ring-[#E5E7EB]">
        <div className="text-xs text-[#6B7280]">所需限流電阻</div>
        <div className="font-mono text-3xl font-bold text-[#111827]">{rOhm} Ω</div>
        <div className="font-mono text-xs text-[#6B7280]">電阻消耗功率：{pMw} mW · 建議封裝：{pkg}</div>
        <StatusRow label="電源高於 LED 導通電壓" pass={vIn > vF} />
      </div>
    </div>
  )
}

/* ========================================================================== */
/* 6. Voltage Divider & Ohm's Law                                             */
/* ========================================================================== */
const DividerCalc: React.FC = () => {
  const [vIn, setVIn] = useState(12)
  const [r1, setR1] = useState(30)
  const [r2, setR2] = useState(10)
  const vOut = Number((vIn * (r2 / Math.max(0.01, r1 + r2))).toFixed(3))
  const iMa = Number((vIn / Math.max(0.01, r1 + r2)).toFixed(3))

  return (
    <div className="grid gap-6 md:grid-cols-2">
      <div className="space-y-4 rounded-xl bg-white p-5 ring-1 ring-[#E5E7EB]">
        <div>
          <label className="mb-1 block text-xs font-semibold">輸入電壓 V_in (V)</label>
          <input type="number" step="0.1" value={vIn} onChange={(e) => setVIn(Number(e.target.value))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="mb-1 block text-xs font-semibold">上電阻 R1 (kΩ)</label>
            <input type="number" step="0.1" value={r1} onChange={(e) => setR1(Number(e.target.value))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
          </div>
          <div>
            <label className="mb-1 block text-xs font-semibold">下電阻 R2 (kΩ)</label>
            <input type="number" step="0.1" value={r2} onChange={(e) => setR2(Number(e.target.value))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
          </div>
        </div>
      </div>

      <div className="space-y-3 rounded-xl bg-[#F8F9FB] p-5 ring-1 ring-[#E5E7EB]">
        <div className="text-xs text-[#6B7280]">分壓輸出 V_out</div>
        <div className="font-mono text-3xl font-bold text-[#111827]">{vOut} V</div>
        <div className="font-mono text-xs text-[#6B7280]">靜態電流：{iMa} mA · 總功耗：{(vIn * iMa).toFixed(2)} mW</div>
        <StatusRow label="符合 ESP32 3.3V ADC 安全範圍" pass={vOut <= 3.3} />
      </div>
    </div>
  )
}

/* ========================================================================== */
/* 7. RC Low-Pass Filter & Time Constant                                      */
/* ========================================================================== */
const RcCalc: React.FC = () => {
  const [rKohm, setRKohm] = useState(10)
  const [cNf, setCNf] = useState(10)
  const tauUs = Number((rKohm * cNf).toFixed(2))
  const fcHz = Math.round(1 / (2 * Math.PI * (rKohm * 1e3) * (cNf * 1e-9)))
  const riseUs = Number((2.197 * tauUs).toFixed(2))

  return (
    <div className="grid gap-6 md:grid-cols-2">
      <div className="space-y-4 rounded-xl bg-white p-5 ring-1 ring-[#E5E7EB]">
        <div>
          <label className="mb-1 block text-xs font-semibold">電阻 R (kΩ)</label>
          <input type="number" step="0.1" value={rKohm} onChange={(e) => setRKohm(Math.max(0.001, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold">電容 C (nF)</label>
          <input type="number" step="0.1" value={cNf} onChange={(e) => setCNf(Math.max(0.001, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 rounded-xl bg-[#F8F9FB] p-5 ring-1 ring-[#E5E7EB]">
        <div>
          <div className="text-xs text-[#6B7280]">-3dB 截止頻率 f_c</div>
          <div className="font-mono text-2xl font-bold text-[#111827]">
            {fcHz >= 1000 ? `${(fcHz / 1000).toFixed(2)} kHz` : `${fcHz} Hz`}
          </div>
        </div>
        <div className="flex gap-6 font-mono text-xs text-[#374151]">
          <span>時間常數 τ = {tauUs} µs</span>
          <span>10%–90% 上升 = {riseUs} µs</span>
        </div>
      </div>
    </div>
  )
}

/* ========================================================================== */
/* 8. PCB Trace Width (IPC-2221 — KiCad & Saturn PCB core tool)               */
/* ========================================================================== */
const TraceWidthCalc: React.FC = () => {
  const [currentA, setCurrentA] = useState(2.0)
  const [tempRiseC, setTempRiseC] = useState(10)
  const [copperOz, setCopperOz] = useState(1)

  // IPC-2221: Area [mils^2] = (I / (k * dT^0.44))^(1/0.725)
  // k = 0.048 (external), 0.024 (internal); 1 oz copper thickness = 1.378 mil
  const thicknessMil = copperOz * 1.378
  const calcWidth = (k: number) => {
    const areaMil2 = Math.pow(
      currentA / (k * Math.pow(Math.max(1, tempRiseC), 0.44)),
      1 / 0.725
    )
    const widthMil = areaMil2 / thicknessMil
    return { mil: widthMil.toFixed(1), mm: (widthMil * 0.0254).toFixed(2) }
  }
  const ext = calcWidth(0.048)
  const intl = calcWidth(0.024)

  return (
    <div className="grid gap-6 md:grid-cols-2">
      <div className="space-y-4 rounded-xl bg-white p-5 ring-1 ring-[#E5E7EB]">
        <div>
          <label className="mb-1 block text-xs font-semibold">通過電流 I (A)</label>
          <input type="number" step="0.1" value={currentA} onChange={(e) => setCurrentA(Math.max(0.05, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold">容許溫升 ΔT (°C，常用 10°C)</label>
          <input type="number" value={tempRiseC} onChange={(e) => setTempRiseC(Math.max(1, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold">銅厚：</span>
          {[1, 2].map((oz) => (
            <button key={oz} type="button" onClick={() => setCopperOz(oz)} className={`rounded-md px-3 py-1 font-mono text-xs font-semibold ${copperOz === oz ? 'bg-[#111827] text-white' : 'bg-[#F3F4F6] text-[#374151]'}`}>
              {oz} oz
            </button>
          ))}
        </div>
      </div>

      <div className="space-y-3 rounded-xl bg-[#F8F9FB] p-5 ring-1 ring-[#E5E7EB]">
        <div className="rounded-lg bg-white p-3.5 ring-1 ring-[#E5E7EB]">
          <div className="text-xs text-[#6B7280]">外層最小走線寬度（Top / Bottom）</div>
          <div className="mt-1 font-mono text-2xl font-bold text-[#111827]">
            {ext.mm} mm <span className="text-sm font-medium text-[#6B7280]">({ext.mil} mil)</span>
          </div>
        </div>
        <div className="rounded-lg bg-white p-3.5 ring-1 ring-[#E5E7EB]">
          <div className="text-xs text-[#6B7280]">內層最小走線寬度（Inner Layer）</div>
          <div className="mt-1 font-mono text-2xl font-bold text-[#111827]">
            {intl.mm} mm <span className="text-sm font-medium text-[#6B7280]">({intl.mil} mil)</span>
          </div>
        </div>
      </div>
    </div>
  )
}

/* ========================================================================== */
/* 9. SMD Resistor Code Decoder (KiCad Color/SMD Utility)                     */
/* ========================================================================== */
function decodeSmd(raw: string): string {
  const s = raw.trim().toUpperCase()
  if (!s) return '-'
  if (s === '0' || s === '000' || s === '0000') return '0 Ω（跨接跳線電阻）'
  if (s.includes('R')) {
    const val = Number(s.replace('R', '.'))
    return Number.isNaN(val) ? '格式無法辨識' : `${val} Ω`
  }
  if (/^\d{3}$/.test(s)) {
    const val = Number(s.slice(0, 2)) * Math.pow(10, Number(s[2]))
    return formatOhm(val)
  }
  if (/^\d{4}$/.test(s)) {
    const val = Number(s.slice(0, 3)) * Math.pow(10, Number(s[3]))
    return formatOhm(val)
  }
  return '支援 3 碼 (472)、4 碼 (1002) 或 R 標記 (4R7)'
}

function formatOhm(val: number): string {
  if (val >= 1e6) return `${(val / 1e6).toFixed(2).replace(/\.00$/, '')} MΩ`
  if (val >= 1e3) return `${(val / 1e3).toFixed(2).replace(/\.00$/, '')} kΩ`
  return `${val} Ω`
}

const SmdDecodeCalc: React.FC = () => {
  const [code, setCode] = useState('472')
  return (
    <div className="grid gap-6 md:grid-cols-2">
      <div className="space-y-4 rounded-xl bg-white p-5 ring-1 ring-[#E5E7EB]">
        <div>
          <label className="mb-1.5 block text-xs font-semibold">輸入 SMD 電阻絲印代碼</label>
          <input
            type="text"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            placeholder="例：472、103、4701、4R7"
            className="w-full rounded-lg border border-[#D8DCE3] px-3 py-2 font-mono text-base uppercase"
          />
        </div>
        <div className="flex flex-wrap gap-1.5">
          {['472', '103', '473', '121', '1002', '4R7', '000'].map((ex) => (
            <button key={ex} type="button" onClick={() => setCode(ex)} className="rounded bg-[#F3F4F6] px-2.5 py-1 font-mono text-xs text-[#374151] hover:bg-[#E5E7EB]">
              {ex}
            </button>
          ))}
        </div>
      </div>

      <div className="flex flex-col justify-center rounded-xl bg-[#F8F9FB] p-6 ring-1 ring-[#E5E7EB]">
        <div className="text-xs text-[#6B7280]">解碼阻值</div>
        <div className="mt-1 font-mono text-3xl font-bold text-[#111827]">
          {decodeSmd(code)}
        </div>
      </div>
    </div>
  )
}

/* ========================================================================== */
/* 10. Reactance (X_C / X_L) & IPC-2221 Clearance Quick Reference             */
/* ========================================================================== */
const ReactanceCalc: React.FC = () => {
  const [freqKhz, setFreqKhz] = useState(100)
  const [capNf, setCapNf] = useState(100)
  const [indUh, setIndUh] = useState(10)

  const f = Math.max(0.001, freqKhz) * 1e3
  const xc = 1 / (2 * Math.PI * f * (capNf * 1e-9))
  const xl = 2 * Math.PI * f * (indUh * 1e-6)
  const f0Khz = 1 / (2 * Math.PI * Math.sqrt(capNf * 1e-9 * (indUh * 1e-6))) / 1e3

  return (
    <div className="grid gap-6 md:grid-cols-2">
      <div className="space-y-3 rounded-xl bg-white p-5 ring-1 ring-[#E5E7EB]">
        <div>
          <label className="mb-1 block text-xs font-semibold">頻率 f (kHz)</label>
          <input type="number" value={freqKhz} onChange={(e) => setFreqKhz(Math.max(0.1, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="mb-1 block text-xs font-semibold">電容 C (nF)</label>
            <input type="number" value={capNf} onChange={(e) => setCapNf(Math.max(0.01, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
          </div>
          <div>
            <label className="mb-1 block text-xs font-semibold">電感 L (µH)</label>
            <input type="number" value={indUh} onChange={(e) => setIndUh(Math.max(0.01, Number(e.target.value)))} className="w-full rounded-lg border border-[#D8DCE3] px-3 py-1.5 font-mono text-sm" />
          </div>
        </div>
      </div>

      <div className="space-y-3 rounded-xl bg-[#F8F9FB] p-5 font-mono text-xs ring-1 ring-[#E5E7EB]">
        <div className="flex justify-between rounded-lg bg-white px-3.5 py-2.5 ring-1 ring-[#E5E7EB]">
          <span className="text-[#6B7280]">容抗 X_C</span>
          <strong className="text-[#111827]">{xc.toFixed(2)} Ω</strong>
        </div>
        <div className="flex justify-between rounded-lg bg-white px-3.5 py-2.5 ring-1 ring-[#E5E7EB]">
          <span className="text-[#6B7280]">感抗 X_L</span>
          <strong className="text-[#111827]">{xl.toFixed(2)} Ω</strong>
        </div>
        <div className="flex justify-between rounded-lg bg-white px-3.5 py-2.5 ring-1 ring-[#E5E7EB]">
          <span className="text-[#6B7280]">LC 諧振頻率 f_0</span>
          <strong className="text-[#111827]">{f0Khz.toFixed(1)} kHz</strong>
        </div>
        <div className="text-[11px] font-sans text-[#6B7280]">
          IPC-2221 外部塗層安全間距速查：0–15V ≥ 0.1 mm · 16–30V ≥ 0.1 mm · 31–50V ≥ 0.13 mm · 51–100V ≥ 0.13 mm
        </div>
      </div>
    </div>
  )
}
