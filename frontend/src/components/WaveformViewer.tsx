import React, { useMemo, useState } from 'react'
import { UniversalWaveform } from '../types/diagnosis'

interface WaveformViewerProps {
  waveform: UniversalWaveform
}

export const WaveformViewer: React.FC<WaveformViewerProps> = ({ waveform }) => {
  const [showOverlay, setShowOverlay] = useState(false)
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  const W = 820
  const padL = 78
  const padR = 20
  const padTop = 28
  const channelH = 98
  const tokenStripH = waveform.decoded_tokens ? 24 : 0
  const H =
    padTop +
    waveform.channels.length * channelH +
    tokenStripH +
    26

  const maxT = waveform.time_us[waveform.time_us.length - 1] || 100
  const mapX = (t: number) => padL + (t / maxT) * (W - padL - padR)

  const channelLayouts = useMemo(() => {
    return waveform.channels.map((ch, idx) => {
      const yTop = padTop + idx * channelH + 8
      const yBot = padTop + (idx + 1) * channelH - 14
      const span = Math.max(0.1, ch.y_max - ch.y_min)
      const mapY = (v: number) =>
        yBot - ((v - ch.y_min) / span) * (yBot - yTop)

      const path = ch.values
        .map(
          (v, i) =>
            `${i === 0 ? 'M' : 'L'}${mapX(waveform.time_us[i]).toFixed(1)},${mapY(v).toFixed(1)}`
        )
        .join(' ')

      let overlayPath: string | null = null
      if (
        waveform.reference_overlay &&
        waveform.reference_overlay.channel_index === idx
      ) {
        overlayPath = waveform.reference_overlay.values
          .map(
            (v, i) =>
              `${i === 0 ? 'M' : 'L'}${mapX(waveform.time_us[i]).toFixed(1)},${mapY(v).toFixed(1)}`
          )
          .join(' ')
      }

      return { ch, yTop, yBot, mapY, path, overlayPath }
    })
  }, [waveform])

  const timeTicks = useMemo(() => {
    const count = 6
    return Array.from({ length: count + 1 }, (_, i) =>
      Number(((maxT * i) / count).toFixed(1))
    )
  }, [maxT])

  const handleMouseMove = (e: React.MouseEvent<SVGSVGElement>) => {
    const rect = e.currentTarget.getBoundingClientRect()
    const relX = ((e.clientX - rect.left) / rect.width) * W
    const ratio = (relX - padL) / (W - padL - padR)
    if (ratio < 0 || ratio > 1) {
      setHoverIdx(null)
      return
    }
    const idx = Math.min(
      waveform.time_us.length - 1,
      Math.max(0, Math.round(ratio * (waveform.time_us.length - 1)))
    )
    setHoverIdx(idx)
  }

  const metricColor = (s: string) =>
    s === 'fail'
      ? 'text-[#B91C1C]'
      : s === 'pass'
        ? 'text-[#047857]'
        : s === 'warn'
          ? 'text-[#B45309]'
          : 'text-[#111827]'

  const tokenY = padTop + waveform.channels.length * channelH + 4

  return (
    <div className="space-y-5">
      {/* Context-Aware Dynamic Metrics Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {waveform.metrics.map((m) => (
          <div
            key={m.label}
            className="rounded-xl bg-[#F8F9FB] px-4 py-3 ring-1 ring-[#E5E7EB]"
          >
            <div className="text-[11px] text-[#6B7280]">{m.label}</div>
            <div className={`mt-1 whitespace-nowrap font-mono text-[15px] font-bold ${metricColor(m.status)}`}>
              {m.value}
            </div>
            {m.subtext && (
              <div className="mt-0.5 text-[11px] text-[#6B7280]">{m.subtext}</div>
            )}
          </div>
        ))}
      </div>

      {/* Legend, Protocol Tag & Hover Readout */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-4 text-[#374151]">
          <span className="rounded bg-[#F3F4F6] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#111827]">
            {waveform.protocol_label}
          </span>
          {waveform.channels.map((ch) => (
            <span key={ch.id} className="flex items-center gap-1.5 font-medium">
              <span
                className="h-0.5 w-3.5"
                style={{ backgroundColor: ch.color }}
              />
              {ch.name}
            </span>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {hoverIdx !== null && (
            <span className="rounded bg-[#F3F4F6] px-2.5 py-1 font-mono text-[11px] text-[#111827]">
              t={waveform.time_us[hoverIdx]}µs
              {waveform.channels.map((ch) => ` · ${ch.name.replace(/^CH\d+:\s*/, '')}=${ch.values[hoverIdx]}${ch.unit}`).join('')}
            </span>
          )}
          {waveform.reference_overlay && (
            <label className="flex cursor-pointer items-center gap-1.5 text-xs font-medium text-[#374151] select-none">
              <input
                type="checkbox"
                checked={showOverlay}
                onChange={(e) => setShowOverlay(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-[#D1D5DB] accent-[#111827]"
              />
              疊加：{waveform.reference_overlay.label}
            </label>
          )}
        </div>
      </div>

      {/* Universal High-Contrast Multi-Channel Oscilloscope SVG */}
      <div className="overflow-hidden rounded-xl border border-[#E5E7EB] bg-[#FAFBFC] p-3">
        <svg
          viewBox={`0 0 ${W} ${H}`}
          className="w-full select-none"
          style={{ maxHeight: `${Math.min(440, H + 40)}px` }}
          onMouseMove={handleMouseMove}
          onMouseLeave={() => setHoverIdx(null)}
        >
          {/* Vertical Time Graticule */}
          {timeTicks.map((tTick) => {
            const x = mapX(tTick)
            return (
              <g key={tTick}>
                <line
                  x1={x}
                  y1={padTop}
                  x2={x}
                  y2={H - 22}
                  stroke="#E5E7EB"
                  strokeWidth="1"
                  strokeDasharray="2 3"
                />
                <text
                  x={x}
                  y={H - 7}
                  textAnchor="middle"
                  fill="#6B7280"
                  fontSize="10"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {tTick}µs
                </text>
              </g>
            )
          })}

          {/* Dynamic Annotations */}
          {waveform.annotations.map((ann, idx) => {
            const x1 = mapX(ann.start_us)
            const x2 = mapX(ann.end_us)
            const stroke =
              ann.severity === 'fail'
                ? '#DC2626'
                : ann.severity === 'warn'
                  ? '#B45309'
                  : '#059669'
            const fill =
              ann.severity === 'fail'
                ? 'rgba(220,38,38,0.08)'
                : ann.severity === 'warn'
                  ? 'rgba(180,83,9,0.08)'
                  : 'rgba(5,150,105,0.08)'
            return (
              <g key={idx}>
                <rect
                  x={x1}
                  y={padTop}
                  width={Math.max(14, x2 - x1)}
                  height={waveform.channels.length * channelH}
                  fill={fill}
                  stroke={stroke}
                  strokeWidth="1.2"
                  strokeDasharray="3 2"
                  rx="3"
                />
                <text
                  x={Math.min(W - 140, x1 + 2)}
                  y={18}
                  fill={stroke}
                  fontSize="10"
                  fontWeight="700"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {ann.label}
                </text>
              </g>
            )
          })}

          {/* Stacked Dynamic Channels */}
          {channelLayouts.map(({ ch, yTop, yBot, path, overlayPath }) => (
            <g key={ch.id}>
              <line x1={padL} y1={yTop} x2={W - padR} y2={yTop} stroke="#EFEFEF" strokeWidth="1" />
              <line x1={padL} y1={yBot} x2={W - padR} y2={yBot} stroke="#E5E7EB" strokeWidth="1" />
              <text
                x={padL - 8}
                y={yTop + 4}
                textAnchor="end"
                fill="#9CA3AF"
                fontSize="9"
                fontFamily="JetBrains Mono, monospace"
              >
                {ch.y_max}{ch.unit}
              </text>
              <text
                x={padL - 8}
                y={yBot + 3}
                textAnchor="end"
                fill="#9CA3AF"
                fontSize="9"
                fontFamily="JetBrains Mono, monospace"
              >
                {ch.y_min}{ch.unit}
              </text>
              <text
                x={8}
                y={(yTop + yBot) / 2 + 4}
                fill={ch.color}
                fontSize="9.5"
                fontWeight="700"
                fontFamily="JetBrains Mono, monospace"
              >
                {ch.name.replace(/^CH\d+:\s*/, '').replace(/^MATH:\s*/, '')}
              </text>

              {showOverlay && overlayPath && (
                <path
                  d={overlayPath}
                  fill="none"
                  stroke="#059669"
                  strokeWidth="1.6"
                  strokeDasharray="5 3"
                  opacity="0.85"
                />
              )}

              <path d={path} fill="none" stroke={ch.color} strokeWidth="2" />
            </g>
          ))}

          {/* Optional Protocol Decode Strip (only shown for digital protocols!) */}
          {waveform.decoded_tokens && (
            <g>
              {waveform.decoded_tokens.map((tok, i) => {
                const cx = mapX(Math.min(maxT, tok.t_us))
                const isWide = tok.text.length > 2
                const isFail = tok.highlight === 'fail'
                const isWarn = tok.highlight === 'warn'
                return (
                  <g key={i}>
                    <rect
                      x={cx - (isWide ? 19 : 9)}
                      y={tokenY}
                      width={isWide ? 38 : 18}
                      height={16}
                      rx="3"
                      fill={isFail ? '#FEF2F2' : isWarn ? '#FFFBEB' : '#FFFFFF'}
                      stroke={isFail ? '#DC2626' : isWarn ? '#B45309' : '#D1D5DB'}
                      strokeWidth="1"
                    />
                    <text
                      x={cx}
                      y={tokenY + 11.5}
                      textAnchor="middle"
                      fill={isFail ? '#B91C1C' : isWarn ? '#92400E' : '#374151'}
                      fontSize="9"
                      fontWeight="600"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {tok.text}
                    </text>
                  </g>
                )
              })}
            </g>
          )}

          {/* Interactive Crosshair */}
          {hoverIdx !== null && (
            <g>
              <line
                x1={mapX(waveform.time_us[hoverIdx])}
                y1={padTop}
                x2={mapX(waveform.time_us[hoverIdx])}
                y2={H - 22}
                stroke="#6B7280"
                strokeWidth="1"
                strokeDasharray="3 3"
              />
              {channelLayouts.map(({ ch, mapY }) => (
                <circle
                  key={ch.id}
                  cx={mapX(waveform.time_us[hoverIdx])}
                  cy={mapY(ch.values[hoverIdx])}
                  r="3.5"
                  fill={ch.color}
                  stroke="#FFFFFF"
                  strokeWidth="1.5"
                />
              ))}
            </g>
          )}
        </svg>
      </div>
    </div>
  )
}
