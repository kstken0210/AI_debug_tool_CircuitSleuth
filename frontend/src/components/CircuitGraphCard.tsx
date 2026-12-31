import React, { useMemo, useState } from 'react'
import { CircuitGraph, CircuitGraphStatus } from '../types/diagnosis'

interface CircuitGraphCardProps {
  graph: CircuitGraph
  compact?: boolean
}

function statusStroke(status: CircuitGraphStatus): string {
  switch (status) {
    case 'fail':
      return '#DC2626'
    case 'warn':
      return '#D97706'
    case 'ok':
      return '#059669'
    case 'neutral':
      return '#D1D5DB'
    default: {
      const _exhaustive: never = status
      return _exhaustive
    }
  }
}

function statusFill(status: CircuitGraphStatus, active: boolean): string {
  if (status === 'fail') return active ? '#FEE2E2' : '#FEF2F2'
  if (status === 'warn') return active ? '#FEF3C7' : '#FFFBEB'
  if (status === 'ok') return active ? '#D1FAE5' : '#ECFDF5'
  return active ? '#F3F4F6' : '#FFFFFF'
}

export const CircuitGraphCard: React.FC<CircuitGraphCardProps> = ({
  graph,
  compact = false,
}) => {
  const [selectedId, setSelectedId] = useState<string | null>(
    graph.fault_net_ids[0] || graph.fault_node_ids[0] || null
  )

  const faultNodeSet = useMemo(
    () => new Set(graph.fault_node_ids),
    [graph.fault_node_ids]
  )
  const faultNetSet = useMemo(
    () => new Set(graph.fault_net_ids),
    [graph.fault_net_ids]
  )

  const { leftNodes, rightNodes } = useMemo(() => {
    const left: typeof graph.nodes = []
    const right: typeof graph.nodes = []
    for (const n of graph.nodes) {
      const cat = n.category.toLowerCase()
      if (
        cat === 'mcu' ||
        cat === 'sensor' ||
        cat === 'transceiver' ||
        cat === 'ic' ||
        cat === 'mosfet'
      ) {
        left.push(n)
      } else {
        right.push(n)
      }
    }
    return { leftNodes: left, rightNodes: right }
  }, [graph.nodes])

  const W = 760
  const maxRows = Math.max(leftNodes.length, graph.nets.length, rightNodes.length, 1)
  const rowGap = compact ? 52 : 60
  const H = Math.max(compact ? 190 : 230, 56 + maxRows * rowGap)

  const boxW = 166
  const netW = 132
  const boxH = compact ? 38 : 44
  const leftX = 24
  const netX = (W - netW) / 2
  const rightX = W - 24 - boxW

  const posMap = useMemo(() => {
    const m = new Map<string, { x: number; y: number; side: 'left' | 'mid' | 'right' }>()
    const spreadY = (count: number, idx: number) => {
      const avail = H - 56
      const step = avail / Math.max(1, count)
      return 34 + step * idx + step / 2
    }
    leftNodes.forEach((n, i) => m.set(n.id, { x: leftX, y: spreadY(leftNodes.length, i), side: 'left' }))
    graph.nets.forEach((n, i) => m.set(n.id, { x: netX, y: spreadY(graph.nets.length, i), side: 'mid' }))
    rightNodes.forEach((n, i) => m.set(n.id, { x: rightX, y: spreadY(rightNodes.length, i), side: 'right' }))
    return m
  }, [leftNodes, rightNodes, graph.nets, H, netX, rightX])

  const connectedEdges = useMemo(() => {
    if (!selectedId) return []
    return graph.edges.filter(
      (e) => e.node_id === selectedId || e.net_id === selectedId
    )
  }, [graph.edges, selectedId])

  const connectedSet = useMemo(() => {
    const s = new Set<string>()
    if (!selectedId) return s
    s.add(selectedId)
    for (const e of connectedEdges) {
      s.add(e.node_id)
      s.add(e.net_id)
    }
    return s
  }, [selectedId, connectedEdges])

  const selectedLabel = useMemo(() => {
    if (!selectedId) return null
    const net = graph.nets.find((n) => n.id === selectedId)
    if (net) return `網路 ${net.name}`
    const node = graph.nodes.find((n) => n.id === selectedId)
    if (node) return `${node.ref} (${node.part || node.label})`
    return null
  }, [graph.nets, graph.nodes, selectedId])

  const connectionSummary = useMemo(() => {
    if (!selectedId || connectedEdges.length === 0) return null
    return connectedEdges
      .map((e) => {
        const node = graph.nodes.find((n) => n.id === e.node_id)
        const net = graph.nets.find((n) => n.id === e.net_id)
        const isNetSelected = Boolean(graph.nets.find((n) => n.id === selectedId))
        return isNetSelected
          ? `${node?.ref || e.node_id}.${e.pin}`
          : `${e.pin} → ${net?.name || e.net_id}`
      })
      .join('  ↔  ')
  }, [selectedId, connectedEdges, graph.nodes, graph.nets])

  return (
    <div className="overflow-hidden rounded-xl border border-[#E5E7EB] bg-white">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#EAECEF] bg-[#F8F9FB] px-4 py-2.5 text-xs">
        <div className="flex items-center gap-2">
          <span className="font-semibold text-[#111827]">
            電路拓撲圖（Circuit Graph）
          </span>
          <span className="rounded bg-[#E5E7EB] px-1.5 py-0.5 font-mono text-[10px] text-[#4B5563]">
            {graph.nodes.length} 元件 · {graph.nets.length} 網路 · {graph.completeness}
          </span>
        </div>
        <div className="flex items-center gap-3 text-[11px] text-[#6B7280]">
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-[#DC2626]" />
            故障關聯
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-[#D1D5DB]" />
            一般連接
          </span>
          {graph.evidence_ids.length > 0 && (
            <span className="font-mono text-[10px]">
              依據：{graph.evidence_ids.join(', ')}
            </span>
          )}
        </div>
      </div>

      <div className="overflow-x-auto bg-[#FAFBFC] px-3 py-2">
        <svg
          viewBox={`0 0 ${W} ${H}`}
          className="mx-auto w-full min-w-[540px] select-none"
        >
          {/* Column Captions */}
          <text x={leftX + boxW / 2} y={18} textAnchor="middle" fill="#6B7280" fontSize="10" fontWeight="600">
            IC / 主控元件
          </text>
          <text x={netX + netW / 2} y={18} textAnchor="middle" fill="#6B7280" fontSize="10" fontWeight="600">
            電氣網路（Nets）
          </text>
          <text x={rightX + boxW / 2} y={18} textAnchor="middle" fill="#6B7280" fontSize="10" fontWeight="600">
            被動元件 / 其他
          </text>

          {/* Pin-to-Net Edges */}
          {graph.edges.map((edge) => {
            const np = posMap.get(edge.node_id)
            const netp = posMap.get(edge.net_id)
            if (!np || !netp) return null
            const isLeft = np.side === 'left'
            const x1 = isLeft ? np.x + boxW : np.x
            const y1 = np.y
            const x2 = isLeft ? netp.x : netp.x + netW
            const y2 = netp.y
            const cx1 = (x1 + x2) / 2
            const isFocused =
              selectedId === edge.node_id || selectedId === edge.net_id
            const isFault =
              edge.status === 'fail' ||
              faultNodeSet.has(edge.node_id) ||
              faultNetSet.has(edge.net_id)
            const stroke = isFault
              ? '#DC2626'
              : edge.status === 'warn'
                ? '#D97706'
                : isFocused
                  ? '#111827'
                  : '#CBD5E1'
            const opacity = selectedId ? (isFocused ? 1 : 0.22) : 0.85

            return (
              <path
                key={edge.id}
                d={`M ${x1} ${y1} C ${cx1} ${y1}, ${cx1} ${y2}, ${x2} ${y2}`}
                fill="none"
                stroke={stroke}
                strokeWidth={isFocused ? 2 : isFault ? 1.6 : 1.15}
                opacity={opacity}
              />
            )
          })}

          {/* Component Nodes (Left & Right) */}
          {graph.nodes.map((node) => {
            const pos = posMap.get(node.id)
            if (!pos) return null
            const effectiveStatus: CircuitGraphStatus = faultNodeSet.has(node.id)
              ? 'fail'
              : node.status
            const active = selectedId === node.id
            const dimmed = selectedId !== null && !connectedSet.has(node.id)
            return (
              <g
                key={node.id}
                onClick={() =>
                  setSelectedId((prev) => (prev === node.id ? null : node.id))
                }
                className="cursor-pointer"
                opacity={dimmed ? 0.4 : 1}
              >
                <rect
                  x={pos.x}
                  y={pos.y - boxH / 2}
                  width={boxW}
                  height={boxH}
                  rx={8}
                  fill={statusFill(effectiveStatus, active)}
                  stroke={active ? '#111827' : statusStroke(effectiveStatus)}
                  strokeWidth={active ? 2 : 1.25}
                />
                <text
                  x={pos.x + 11}
                  y={pos.y - 3}
                  fill="#111827"
                  fontSize="11"
                  fontWeight="700"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {node.ref}
                </text>
                <text
                  x={pos.x + 11}
                  y={pos.y + 12}
                  fill="#4B5563"
                  fontSize="9.5"
                >
                  {(node.part || node.label).slice(0, 22)}
                </text>
              </g>
            )
          })}

          {/* Net Pills (Center) */}
          {graph.nets.map((net) => {
            const pos = posMap.get(net.id)
            if (!pos) return null
            const effectiveStatus: CircuitGraphStatus = faultNetSet.has(net.id)
              ? 'fail'
              : net.status
            const active = selectedId === net.id
            const dimmed = selectedId !== null && !connectedSet.has(net.id)
            return (
              <g
                key={net.id}
                onClick={() =>
                  setSelectedId((prev) => (prev === net.id ? null : net.id))
                }
                className="cursor-pointer"
                opacity={dimmed ? 0.4 : 1}
              >
                <rect
                  x={pos.x}
                  y={pos.y - 16}
                  width={netW}
                  height={32}
                  rx={16}
                  fill={statusFill(effectiveStatus, active)}
                  stroke={active ? '#111827' : statusStroke(effectiveStatus)}
                  strokeWidth={active ? 2 : 1.25}
                />
                <text
                  x={pos.x + netW / 2}
                  y={pos.y + 4}
                  textAnchor="middle"
                  fill={effectiveStatus === 'fail' ? '#B91C1C' : '#111827'}
                  fontSize="10.5"
                  fontWeight="700"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {net.name.slice(0, 14)}
                </text>
              </g>
            )
          })}
        </svg>
      </div>

      {/* Interactive Pin-Connection Strip */}
      <div className="border-t border-[#EAECEF] bg-[#F8F9FB] px-4 py-2.5 text-xs text-[#374151]">
        {selectedLabel && connectionSummary ? (
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-[#111827]">{selectedLabel}：</span>
            <code className="font-mono text-[11px] text-[#4B5563]">
              {connectionSummary}
            </code>
          </div>
        ) : (
          <span className="text-[#6B7280]">
            點擊任一元件或網路，即可高亮其所有腳位連接關係。
          </span>
        )}
      </div>
    </div>
  )
}
