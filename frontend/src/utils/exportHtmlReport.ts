import { DiagnosisReport, FirmwareFile, UniversalWaveform } from '../types/diagnosis'

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function buildUniversalWaveformSvg(wf: UniversalWaveform | null): string {
  if (!wf || wf.channels.length === 0 || wf.time_us.length === 0) {
    return `<p class="muted">尚未提供示波器波形 CSV。</p>`
  }

  const W = 760
  const chHeight = 82
  const H = 30 + wf.channels.length * chHeight + 18
  const maxT = wf.time_us[wf.time_us.length - 1] || 100
  const mapX = (t: number) => 68 + (t / maxT) * (W - 88)

  const traces = wf.channels
    .map((ch, idx) => {
      const topY = 20 + idx * chHeight
      const botY = topY + chHeight - 16
      const span = Math.max(0.1, ch.y_max - ch.y_min)
      const mapY = (v: number) => botY - ((v - ch.y_min) / span) * (botY - topY)
      const d = ch.values
        .map((v, i) => `${i === 0 ? 'M' : 'L'}${mapX(wf.time_us[i]).toFixed(1)},${mapY(v).toFixed(1)}`)
        .join(' ')
      return `
        <line x1="68" y1="${botY}" x2="${W - 20}" y2="${botY}" stroke="#E5E7EB" stroke-width="1"/>
        <text x="8" y="${(topY + botY) / 2}" fill="${ch.color}" font-size="10" font-weight="600" font-family="monospace">${escapeHtml(ch.name)}</text>
        <path d="${d}" fill="none" stroke="${ch.color}" stroke-width="1.8"/>
      `
    })
    .join('')

  const annots = wf.annotations
    .map((a) => {
      const x1 = mapX(a.start_us)
      const x2 = mapX(a.end_us)
      const col = a.severity === 'fail' ? '#DC2626' : a.severity === 'warn' ? '#B45309' : '#059669'
      return `<rect x="${x1}" y="14" width="${Math.max(10, x2 - x1)}" height="${H - 32}" fill="${col}14" stroke="${col}" stroke-dasharray="3 2"/>`
    })
    .join('')

  return `
    <svg viewBox="0 0 ${W} ${H}" width="100%" style="background:#FAFBFC;border:1px solid #E5E7EB;border-radius:8px;">
      ${annots}
      ${traces}
    </svg>
  `
}

export function exportOfflineHtmlReport(
  report: DiagnosisReport,
  firmwareFiles: FirmwareFile[],
  waveform: UniversalWaveform | null
): void {
  const primary = firmwareFiles[0]
  const codeContent = primary?.content || ''
  const highlightedLines = new Set<number>()
  for (const e of report.evidence_items) {
    if (e.highlight_target?.type === 'code_line') {
      highlightedLines.add(e.highlight_target.line)
    }
  }

  const codeHtml = codeContent
    .split(/\r?\n/)
    .map((line, idx) => {
      const ln = idx + 1
      const isHit = highlightedLines.has(ln)
      return `<div class="code-line ${isHit ? 'hit' : ''}"><span class="ln">${ln}</span><span>${escapeHtml(line)}</span></div>`
    })
    .join('')

  const html = `<!DOCTYPE html>
<html lang="zh-Hant">
<head>
  <meta charset="UTF-8" />
  <title>CircuitSleuth 除錯報告 - ${escapeHtml(report.project_id)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft JhengHei", sans-serif; background: #F4F5F7; color: #111827; margin: 0; padding: 40px 24px; line-height: 1.7; }
    .wrap { max-width: 860px; margin: 0 auto; }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 1px solid #D1D5DB; padding-bottom: 20px; margin-bottom: 28px; }
    .badge { display: inline-block; padding: 4px 12px; border-radius: 6px; font-size: 12px; font-weight: 600; }
    .high { background: #ECFDF5; color: #047857; border: 1px solid #A7F3D0; }
    .medium { background: #FFFBEB; color: #B45309; border: 1px solid #FDE68A; }
    .low { background: #FEF2F2; color: #B91C1C; border: 1px solid #FECACA; }
    .card { background: #FFFFFF; border: 1px solid #E5E7EB; border-radius: 10px; padding: 24px 28px; margin-bottom: 20px; }
    h1 { margin: 0; font-size: 22px; color: #111827; }
    h2 { margin: 0 0 14px 0; font-size: 15px; color: #111827; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #E5E7EB; }
    th { background: #F8F9FB; color: #4B5563; font-weight: 600; }
    .status-FAIL, .status-MISMATCH { color: #B91C1C; font-weight: 700; }
    .status-PASS { color: #047857; font-weight: 700; }
    .status-WARN, .status-PENDING { color: #B45309; font-weight: 700; }
    .code-box { background: #F8F9FB; border: 1px solid #E5E7EB; border-radius: 8px; padding: 14px; font-family: Consolas, monospace; font-size: 12px; overflow-x: auto; color: #1F2937; }
    .code-line { display: flex; gap: 16px; padding: 2px 6px; }
    .code-line.hit { background: #FEF2F2; border-left: 3px solid #DC2626; font-weight: 600; }
    .ln { color: #9CA3AF; min-width: 24px; text-align: right; user-select: none; }
    .muted { color: #6B7280; font-size: 13px; }
    .action-item { padding: 12px 16px; background: #F8F9FB; border-left: 3px solid #111827; border-radius: 6px; margin-bottom: 10px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>CircuitSleuth 硬體除錯報告</h1>
        <div class="muted">專案：${escapeHtml(report.project_id)} · 領域：${report.domain.toUpperCase()} · Layer ${report.current_layer}/3 · ${new Date().toLocaleString('zh-HK')}</div>
      </div>
      <span class="badge ${report.evidence_strength.toLowerCase()}">證據強度：${report.evidence_strength}</span>
    </div>

    <div class="card">
      <h2>1. 診斷摘要</h2>
      <p style="margin:0;">${escapeHtml(report.diagnosis_summary)}</p>
    </div>

    <div class="card">
      <h2>2. 建議修復步驟</h2>
      ${report.recommended_actions
        .map(
          (a) => `<div class="action-item">
            <strong>步驟 ${a.priority}：${escapeHtml(a.action)}</strong>
            <div class="muted">${escapeHtml(a.rationale)}（依據：${a.evidence_ids.join(', ')}）</div>
          </div>`
        )
        .join('')}
    </div>

    <div class="card">
      <h2>3. 確定性工程檢查（Python Solver）</h2>
      <table>
        <thead><tr><th>檢查項目</th><th>判定</th><th>實測 / 設定值</th><th>規範標準</th><th>說明</th></tr></thead>
        <tbody>
          ${report.deterministic_findings
            .map(
              (f) => `<tr>
                <td><strong>${escapeHtml(f.label)}</strong></td>
                <td class="status-${f.status}">${f.status}</td>
                <td><code>${escapeHtml(f.measured || f.configured || '-')}</code></td>
                <td><code>${escapeHtml(f.limit || f.expected || '-')}</code></td>
                <td>${escapeHtml(f.detail)}</td>
              </tr>`
            )
            .join('')}
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>4. 通用波形快照（${escapeHtml(waveform?.protocol_label || '未載入')}）</h2>
      ${buildUniversalWaveformSvg(waveform)}
    </div>

    <div class="card">
      <h2>5. 證據台帳與 Datasheet 引用</h2>
      <table>
        <thead><tr><th>編號</th><th>類別</th><th>來源位置</th><th>摘要</th></tr></thead>
        <tbody>
          ${report.evidence_items
            .map(
              (e) => `<tr>
                <td><code>${escapeHtml(e.id)}</code></td>
                <td><code>${escapeHtml(e.category)}</code></td>
                <td><code>${escapeHtml(e.location)}</code></td>
                <td>${escapeHtml(e.summary)}</td>
              </tr>`
            )
            .join('')}
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>6. 主要程式碼（${escapeHtml(primary?.path || 'main.cpp')}）</h2>
      <div class="code-box">${codeHtml}</div>
    </div>
  </div>
</body>
</html>`

  const blob = new Blob([html], { type: 'text/html;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `CircuitSleuth_${report.domain}_Report_${Date.now()}.html`
  document.body.appendChild(link)
  link.click()
  document.body.removeChild(link)
  URL.revokeObjectURL(url)
}
