import {
  DemoPresetCase,
  DiagnosisReport,
  OnboardPullupStatus,
  UniversalWaveform,
} from '../types/diagnosis'
import { ToolId } from '../components/WorkbenchSidebar'

export interface CopilotLink {
  label: string
  tool: ToolId
  codeFile?: string
  codeLine?: number
  calcId?: string
  rpOverride?: number
}

export interface CopilotReply {
  content: string
  links: CopilotLink[]
  evidencePatch?: {
    qaAnswer?: string
    onboardPullup?: OnboardPullupStatus
    targetLayer?: 2 | 3
  }
}

export function getQuickPromptChips(report: DiagnosisReport): string[] {
  switch (report.domain) {
    case 'i2c':
      return report.current_layer === 1
        ? [
            'SDO 接 GND，上拉是 47kΩ',
            '手邊只有 10kΩ 電阻能先頂著用嗎？',
            '下一步示波器探棒要夾哪裡？',
          ]
        : [
            '手邊只有 10kΩ 電阻能先頂著用嗎？',
            '為什麼第 9 bit 會是 NACK？',
            '下一步示波器探棒要夾哪裡？',
          ]
    case 'can':
      return [
        '為什麼少接 120Ω 會 Bus-Off？',
        '斷電量測應該量到幾歐姆？',
        '下一步示波器探棒要夾哪裡？',
      ]
    case 'mosfet':
      return [
        '為什麼 V_GS(th) 符合還是發燙？',
        '換 AO3400A 後損耗會降多少？',
        '下一步示波器探棒要夾哪裡？',
      ]
    case 'generic':
      return [
        '為什麼編譯 0 錯誤但 LED 不亮？',
        'ESP32 還有哪些腳位不能輸出？',
        '下一步該改哪一行代碼？',
      ]
    default: {
      const _exhaustive: never = report.domain
      return _exhaustive
    }
  }
}

export function generateGroundedCopilotReply(
  userText: string,
  ctx: {
    report: DiagnosisReport
    waveform: UniversalWaveform | null
    activeCase: DemoPresetCase
    onboardPullupConfirmed: OnboardPullupStatus
  }
): CopilotReply {
  const { report, waveform, activeCase, onboardPullupConfirmed } = ctx
  const q = userText.trim()
  const lower = q.toLowerCase()

  // 1. Resistor / Pull-up What-if math (e.g., "10kΩ 可以嗎？", "用 2.2k 行不行？")
  const resistorMatch = q.match(/(\d+(?:\.\d+)?)\s*(kΩ|kohm|k)\b/i)
  if (
    resistorMatch ||
    lower.includes('上拉') && (lower.includes('可以') || lower.includes('行不') || lower.includes('能用') || lower.includes('頂著') || lower.includes('替代'))
  ) {
    const rpKohm = resistorMatch ? Number(resistorMatch[1]) : 10
    const tr100 = Math.round(0.8473 * rpKohm * 100)
    const tr470 = Math.round(0.8473 * rpKohm * 470)
    const iolMa = Number((3.3 / Math.max(0.1, rpKohm)).toFixed(2))
    const pass100Std = tr100 <= 1000
    const pass100Fast = tr100 <= 300
    const pass470Std = tr470 <= 1000
    const passIol = iolMa <= 3.0

    const safetyNote =
      onboardPullupConfirmed === 'unknown'
        ? '\n\n安全提醒：目前尚未在「硬體與 EDA 檔案」確認感測器模組是否已內建上拉電阻，並聯前請先確認以避免阻值過低。'
        : ''

    return {
      content:
        `依 UM10204 公式 t_r ≈ 0.8473 × R_P × C_B 試算 ${rpKohm} kΩ（V_CC = 3.3V，I_OL ≈ ${iolMa} mA ${passIol ? '安全' : '超標 > 3mA'}）：\n` +
        `• 一般短線（C_B = 100 pF）：t_r ≈ ${tr100} ns → 100 kHz ${pass100Std ? 'PASS' : 'FAIL'} / 400 kHz ${pass100Fast ? 'PASS' : 'FAIL'}\n` +
        `• 目前故障板大電容（C_B = 470 pF）：t_r ≈ ${tr470} ns → 100 kHz ${pass470Std ? 'PASS' : 'FAIL'}\n\n` +
        (pass100Std && !pass470Std
          ? `結論：若移除 470pF 模擬電容且僅跑 100 kHz，${rpKohm} kΩ 可以暫時頂著用；但若要跑 400 kHz 或長線，建議還是用 4.7 kΩ。`
          : pass100Std && passIol
            ? `結論：${rpKohm} kΩ 在目前條件下符合 100 kHz 上升時間規範。`
            : `結論：${rpKohm} kΩ 不符合目前條件規範，請調整阻值或降低匯流排電容。`) +
        safetyNote,
      links: [
        {
          label: `帶入 ${rpKohm}kΩ 到試算器`,
          tool: 'calculator',
          calcId: 'i2c',
          rpOverride: rpKohm,
        },
        { label: '查看硬體安全閘門', tool: 'hardware' },
      ],
    }
  }

  // 2. Evidence / Measurement statement -> patch project state and re-run analyzer!
  if (
    lower.includes('sdo') ||
    lower.includes('無內建') ||
    lower.includes('沒有內建') ||
    lower.includes('已內建') ||
    lower.includes('接 gnd') ||
    lower.includes('接地') ||
    (lower.includes('47k') && !lower.includes('?')) ||
    (lower.includes('量到') && /\d/.test(q))
  ) {
    const onboardPullup: OnboardPullupStatus | undefined =
      lower.includes('已內建')
        ? 'yes'
        : lower.includes('無內建') || lower.includes('沒有內建')
          ? 'no'
          : undefined
    return {
      content: `已將你的補充線索「${q}」寫入專案證據並重新執行確定性規則比對。請查看更新後的證據強度與診斷報告。`,
      evidencePatch: {
        qaAnswer: q,
        onboardPullup,
        targetLayer: report.current_layer === 3 ? 3 : 2,
      },
      links: [
        { label: '查看更新後報告', tool: 'diagnosis' },
        { label: '查看拓撲與安全閘門', tool: 'hardware' },
      ],
    }
  }

  // 3. Where to probe / Next step
  if (
    lower.includes('測哪') ||
    lower.includes('探棒') ||
    lower.includes('下一步') ||
    lower.includes('怎麼量') ||
    lower.includes('歐姆') ||
    lower.includes('哪一行') ||
    lower.includes('probe')
  ) {
    const topAction = report.recommended_actions[0]
    const pinLines = activeCase.probe_pins
      .slice(0, 3)
      .map((p) => `• ${p.pin}：${p.desc}`)
      .join('\n')
    const codeTarget =
      topAction?.highlight_target?.type === 'code_line'
        ? topAction.highlight_target
        : undefined
    return {
      content:
        `建議下一步：\n${topAction ? `優先 #${topAction.priority}：${topAction.action}\n\n` : ''}` +
        `常用量測點參考：\n${pinLines}`,
      links: [
        ...(codeTarget
          ? [
              {
                label: `定位 ${topAction?.target_label || '異常行'}`,
                tool: 'code' as ToolId,
                codeFile: codeTarget.file,
                codeLine: codeTarget.line,
              },
            ]
          : []),
        { label: '開啟波形與量測', tool: 'waveform' },
        { label: '開啟除錯 Checklist', tool: 'checklist' },
      ],
    }
  }

  // 4. Why / NACK / Root-cause / Datasheet explanation
  if (
    lower.includes('為什麼') ||
    lower.includes('為何') ||
    lower.includes('nack') ||
    lower.includes('bus-off') ||
    lower.includes('發燙') ||
    lower.includes('不亮') ||
    lower.includes('v_gs') ||
    lower.includes('vgs') ||
    lower.includes('datasheet') ||
    lower.includes('原因') ||
    lower.includes('why')
  ) {
    const findingLines = report.deterministic_findings
      .map(
        (f) =>
          `• [${f.status}] ${f.label}：${f.measured || f.configured || '-'}（規範：${f.limit || f.expected || '-'}）`
      )
      .join('\n')
    const dsItems = report.evidence_items
      .filter((e) => e.source_type === 'datasheet')
      .map((e) => `${e.id} ${e.location}`)
      .join('、')
    return {
      content:
        `根據目前專案的確定性驗證結果：\n${findingLines}\n\n` +
        `${report.diagnosis_summary}` +
        (dsItems ? `\n\n官方規格依據：${dsItems}` : '') +
        (report.domain === 'mosfet'
          ? '\n\n補充：V_GS(th) 僅代表微弱導通（通常 I_D = 250 µA），判定完全導通必須看 Datasheet 對應 V_GS 下保證的 R_DS(on)。'
          : ''),
      links: [
        { label: '查看完整證據台帳', tool: 'diagnosis' },
        ...(waveform ? [{ label: '開啟波形驗證', tool: 'waveform' as ToolId }] : []),
        { label: '相關公式試算', tool: 'calculator', calcId: report.recommended_calculator },
      ],
    }
  }

  // 5. MOSFET loss quick follow-up
  if (lower.includes('ao3400') || lower.includes('損耗') || lower.includes('功率')) {
    return {
      content:
        '以負載電流 I_D = 1.5 A 計算導通損耗 P_cond = I_D² × R_DS(on)：\n' +
        '• IRF540N @ 3.3V（半導通 R_eff ≈ 1.43 Ω）：P ≈ 3.22 W（V_DS ≈ 2.15 V，無散熱片會燙手）\n' +
        '• AO3400A @ 3.3V（邏輯電平 R_DS(on) ≈ 30 mΩ）：P ≈ 0.07–0.09 W（V_DS ≈ 0.06 V，溫升極微）',
      links: [{ label: '在 MOSFET 計算器試算', tool: 'calculator', calcId: 'mosfet' }],
    }
  }

  // 6. Grounded fallback citing actual current case state
  return {
    content:
      `目前專案（${report.domain.toUpperCase()} · Layer ${report.current_layer}/3 · 證據強度：${report.evidence_strength}）：\n` +
      `${report.diagnosis_summary}\n\n` +
      `你可以試著問我具體工程問題（例如「10kΩ 電阻行不行？」「下一步測哪裡？」），或直接輸入實測數據讓我重新驗證。`,
    links: [
      { label: '診斷報告總覽', tool: 'diagnosis' },
      { label: '相關工程計算器', tool: 'calculator', calcId: report.recommended_calculator },
    ],
  }
}
