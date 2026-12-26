import {
  DiagnosisReport,
  FirmwareFile,
  HardwareFileItem,
  ManualMeasurement,
  ProblemDomain,
  UniversalWaveform,
} from '../types/diagnosis'
import { buildDomainReport } from '../data/demoCases'

const API_BASE =
  (import.meta.env.VITE_API_BASE_URL as string | undefined) ||
  'http://127.0.0.1:8000'

const DEFAULT_USE_MOCK =
  ((import.meta.env.VITE_USE_MOCK as string | undefined) ?? 'true') !== 'false'

export interface AnalyzeParams {
  domain: ProblemDomain
  layer: 1 | 2 | 3
  symptom: string
  firmwareFiles: FirmwareFile[]
  hardwareFiles: HardwareFileItem[]
  manualMeasurements: ManualMeasurement[]
  qaAnswers: Record<string, string>
  waveform: UniversalWaveform | null
  useMock: boolean
}

export function getInitialMockFlag(): boolean {
  return DEFAULT_USE_MOCK
}

export async function runDiagnosisPipeline(
  params: AnalyzeParams
): Promise<DiagnosisReport> {
  if (params.useMock) {
    await new Promise((r) => setTimeout(r, 150))
    return buildDomainReport({
      domain: params.domain,
      layer: params.layer,
      firmwareFiles: params.firmwareFiles,
      qaAnswers: params.qaAnswers,
      waveform: params.waveform,
    })
  }

  try {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 8000)

    const primaryCode = params.firmwareFiles[0]
    const createRes = await fetch(`${API_BASE}/api/projects`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: controller.signal,
      body: JSON.stringify({
        title: `CircuitSleuth (${params.domain.toUpperCase()})`,
        symptom: params.symptom,
        code_filename: primaryCode?.path || 'main.cpp',
        code_content: primaryCode?.content || '',
        firmware_files: params.firmwareFiles,
        board_type: 'CircuitSleuth Fault Board v1.0',
      }),
    })
    if (!createRes.ok) throw new Error(`HTTP ${createRes.status}`)
    const created = await createRes.json()
    const projectId = created.project_id || created.id

    if (params.layer >= 2) {
      await fetch(`${API_BASE}/api/projects/${projectId}/evidence`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          qa_answers: params.qaAnswers,
          hardware_files: params.hardwareFiles.map((f) => ({
            name: f.name,
            kind: f.kind,
            content: f.raw_content,
          })),
          manual_measurements: params.manualMeasurements,
          waveform_summary: params.layer === 3 ? params.waveform : null,
        }),
      })
    }

    const analyzeRes = await fetch(
      `${API_BASE}/api/projects/${projectId}/analyze`,
      { method: 'POST', signal: controller.signal }
    )
    clearTimeout(timer)
    if (!analyzeRes.ok) throw new Error(`HTTP ${analyzeRes.status}`)
    const report = (await analyzeRes.json()) as DiagnosisReport
    return { ...report, mode: 'live' }
  } catch {
    const fallback = buildDomainReport({
      domain: params.domain,
      layer: params.layer,
      firmwareFiles: params.firmwareFiles,
      qaAnswers: params.qaAnswers,
      waveform: params.waveform,
    })
    return {
      ...fallback,
      warnings: [
        ...fallback.warnings,
        `無法連線至 FastAPI (${API_BASE})，已自動切換為本地 Fallback Cache 模式。`,
      ],
    }
  }
}
