import {
  BackendHealthStatus,
  DiagnosisReport,
  FirmwareFile,
  HardwareFileItem,
  ManualMeasurement,
  OnboardPullupStatus,
  PipelineDebugTrace,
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
  existingProjectId?: string | null
  domain: ProblemDomain
  layer: 1 | 2 | 3
  symptom: string
  firmwareFiles: FirmwareFile[]
  hardwareFiles: HardwareFileItem[]
  manualMeasurements: ManualMeasurement[]
  qaAnswers: Record<string, string>
  waveform: UniversalWaveform | null
  rawWaveformCsv?: string | null
  rawWaveformFilename?: string | null
  rawWaveformFile?: File | null
  onboardPullupConfirmed?: OnboardPullupStatus
  useMock: boolean
}

export interface PipelineRunResult {
  report: DiagnosisReport
  backendWaveform: UniversalWaveform | null
  pipelineDebug: PipelineDebugTrace | null
  projectId: string | null
}

export function getApiBaseUrl(): string {
  return API_BASE
}

export function getInitialMockFlag(): boolean {
  return DEFAULT_USE_MOCK
}

export async function checkBackendHealth(): Promise<BackendHealthStatus> {
  const checkedAt = new Date().toLocaleTimeString('zh-HK', { hour12: false })
  try {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 2500)
    const res = await fetch(`${API_BASE}/health`, { signal: controller.signal })
    clearTimeout(timer)
    if (!res.ok) {
      return { reachable: false, api_base: API_BASE, checked_at: checkedAt }
    }
    const data = await res.json()
    return {
      reachable: data.status === 'ok',
      api_base: API_BASE,
      service: data.service,
      llm_provider: data.llm_runtime?.provider,
      llm_model: data.llm_runtime?.model,
      llm_live: Boolean(
        data.llm_runtime?.use_live_llm && data.llm_runtime?.api_key_configured
      ),
      api_key_configured: Boolean(data.llm_runtime?.api_key_configured),
      checked_at: checkedAt,
    }
  } catch {
    return { reachable: false, api_base: API_BASE, checked_at: checkedAt }
  }
}

function tryExtractNetlistObject(
  hardwareFiles: HardwareFileItem[]
): Record<string, unknown> | null {
  const nl = hardwareFiles.find(
    (f) => f.kind === 'netlist' && Boolean(f.raw_content)
  )
  if (!nl?.raw_content) return null
  try {
    const parsed = JSON.parse(nl.raw_content.replace(/^\uFEFF/, ''))
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

async function createLiveProject(
  params: AnalyzeParams,
  signal: AbortSignal
): Promise<string> {
  const primaryCode = params.firmwareFiles[0]
  const createRes = await fetch(`${API_BASE}/api/projects`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    signal,
    body: JSON.stringify({
      title: `CircuitSleuth (${params.domain.toUpperCase()})`,
      symptom: params.symptom,
      code_filename: primaryCode?.path || 'src/main.cpp',
      code_content: primaryCode?.content || '',
      firmware_files: params.firmwareFiles,
      board_type: 'CircuitSleuth Fault Board v1.0',
    }),
  })
  if (!createRes.ok) {
    const errBody = await createRes.text()
    throw new Error(`API_HTTP_${createRes.status}:${errBody.slice(0, 240)}`)
  }
  const created = await createRes.json()
  return created.project_id || created.id
}

async function postEvidenceMultipart(
  projectId: string,
  params: AnalyzeParams,
  signal: AbortSignal
): Promise<{ ok: boolean; status: number; detail: string }> {
  const bomFiles = params.hardwareFiles.filter(
    (f) => f.kind === 'bom' && f.raw_file
  )
  const netlistFileItem = params.hardwareFiles.find(
    (f) => f.kind === 'netlist' && f.raw_file
  )

  const form = new FormData()
  form.append('qa_answers', JSON.stringify(params.qaAnswers))
  form.append('manual_measurements', JSON.stringify(params.manualMeasurements))
  form.append(
    'onboard_pullup_confirmed',
    params.onboardPullupConfirmed ?? 'unknown'
  )

  if (netlistFileItem?.raw_file) {
    form.append('netlist_file', netlistFileItem.raw_file, netlistFileItem.name)
  } else {
    const nlObj = tryExtractNetlistObject(params.hardwareFiles)
    if (nlObj) {
      form.append('netlist_json', JSON.stringify(nlObj))
    }
  }

  // Backend enforces at most one bom_file per multipart request
  if (bomFiles[0]?.raw_file) {
    form.append('bom_file', bomFiles[0].raw_file, bomFiles[0].name)
  }

  if (params.rawWaveformFile) {
    form.append(
      'waveform_file',
      params.rawWaveformFile,
      params.rawWaveformFile.name
    )
  } else if (params.rawWaveformCsv) {
    const blob = new Blob([params.rawWaveformCsv], { type: 'text/csv' })
    form.append(
      'waveform_file',
      blob,
      params.rawWaveformFilename || 'waveform.csv'
    )
  }

  const firstRes = await fetch(`${API_BASE}/api/projects/${projectId}/evidence`, {
    method: 'POST',
    signal,
    body: form,
  })
  if (!firstRes.ok) {
    return {
      ok: false,
      status: firstRes.status,
      detail: await firstRes.text(),
    }
  }

  // Send any additional BOM files sequentially (1 bom_file per request)
  for (let i = 1; i < bomFiles.length; i++) {
    const item = bomFiles[i]
    if (!item.raw_file) continue
    const extraForm = new FormData()
    extraForm.append('bom_file', item.raw_file, item.name)
    const extraRes = await fetch(
      `${API_BASE}/api/projects/${projectId}/evidence`,
      { method: 'POST', signal, body: extraForm }
    )
    if (!extraRes.ok) {
      return {
        ok: false,
        status: extraRes.status,
        detail: await extraRes.text(),
      }
    }
  }

  return { ok: true, status: firstRes.status, detail: '' }
}

export async function runDiagnosisPipeline(
  params: AnalyzeParams
): Promise<PipelineRunResult> {
  if (params.useMock) {
    await new Promise((r) => setTimeout(r, 120))
    return {
      report: buildDomainReport({
        domain: params.domain,
        layer: params.layer,
        firmwareFiles: params.firmwareFiles,
        hardwareFiles: params.hardwareFiles,
        qaAnswers: params.qaAnswers,
        waveform: params.waveform,
      }),
      backendWaveform: null,
      pipelineDebug: null,
      projectId: null,
    }
  }

  try {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 8000)

    let projectId = params.existingProjectId || null
    if (!projectId) {
      projectId = await createLiveProject(params, controller.signal)
    }

    const hasBinaryUploads =
      Boolean(params.rawWaveformFile) ||
      params.hardwareFiles.some(
        (f) =>
          Boolean(f.raw_file) &&
          (f.kind === 'bom' || f.kind === 'netlist' || f.kind === 'kicad_sch')
      )

    const hasEvidenceToSend =
      hasBinaryUploads ||
      Object.keys(params.qaAnswers).length > 0 ||
      params.hardwareFiles.some((f) => Boolean(f.raw_content)) ||
      params.manualMeasurements.length > 0 ||
      Boolean(params.rawWaveformCsv) ||
      Boolean(params.waveform) ||
      (params.onboardPullupConfirmed &&
        params.onboardPullupConfirmed !== 'unknown')

    let backendWaveform: UniversalWaveform | null = null
    const extraWarnings: string[] = []

    const sendEvidence = async (pid: string) => {
      if (hasBinaryUploads) {
        return postEvidenceMultipart(pid, params, controller.signal)
      }

      const nlObj = tryExtractNetlistObject(params.hardwareFiles)
      const evidencePayload: Record<string, unknown> = {
        qa_answers: params.qaAnswers,
        hardware_files: params.hardwareFiles.map((f) => ({
          name: f.name,
          kind: f.kind,
          content: f.raw_content ?? null,
        })),
        netlist_json: nlObj,
        manual_measurements: params.manualMeasurements,
        onboard_pullup_confirmed: params.onboardPullupConfirmed ?? 'unknown',
      }

      if (params.rawWaveformCsv) {
        evidencePayload.waveform_csv = params.rawWaveformCsv
        evidencePayload.waveform_filename =
          params.rawWaveformFilename ||
          params.waveform?.filename ||
          'waveform.csv'
      } else if (params.waveform) {
        evidencePayload.waveform_summary = params.waveform
      }

      const evRes = await fetch(`${API_BASE}/api/projects/${pid}/evidence`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify(evidencePayload),
      })
      return {
        ok: evRes.ok,
        status: evRes.status,
        detail: evRes.ok ? '' : await evRes.text(),
      }
    }

    if (hasEvidenceToSend) {
      let evResult = await sendEvidence(projectId)
      // If the reused project expired on backend restart (404), recreate cleanly once
      if (!evResult.ok && evResult.status === 404) {
        projectId = await createLiveProject(params, controller.signal)
        evResult = await sendEvidence(projectId)
      }

      if (!evResult.ok) {
        if (evResult.status === 422) {
          extraWarnings.push(
            `後端資料格式校驗未通過 (HTTP 422)：${evResult.detail.slice(0, 220)}`
          )
        } else {
          throw new Error(
            `API_HTTP_${evResult.status}:${evResult.detail.slice(0, 200)}`
          )
        }
      } else if (params.rawWaveformCsv || params.rawWaveformFile) {
        const wfRes = await fetch(
          `${API_BASE}/api/projects/${projectId}/waveform?max_points=1000`,
          { signal: controller.signal }
        )
        if (wfRes.ok) {
          backendWaveform = (await wfRes.json()) as UniversalWaveform
        }
      }
    }

    let analyzeRes = await fetch(
      `${API_BASE}/api/projects/${projectId}/analyze`,
      { method: 'POST', signal: controller.signal }
    )
    if (analyzeRes.status === 404) {
      projectId = await createLiveProject(params, controller.signal)
      if (hasEvidenceToSend) {
        await sendEvidence(projectId)
      }
      analyzeRes = await fetch(
        `${API_BASE}/api/projects/${projectId}/analyze`,
        { method: 'POST', signal: controller.signal }
      )
    }

    if (!analyzeRes.ok) {
      const detail = await analyzeRes.text()
      throw new Error(`API_HTTP_${analyzeRes.status}:${detail.slice(0, 200)}`)
    }
    const report = (await analyzeRes.json()) as DiagnosisReport

    let pipelineDebug: PipelineDebugTrace | null = null
    try {
      const dbgRes = await fetch(
        `${API_BASE}/api/projects/${projectId}/pipeline-debug`,
        { signal: controller.signal }
      )
      if (dbgRes.ok) {
        pipelineDebug = (await dbgRes.json()) as PipelineDebugTrace
      }
    } catch {
      // Optional debug trace
    }

    clearTimeout(timer)
    return {
      report: {
        ...report,
        warnings: [...(report.warnings || []), ...extraWarnings],
        mode: 'live',
      },
      backendWaveform,
      pipelineDebug,
      projectId,
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    const fallback = buildDomainReport({
      domain: params.domain,
      layer: params.layer,
      firmwareFiles: params.firmwareFiles,
      hardwareFiles: params.hardwareFiles,
      qaAnswers: params.qaAnswers,
      waveform: params.waveform,
    })
    const isHttpErr = msg.startsWith('API_HTTP_')
    return {
      report: {
        ...fallback,
        warnings: [
          ...fallback.warnings,
          isHttpErr
            ? `後端回傳錯誤（${msg.replace('API_HTTP_', 'HTTP ')}），已暫時切換為本地 Fallback Cache。`
            : `無法連線至 FastAPI (${API_BASE})，已自動切換為本地 Fallback Cache 模式。`,
        ],
      },
      backendWaveform: null,
      pipelineDebug: null,
      projectId: null,
    }
  }
}
