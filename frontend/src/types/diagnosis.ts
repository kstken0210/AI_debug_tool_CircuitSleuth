export type EvidenceCategory =
  | 'confirmed_fact'
  | 'derived_result'
  | 'hypothesis'
  | 'unknown'

export type EvidenceStrength = 'High' | 'Medium' | 'Low'

export type SourceType =
  | 'code'
  | 'circuit'
  | 'waveform'
  | 'datasheet'
  | 'user_qa'
  | 'manual_measurement'

export type ProblemDomain = 'i2c' | 'can' | 'mosfet' | 'generic'

export type OnboardPullupStatus = 'yes' | 'no' | 'unknown'

export interface BackendHealthStatus {
  reachable: boolean
  api_base: string
  service?: string
  llm_provider?: string
  llm_model?: string
  llm_live?: boolean
  api_key_configured?: boolean
  checked_at: string
}

export interface PipelineDebugTrace {
  project_id: string
  execution_mode: string
  provider: string
  model: string
  validator_passed: boolean
  validator_notes: string[]
  outbound_deidentified_input?: Record<string, unknown>
  rag_hits: Array<{
    doc?: string
    title?: string
    page?: number | string
    source_tier?: string
    excerpt?: string
    content?: string
    score?: number
  }>
  assembled_prompt?: string
}

export type HighlightTarget =
  | { type: 'code_line'; file?: string; line: number }
  | { type: 'hardware_file'; file: string }
  | { type: 'waveform_window'; start_us: number; end_us: number }

export interface EvidenceItem {
  id: string
  category: EvidenceCategory
  source_type: SourceType
  location: string
  source_tier?:
    | 'official_datasheet'
    | 'lab_measurement'
    | 'project_source'
    | 'user_report'
  summary: string
  highlight_target?: HighlightTarget
}

export interface DeterministicFinding {
  rule: string
  label: string
  status: 'PASS' | 'FAIL' | 'MISMATCH' | 'WARN' | 'PENDING'
  measured?: string
  limit?: string
  configured?: string
  expected?: string
  detail: string
  evidence_ids: string[]
}

export interface WhatIfCausalItem {
  cause: string
  effect: string
  consequence: string
  severity: 'high' | 'medium'
}

export interface RecommendedAction {
  priority: number
  domain: 'software' | 'hardware' | 'measurement'
  action: string
  rationale: string
  evidence_ids: string[]
  target_label?: string
  recommended_calc?: string
  highlight_target?: HighlightTarget
}

export interface FollowUpQuestion {
  id: string
  question: string
  why_needed: string
  suggested_options: string[]
  target_layer: 2 | 3
}

export interface ExtractedCodeParam {
  label: string
  value: string
  status?: 'ok' | 'warn' | 'fail' | 'neutral'
  file?: string
  line?: number
}

export type CircuitGraphStatus = 'ok' | 'warn' | 'fail' | 'neutral'

export interface CircuitGraphNode {
  id: string
  ref: string
  label: string
  part: string
  category: string
  status: CircuitGraphStatus
  hotspot_id?: string | null
}

export interface CircuitGraphNet {
  id: string
  name: string
  status: CircuitGraphStatus
  hotspot_id?: string | null
}

export interface CircuitGraphEdge {
  id: string
  node_id: string
  pin: string
  net_id: string
  status: CircuitGraphStatus
}

export interface CircuitGraph {
  completeness: 'complete' | 'partial' | 'truncated'
  source: 'netlist_json'
  nodes: CircuitGraphNode[]
  nets: CircuitGraphNet[]
  edges: CircuitGraphEdge[]
  fault_node_ids: string[]
  fault_net_ids: string[]
  evidence_ids: string[]
}

export interface CalculatorContextSeed {
  domain: ProblemDomain
  sourceLabel: string
  i2c?: {
    rpKohm: number
    cbPf: number
    vcc: number
    recommendedRpKohm: number
    recommendedCbPf: number
  }
  can?: {
    count: number
    rEach: number
    recommendedCount: number
  }
  mosfet?: {
    idA: number
    rdsMohm: number
    vgsDrive: number
    vgsRated: number
    recommendedVgsRated: number
    recommendedRdsMohm: number
  }
  led?: {
    vIn: number
    vF: number
    iMa: number
  }
}

export interface DiagnosisReport {
  project_id: string
  domain: ProblemDomain
  recommended_calculator: string
  current_layer: 1 | 2 | 3
  evidence_strength: EvidenceStrength
  evidence_items: EvidenceItem[]
  deterministic_findings: DeterministicFinding[]
  extracted_code_params: ExtractedCodeParam[]
  circuit_graph?: CircuitGraph | null
  diagnosis_summary: string
  what_if_causal_chain: WhatIfCausalItem[]
  recommended_actions: RecommendedAction[]
  missing_information: string[]
  follow_up_questions: FollowUpQuestion[]
  warnings: string[]
  updated_at: string
  mode: 'mock' | 'live'
}

/** Universal Multi-Channel Waveform Schema (Protocol-Agnostic) */
export interface WaveformChannel {
  id: string
  name: string
  unit: string
  color: string
  y_min: number
  y_max: number
  values: number[]
}

export interface DynamicMetric {
  label: string
  value: string
  subtext?: string
  status: 'pass' | 'fail' | 'warn' | 'neutral'
}

export interface WaveformAnnotation {
  start_us: number
  end_us: number
  label: string
  severity: 'fail' | 'warn' | 'pass'
}

export interface DecodedToken {
  t_us: number
  text: string
  highlight?: 'fail' | 'warn' | 'normal'
}

export interface UniversalWaveform {
  filename: string
  domain: ProblemDomain
  protocol_label: string
  sample_count: number
  time_us: number[]
  channels: WaveformChannel[]
  reference_overlay?: {
    channel_index: number
    label: string
    values: number[]
  }
  metrics: DynamicMetric[]
  annotations: WaveformAnnotation[]
  decoded_tokens?: DecodedToken[]
  probe_hint: string
  is_fault: boolean
}

/** VS Code-style Multi-File Firmware Project Tree */
export interface FirmwareFile {
  path: string // e.g., "src/main.cpp"
  content: string
  language: 'cpp' | 'h' | 'ini' | 'txt'
  flagged_line?: number | null
}

/** Dedicated Hardware / EDA File Manager Item */
export type HardwareFileKind =
  | 'kicad_sch'
  | 'kicad_pcb'
  | 'netlist'
  | 'schematic_pdf'
  | 'bom'
  | 'datasheet'

export interface HardwareFileItem {
  id: string
  name: string
  kind: HardwareFileKind
  size_label: string
  parse_status: 'parsed' | 'indexed' | 'archived' | 'unsupported' | 'unparsed'
  trust_tier: 'official_datasheet' | 'project_eda' | 'user_upload'
  summary: string
  raw_content?: string
  raw_file?: File
}

export interface ManualMeasurement {
  id: string
  node: string
  metric: string
  value: string
  unit: string
  instrument: string
}

export interface DemoPresetCase {
  id: string
  label: string
  short_tag: string
  board_label: string
  domain: ProblemDomain
  recommended_calculator: string
  symptom: string
  firmware_files: FirmwareFile[]
  hardware_files: HardwareFileItem[]
  manual_measurements: ManualMeasurement[]
  waveform_fault: UniversalWaveform
  waveform_ok: UniversalWaveform
  probe_pins: { pin: string; desc: string }[]
  sop_items: { id: string; text: string; detail: string }[]
}
