import { refreshToken, forceLogout } from './auth'

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000/api/v1'

function buildHeaders(token: string | null, extra?: HeadersInit): HeadersInit {
  return {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...extra,
  }
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const token = typeof window !== 'undefined' ? localStorage.getItem('access_token') : null
  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: buildHeaders(token, options?.headers),
  })

  if (res.status === 401) {
    // Token expired — attempt silent refresh
    const newToken = await refreshToken()
    if (!newToken) {
      forceLogout()
      throw new Error('Session expired')
    }
    // Retry with fresh token
    const retry = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers: buildHeaders(newToken, options?.headers),
    })
    if (!retry.ok) throw new Error(`API error ${retry.status}`)
    return retry.json()
  }

  if (!res.ok) throw new Error(`API error ${res.status}`)
  return res.json()
}

export interface Scan {
  id: string
  name: string
  provider: string
  status: 'pending' | 'running' | 'completed' | 'failed'
  result_summary: ScanResult
  config: { parser?: string; filename?: string } | null
  scan_date: string | null
  created_at: string | null
}

export interface ScanResult {
  assets_discovered?: number
  vulnerabilities_found?: number
  asset_breakdown?: Record<string, number>
  vulnerabilities?: {
    total: number
    critical: number
    high: number
    medium: number
    low: number
  }
  top_cves?: Array<{
    cve: string
    cvss: number
    severity: string
    host: string
    name: string
  }>
  attack_paths?: Array<{
    id?: string
    name: string
    severity: string
    techniques: string[]
  }>
  attack_paths_found?: number
  risk_score?: number
  parse_errors?: number
  scan_duration_seconds?: number
  scanned_at?: string
  connections_found?: number
  protocol_breakdown?: Record<string, number>
  top_assets?: Array<{
    name: string
    type: string
    platform: string
    ip: string
    os: string
    internet_facing: boolean
    criticality: string
  }>
  asset_type_breakdown?: Record<string, number>
  alerts_found?: number
  alert_severity_breakdown?: { critical: number; high: number; medium: number; low: number; total: number }
  top_alerts?: Array<{
    technique: string
    category: string
    asset: string
    ip: string
    severity: string
    confidence: number
  }>
}

export interface Template {
  id: string
  name: string
  industry: string
  description: string
  node_count: number
  edge_count: number
  path_count: number
  compliance_frameworks: string[]
  is_public: boolean
}

export interface ChatConversation {
  id: string
  title: string
  created_at: string
  updated_at: string
}

export interface ChatMessage {
  id: string
  conversation_id: string
  role: 'user' | 'assistant'
  content: string
  user_sub: string | null
  user_email: string | null
  created_at: string
}

export interface TenantAsset {
  id: string
  raw_id: string
  display_name: string | null
  asset_type: string | null
  platform: string | null
  ip_address: string | null
  fqdn: string | null
  os_version: string | null
  is_internet_facing: boolean
  criticality: string | null
  provider: string | null
  technology_stack: string[] | null
  last_seen_at: string | null
}

export interface AssetListResponse {
  total: number
  by_type: Record<string, number>
  items: TenantAsset[]
}

export interface TenantVulnerability {
  id: string
  cve: string
  name: string | null
  cvss_score: number | null
  severity: string | null
  is_kev: boolean
  asset_raw_id: string
  asset_ip: string | null
  asset_name: string | null
  port: number | null
  plugin_id: string | null
  exploitability: number | null
  provider: string | null
  last_seen_at: string | null
}

export interface VulnerabilityListResponse {
  total: number
  kev_count: number
  critical_count: number
  avg_cvss: number
  items: TenantVulnerability[]
}

export interface TenantAlert {
  id: string
  mitre_technique: string
  title: string | null
  category: string | null
  severity: string | null
  confidence: number | null
  asset_raw_id: string
  asset_ip: string | null
  asset_name: string | null
  provider: string | null
  first_seen_at: string | null
  last_seen_at: string | null
}

export interface AlertListResponse {
  total: number
  critical_count: number
  technique_count: number
  affected_asset_count: number
  items: TenantAlert[]
}

export interface Member {
  id: string
  email: string
  role: 'owner' | 'admin' | 'analyst' | 'viewer'
  status: 'active' | 'invited' | 'suspended'
  invited_by: string | null
  created_at: string | null
}

export interface WeeklyTrend {
  week_label: string
  week_start: string
  risk_score: number
  assets_discovered: number
  attack_paths_found: number
  parse_errors: number
  scan_count: number
  passed: boolean
}

export interface ScanHistory {
  weeks: WeeklyTrend[]
  consecutive_passes: number
  total_weeks: number
}

export interface PathRecommendation {
  category: "entry" | "path" | "target"
  title: string
  action: string
  grant_note?: string
}

export interface EntryAsset {
  id: string
  name: string
  type: string
  ip_address?: string | null
}

export interface AttackPathSummary {
  id: string
  pattern_id: string
  name: string
  severity: string
  entry: string
  target: string
  intermediate_nodes?: string[]
  techniques: string[]
  cves?: string[]
  risk_score?: number
  target_blast_radius?: number
  recommendations?: PathRecommendation[]
  entry_assets?: EntryAsset[]
  entry_count?: number
  total_entry_count?: number
}

// ── Narrative types ────────────────────────────────────────────────────────

export interface NarrativeStreamRequest {
  pattern_id: string
  entry: string
  target: string
  entry_count: number
  intermediate_nodes: string[]
  techniques: string[]
  entry_assets: EntryAsset[]
  internet_facing: boolean
}

export interface NarrativeStreamCallbacks {
  onStepHeader: (stepIndex: number, role: string, headline: string) => void
  onStepChunk: (stepIndex: number, chunk: string) => void
  onStepDone: (stepIndex: number) => void
  onBoardBriefChunk: (chunk: string) => void
  onGrantNoteChunk: (chunk: string) => void
  onDone: () => void
  onError: (message: string) => void
}

// ── Daily snapshot types ────────────────────────────────────────────────────

export interface DailySnapshotSummary {
  snapshot_date: string
  risk_score: number
  attack_path_count: number
  new_paths_count: number
  resolved_paths_count: number
  assets_total: number
  identities_total: number
  vulnerabilities_total: number
  alerts_total: number
  edges_total: number
  connections_total: number
  scan_count: number
  parse_errors: number
}

export interface DailySnapshotDetail extends DailySnapshotSummary {
  attack_paths: AttackPathSummary[]
  new_paths: AttackPathSummary[]
  resolved_paths: AttackPathSummary[]
  new_assets: string[]
}

// Raw fetch with the same 401 → refresh → retry → forceLogout logic as request().
// Used for multipart uploads and other calls that can't go through request().
async function rawFetch(url: string, init: RequestInit): Promise<Response> {
  const token = typeof window !== 'undefined' ? localStorage.getItem('access_token') : null
  const headers: Record<string, string> = { ...(init.headers as Record<string, string>) }
  if (token) headers['Authorization'] = `Bearer ${token}`
  const res = await fetch(url, { ...init, headers })
  if (res.status === 401) {
    const newToken = await refreshToken()
    if (!newToken) { forceLogout(); throw new Error('Session expired') }
    const retryHeaders: Record<string, string> = { ...(init.headers as Record<string, string>) }
    retryHeaders['Authorization'] = `Bearer ${newToken}`
    return fetch(url, { ...init, headers: retryHeaders })
  }
  return res
}

export const api = {
  // Templates (public)
  getTemplates: () => request<Template[]>('/templates/'),
  getTemplate: (id: string) => request<Template>(`/templates/${id}`),
  loadTemplate: (id: string) =>
    request<{ scan_id: string; message: string }>(`/templates/${id}/load`, { method: 'POST' }),

  // Scans
  getScans: () => request<Scan[]>('/scans/'),
  createScan: (data: { name: string; provider: string; config?: object }) =>
    request<Scan>('/scans/', { method: 'POST', body: JSON.stringify(data) }),
  getScan: (id: string) => request<Scan>(`/scans/${id}`),
  backfillScan: (id: string) => request<Scan>(`/scans/${id}/backfill`, { method: 'POST' }),
  getScanRaw: async (id: string): Promise<string> => {
    const token = typeof window !== 'undefined' ? localStorage.getItem('access_token') : null
    const res = await fetch(`${API_BASE}/scans/${id}/raw`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) throw new Error(`${res.status}`)
    return res.text()
  },
  uploadScan: async (formData: FormData): Promise<Scan> => {
    const res = await rawFetch(`${API_BASE}/scans/upload`, { method: 'POST', body: formData })
    if (!res.ok) throw new Error(`API error ${res.status}`)
    return res.json()
  },

  getScanHistory: (weeks = 13): Promise<ScanHistory> =>
    request<ScanHistory>(`/scans/history?weeks=${weeks}`),
  getDailySnapshots: (days = 90) =>
    request<DailySnapshotSummary[]>(`/snapshots/?days=${days}`),
  getAssetAvailableDates: () => request<string[]>(`/assets/available-dates`),
  getVulnAvailableDates: () => request<string[]>(`/vulnerabilities/available-dates`),
  getAlertAvailableDates: () => request<string[]>(`/alerts/available-dates`),
  getNetworkAvailableDates: () => request<string[]>(`/network/available-dates`),
  getDailySnapshot: (date: string) =>
    request<DailySnapshotDetail>(`/snapshots/${date}`),
  recalculateSnapshot: (snapshotDate: string) =>
    request<DailySnapshotDetail>(`/snapshots/${snapshotDate}/recalculate`, { method: 'POST' }),
  deleteScan: async (id: string): Promise<void> => {
    const res = await rawFetch(`${API_BASE}/scans/${id}`, { method: 'DELETE' })
    if (!res.ok && res.status !== 204) throw new Error(`API error ${res.status}`)
  },

  // Assets
  getAssets: (params?: { type?: string; severity?: string; internet_facing?: boolean; provider?: string; date_from?: string; date_to?: string; page?: number; limit?: number }) => {
    const q = new URLSearchParams()
    if (params?.type) q.set('type', params.type)
    if (params?.severity) q.set('severity', params.severity)
    if (params?.internet_facing !== undefined) q.set('internet_facing', String(params.internet_facing))
    if (params?.provider) q.set('provider', params.provider)
    if (params?.date_from) q.set('date_from', params.date_from)
    if (params?.date_to) q.set('date_to', params.date_to)
    if (params?.page) q.set('page', String(params.page))
    if (params?.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return request<AssetListResponse>(`/assets/${qs ? '?' + qs : ''}`)
  },
  getAsset: (id: string) => request<TenantAsset>(`/assets/${id}`),

  // Vulnerabilities
  getVulnerabilities: (params?: { severity?: string; is_kev?: boolean; provider?: string; date_from?: string; date_to?: string }) => {
    const q = new URLSearchParams()
    if (params?.severity) q.set('severity', params.severity)
    if (params?.is_kev !== undefined) q.set('is_kev', String(params.is_kev))
    if (params?.provider) q.set('provider', params.provider)
    if (params?.date_from) q.set('date_from', params.date_from)
    if (params?.date_to) q.set('date_to', params.date_to)
    const qs = q.toString()
    return request<VulnerabilityListResponse>(`/vulnerabilities/${qs ? '?' + qs : ''}`)
  },
  getVulnerability: (cve: string) => request<unknown>(`/vulnerabilities/${cve}`),

  // Alerts
  getAlerts: (params?: { severity?: string; technique?: string; provider?: string; date_from?: string; date_to?: string }) => {
    const q = new URLSearchParams()
    if (params?.severity) q.set('severity', params.severity)
    if (params?.technique) q.set('technique', params.technique)
    if (params?.provider) q.set('provider', params.provider)
    if (params?.date_from) q.set('date_from', params.date_from)
    if (params?.date_to) q.set('date_to', params.date_to)
    const qs = q.toString()
    return request<AlertListResponse>(`/alerts/${qs ? '?' + qs : ''}`)
  },
  getAlertTechnique: (technique: string) => request<unknown>(`/alerts/${technique}`),

  // Attack paths
  listAttackPaths: () => request<Array<{ id: string; pattern_id: string; severity: string; entry: string; target: string }>>('/attack-paths/'),
  getAttackPaths: (scanId: string) => request<unknown>(`/attack-paths/${scanId}`),
  getBlastRadius: (nodeId: string) => request<unknown>(`/attack-paths/blast-radius/${nodeId}`),
  // Alias used by attack-paths page
  getAttackPathsByScan: (scanId: string) => request<unknown>(`/attack-paths/${scanId}`),

  // Members
  getMembers: () => request<Member[]>('/members/'),
  inviteMember: (email: string, role: string) =>
    request<Member>('/members/invite', { method: 'POST', body: JSON.stringify({ email, role }) }),
  changeMemberRole: (id: string, role: string) =>
    request<Member>(`/members/${id}/role`, { method: 'PATCH', body: JSON.stringify({ role }) }),
  // Chat
  listConversations: () => request<ChatConversation[]>('/chat/'),
  getMessages: (conversationId: string) =>
    request<ChatMessage[]>(`/chat/${conversationId}/messages`),
  deleteConversation: async (conversationId: string): Promise<void> => {
    const res = await rawFetch(`${API_BASE}/chat/${conversationId}`, { method: 'DELETE' })
    if (!res.ok && res.status !== 204) throw new Error(`API error ${res.status}`)
  },
  sendMessage: (conversationId: string, content: string): Promise<Response> =>
    rawFetch(`${API_BASE}/chat/${conversationId}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content }),
    }),

  getMe: () => request<{ email: string; role: string; tenant_name: string }>('/auth/me'),

  // Network edges
  getNetworkEdges: (params?: { protocol?: string; date_from?: string; date_to?: string }) => {
    const q = new URLSearchParams()
    if (params?.protocol) q.set('protocol', params.protocol)
    if (params?.date_from) q.set('date_from', params.date_from)
    if (params?.date_to) q.set('date_to', params.date_to)
    const qs = q.toString()
    return request<{
      total: number
      protocol_breakdown: Record<string, number>
      edges: Array<{
        src_id: string; src_name: string; src_type: string; src_ip: string; src_facing: boolean
        tgt_id: string; tgt_name: string; tgt_type: string; tgt_ip: string; tgt_critical: boolean
        protocol: string; port: string
        first_seen_at: string; last_seen_at: string
      }>
    }>(`/network/${qs ? '?' + qs : ''}`)
  },

  requestDemo: (data: { name: string; email: string; district: string; district_size: string; message?: string }) =>
    request<{ ok: boolean }>('/auth/demo-request', { method: 'POST', body: JSON.stringify(data) }),

  removeMember: async (id: string): Promise<void> => {
    const res = await rawFetch(`${API_BASE}/members/${id}`, { method: 'DELETE' })
    if (!res.ok && res.status !== 204) throw new Error(`API error ${res.status}`)
  },

  getPublicChatSessions: (page = 1, limit = 100) =>
    request<{ total: number; page: number; limit: number; items: unknown[] }>(
      `/admin/public-chat-sessions?page=${page}&limit=${limit}`
    ),

  // Narrative streaming
  streamNarrative: async (req: NarrativeStreamRequest, cb: NarrativeStreamCallbacks): Promise<void> => {
    const token = typeof window !== 'undefined' ? localStorage.getItem('access_token') : null
    const res = await fetch(`${API_BASE}/attack-paths/narrative`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(req),
    })

    if (!res.ok) {
      cb.onError(`Request failed: ${res.status}`)
      return
    }

    const reader = res.body?.getReader()
    if (!reader) { cb.onError('No response body'); return }

    const decoder = new TextDecoder()
    let buf = ''

    try {
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        buf += decoder.decode(value, { stream: true })

        // Process complete SSE lines
        const lines = buf.split('\n')
        buf = lines.pop() ?? ''  // last incomplete line stays in buf

        for (const line of lines) {
          if (!line.startsWith('data: ')) continue
          try {
            const evt = JSON.parse(line.slice(6)) as Record<string, unknown>
            const type = evt.type as string
            if (type === 'step_header') {
              cb.onStepHeader(evt.step_index as number, evt.role as string, evt.headline as string)
            } else if (type === 'step_chunk') {
              cb.onStepChunk(evt.step_index as number, evt.chunk as string)
            } else if (type === 'step_done') {
              cb.onStepDone(evt.step_index as number)
            } else if (type === 'board_brief_chunk') {
              cb.onBoardBriefChunk(evt.chunk as string)
            } else if (type === 'grant_note_chunk') {
              cb.onGrantNoteChunk(evt.chunk as string)
            } else if (type === 'done') {
              cb.onDone()
            } else if (type === 'error') {
              cb.onError(evt.message as string)
            }
          } catch {
            // malformed JSON line — skip
          }
        }
      }
    } finally {
      reader.releaseLock()
    }
  },
}
