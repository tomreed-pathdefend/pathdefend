const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000/api/v1'

async function request(path: string, options?: RequestInit) {
  const token = typeof window !== 'undefined' ? localStorage.getItem('access_token') : null
  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options?.headers,
    },
  })
  if (!res.ok) throw new Error(`API error ${res.status}`)
  return res.json()
}

export const api = {
  // Templates (public)
  getTemplates: () => request('/templates/'),
  getTemplate: (id: string) => request(`/templates/${id}`),
  loadTemplate: (id: string) => request(`/templates/${id}/load`, { method: 'POST' }),

  // Scans
  getScans: () => request('/scans/'),
  createScan: (data: { name: string; provider: string; config?: object }) =>
    request('/scans/', { method: 'POST', body: JSON.stringify(data) }),
  getScan: (id: string) => request(`/scans/${id}`),

  // Attack paths
  getAttackPaths: (scanId: string) => request(`/attack-paths/${scanId}`),
  getBlastRadius: (nodeId: string) => request(`/attack-paths/blast-radius/${nodeId}`),
}
