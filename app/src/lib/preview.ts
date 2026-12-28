import type { Overview, TimelineEntry } from './api.ts'
import recording from './preview.json' with { type: 'json' }

// A preview never forwards requests, including unexpected routes, to an API.
type Snapshot = {
  overview: Overview
  users: typeof recording.incident.users
  alerts: typeof recording.incident.alerts
  timelines: Record<string, TimelineEntry[]>
}
let snapshot: Snapshot = structuredClone(recording.baseline)

export function previewRequest(endpoint: string, options: RequestInit = {}) {
  const method = options.method ?? 'GET'
  const { overview, alerts, users, timelines } = snapshot
  if (method === 'GET') {
    switch (endpoint) {
      case '/dashboard/overview': return structuredClone(overview)
      case '/dashboard/users-at-risk?limit=100': return {users: structuredClone(users)}
      case '/alerts/?per_page=20&page=1':
        return {alerts: structuredClone(alerts), pagination: {pages: 1, total: alerts.length}}
      case '/ml/status': return {status: structuredClone(recording.model)}
    }
    const timeline = endpoint.match(/^\/behavior\/timeline\/(\d+)$/)
    if (timeline) return {timeline: structuredClone(timelines[timeline[1]] ?? [])}
  }

  if (method === 'POST') {
    if (endpoint === '/simulation/insider-threat') {
      snapshot = structuredClone(recording.incident)
      return recording.simulation
    }
    const alert = alerts.find(a => endpoint === '/alerts/' + a.alert_id + '/acknowledge' ||
      endpoint === '/alerts/' + a.alert_id + '/resolve')
    if (alert) {
      alert.status = endpoint.endsWith('/resolve') ? 'resolved' : 'acknowledged'
      overview.critical_alerts = alerts.filter(a => a.status !== 'resolved')
      const counts: Record<string, number> = {}
      for (const a of alerts) counts[a.status] = (counts[a.status] ?? 0) + 1
      overview.alerts.by_status = counts
      return {success: true}
    }
    const row = users.find(({user}) => endpoint === '/users/' + user.id + '/flag')
    if (row) {
      row.user.is_flagged = JSON.parse(String(options.body)).is_flagged === true
      overview.users.flagged = users.filter(entry => entry.user.is_flagged).length
      return {success: true}
    }
  }
  throw new Error('This action requires a connected BTIS server.')
}
