import type { Action, Overview, TimelineEntry } from './api.ts'
import recording from './preview.json' with { type: 'json' }

// A preview never forwards requests, including unexpected routes, to an API.
type Snapshot = {
  overview: Overview
  users: typeof recording.incident.users
  alerts: typeof recording.incident.alerts
  timelines: Record<string, TimelineEntry[]>
}
let snapshot: Snapshot = structuredClone(recording.baseline)

const actions: Action[] = []
function record(action: string, target: string) {
  actions.unshift({id: actions.length + 1, actor: 'Demo analyst', action, target,
    timestamp: new Date().toISOString().slice(0, 19)})
}

export function previewRequest(endpoint: string, options: RequestInit = {}) {
  const method = options.method ?? 'GET'
  const { overview, alerts, users, timelines } = snapshot
  if (method === 'GET') {
    const [path, args] = endpoint.split('?')
    const params = new URLSearchParams(args)
    const page = Number(params.get('page') || 1)
    switch (path) {
      case '/dashboard/overview': return structuredClone(overview)
      case '/dashboard/audit': return {actions: actions.slice(0, 50)}
      case '/dashboard/users-at-risk': {
        const limit = Number(params.get('limit') || 10)
        return {users: structuredClone(users.slice((page - 1) * limit, page * limit)),
          pagination: {pages: Math.ceil(users.length / limit), total: users.length}}
      }
      case '/alerts/': {
        const size = Number(params.get('per_page') || 10)
        const search = params.get('search')?.toLowerCase() || ''
        const matched = alerts.filter(a => (!params.has('status') || a.status === params.get('status')) &&
          [a.title, a.alert_id, a.username].some(value => value.toLowerCase().includes(search)))
        const counts: Record<string, number> = {}
        for (const a of matched) counts[a.severity] = (counts[a.severity] ?? 0) + 1
        const rows = matched.filter(a => !params.has('severity') || a.severity === params.get('severity'))
        return {alerts: structuredClone(rows.slice((page - 1) * size, page * size)), counts,
          new_count: alerts.filter(a => a.status === 'new').length,
          pagination: {pages: Math.ceil(rows.length / size), total: rows.length}}
      }
      case '/ml/status': return {status: structuredClone(recording.model)}
    }
    const timeline = endpoint.match(/^\/behavior\/timeline\/(\d+)$/)
    if (timeline) return {timeline: structuredClone(timelines[timeline[1]] ?? [])}
  }

  if (method === 'POST') {
    if (endpoint === '/simulation/insider-threat') {
      actions.length = 0
      snapshot = structuredClone(recording.incident)
      return recording.simulation
    }
    const alert = alerts.find(a => endpoint === '/alerts/' + a.alert_id + '/acknowledge' ||
      endpoint === '/alerts/' + a.alert_id + '/resolve')
    if (alert) {
      record(endpoint.endsWith('/resolve') ? 'resolve' : 'acknowledge', alert.alert_id)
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
      record(row.user.is_flagged ? 'flag' : 'unflag', 'user-' + row.user.id)
      overview.users.flagged = users.filter(entry => entry.user.is_flagged).length
      return {success: true}
    }
  }
  throw new Error('This action requires a connected BTIS server.')
}
