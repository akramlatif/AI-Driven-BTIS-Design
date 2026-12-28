import { test } from 'node:test'
import assert from 'node:assert/strict'
import { exportRows, loadDashboard, usersAPI, alertsAPI, mlAPI, authAPI, dashboardAPI } from '../src/lib/api.ts'

globalThis.localStorage = { getItem: () => 'test-session' }
const ok = data => ({ ok: true, json: async () => data })

test('dashboard preserves empty results and maps nested counters', async () => {
  globalThis.fetch = async url => {
    const path = new URL(url).pathname
    return ok({
      '/api/dashboard/overview': { users: { total: 0 }, alerts: { total: 0 } },
      '/api/dashboard/users-at-risk': { users: [] },
      '/api/alerts/': { alerts: [], pagination: { pages: 0 } },
      '/api/ml/status': { status: { trained: false } },
    }[path])
  }
  const data = await loadDashboard()
  assert.equal(data.overview.users.total, 0)
  assert.equal(data.model.trained, false)
  assert.deepEqual(data.users, [])
  assert.deepEqual(data.alerts, [])
})

test('refresh fetches one page and only explicit export requests all matches', async () => {
  globalThis.fetch = async url => {
    const {pathname, searchParams} = new URL(url)
    if (pathname.endsWith('users-at-risk')) return ok({users: [{
      user: {username: 'demo'}, risk_score: {overall_score: 60, risk_level: 'high'},
    }]})
    if (pathname.endsWith('/alerts/')) return ok({alerts: [
      { alert_id: 'a' + searchParams.get('page'), username: 'demo' }
    ], pagination: {pages: 2}})
    return ok({})
  }
  const data = await loadDashboard()
  assert.equal(data.users[0].risk_score, 60)
  assert.deepEqual(data.alerts.map(a => a.id), ['a1'])
  assert.deepEqual((await loadDashboard(2)).alerts.map(a => a.id), ['a2'])
  assert.deepEqual((await exportRows({})).map(a => a.id), ['a1', 'a2'])
})

test('errors propagate instead of showing sample data', async () => {
  globalThis.fetch = async () => ({ok: false, status: 503, json: async () => ({error: 'offline'})})
  await assert.rejects(loadDashboard, /offline/)
})

test('authenticated actions use the server contracts', async () => {
  const requests = []
  globalThis.fetch = async (url, options) => {
    assert.equal(options.headers.Authorization, 'Bearer test-session')
    assert.equal(options.method, 'POST')
    requests.push([new URL(url).pathname, options.body && JSON.parse(options.body)])
    return ok({})
  }
  await usersAPI.flag(7, false)
  await alertsAPI.acknowledge('a')
  await alertsAPI.resolve('a')
  await mlAPI.train()
  await dashboardAPI.simulate()
  await authAPI.logout()
  assert.deepEqual(requests, [
    ['/api/users/7/flag', {is_flagged: false}],
    ['/api/alerts/a/acknowledge', undefined],
    ['/api/alerts/a/resolve', {}],
    ['/api/ml/retrain-all', undefined],
    ['/api/simulation/insider-threat', undefined],
    ['/api/auth/logout', undefined],
  ])
})
