import {test} from 'node:test'
import assert from 'node:assert/strict'
import {previewRequest as read} from '../src/lib/preview.ts'

const post = (path, body) => read(path, {method: 'POST', body: JSON.stringify(body)})
const alerts = () => read('/alerts/?per_page=20&page=1').alerts
test('preview supports local investigation and clean replay without a server', () => {
  assert.equal(alerts().length, 0)
  assert.throws(() => post('/auth/login'))
  assert.throws(() => post('/ml/retrain-all'))
  const simulate = () => post('/simulation/insider-threat')
  const result = simulate()
  assert.equal(alerts()[0].risk_score, result.new_risk_score)
  const path = '/alerts/' + alerts()[0].alert_id
  post(path + '/acknowledge')
  assert.equal(alerts()[0].status, 'acknowledged')
  post(path + '/resolve')
  assert.equal(read('/dashboard/overview').critical_alerts.length, 0)
  const id = read('/dashboard/users-at-risk?limit=100').users[0].user.id
  assert.ok(read('/behavior/timeline/' + id).timeline.length)
  post('/users/' + id + '/flag', {is_flagged: true})
  assert.equal(read('/dashboard/overview').users.flagged, 1)
  assert.deepEqual(read('/dashboard/audit').actions.map(a => a.action), ['flag','resolve','acknowledge'])
  assert.equal(read('/alerts/?status=new').pagination.total, 0)
  assert.equal(read('/alerts/?search=MALICIOUS').pagination.total, 1)
  simulate()
  assert.equal(read('/dashboard/audit').actions.length, 0)
  assert.equal(alerts()[0].status, 'new')
})
