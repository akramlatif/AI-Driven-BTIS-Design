import {test} from 'node:test'
import assert from 'node:assert/strict'
import {PDFDocument} from 'pdf-lib'
import {reportBytes} from '../src/lib/report.ts'
import recording from '../src/lib/preview.json' with {type:'json'}

test('risk reports render with sparse history and with drift measurements', async () => {
  for (const snapshot of [recording.baseline, recording.incident]) {
    const bytes = await reportBytes(snapshot.overview, recording.model)
    const report = await PDFDocument.load(bytes)
    assert.equal(report.getPageCount(), 1)
    assert.ok(bytes.length > 1000)
  }
})
