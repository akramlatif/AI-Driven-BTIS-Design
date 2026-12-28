import { PDFDocument, StandardFonts, rgb } from 'pdf-lib'
import type { Overview, ModelStats } from './api.ts'

export async function reportBytes(data: Overview, model: ModelStats) {
  const pdf = await PDFDocument.create()
  const page = pdf.addPage([595, 842])
  const font = await pdf.embedFont(StandardFonts.Helvetica)
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold)
  const ink = rgb(.08, .14, .23)
  const teal = rgb(0, .39, .47)
  function line(text: string, y: number, size = 11, heading = false) {
    page.drawText(text, {x: 44, y, size, font: heading ? bold : font, color: heading ? teal : ink})
  }
  line('BTIS   /   Risk summary', 776, 24, true)
  line((data.demo ? 'SYNTHETIC DEMO' : 'MONITORING') + '    /    ' + data.timestamp.slice(0, 19).replace('T', ' ') + ' UTC', 750)
  line('Organization', 705, 15, true)
  line(data.users.total + ' users     /     ' + data.users.flagged + ' flagged     /     ' + data.alerts.total + ' alerts in 24 h', 681)
  line('Mean risk ' + data.risk.avg_score + '/100 across ' + data.risk.total_users + ' scored accounts', 660)
  line('Daily peak risk   /   UTC', 613, 15, true)
  data.history.forEach(({day, peak}, i) => {
    const y = 585 - 24*i
    line(day + '       ' + (peak === null ? 'No data' : peak + '/100'), y)
    if (peak !== null) page.drawRectangle({x:205,y,width:3.3*peak,height:9,color:teal})
  })
  line('Global model', 394, 15, true)
  line(model.trained ? model.samples + ' training events     /     ' + model.user_models + ' personal models' : 'Untrained', 370)
  const e = model.evaluation
  line(e ? 'Synthetic evaluation: precision ' + e.precision.toFixed(3) + '     recall ' + e.recall.toFixed(3) + '     F1 ' + e.f1.toFixed(3) : 'No labeled evaluation available', 349)
  line('Feature drift   /   ' + data.drift.samples + ' scored events', 301, 15, true)
  line('Mean change from training in standard deviations. Constant features have no scale.', 279)
  if (data.drift.state !== 'ready') line('Requires a trained model and 30 scored events in 24 hours.', 252)
  data.drift.features.forEach((f,i) => line(f.name + '     /     ' + (f.shift ?? 'changed from constant') + '     /     ' + f.baseline + ' to ' + f.current, 252 - i*24))
  line('Daily peaks include the current partial day. Feature drift alone cannot establish model accuracy.', 55, 10)
  return pdf.save()
}

export async function downloadReport(data: Overview, model: ModelStats) {
  const bytes = await reportBytes(data, model)
  const url = URL.createObjectURL(new Blob([new Uint8Array(bytes)], {type:'application/pdf'}))
  const link = document.createElement('a')
  link.href = url
  link.download = 'BTIS-risk-' + data.timestamp.slice(0,10) + '.pdf'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
