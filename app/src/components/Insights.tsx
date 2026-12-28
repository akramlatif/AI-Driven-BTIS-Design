import type { Action, Overview } from '@/lib/api'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'

export function RiskHistory({history}: Pick<Overview, 'history'>) {
  return <Card className="bg-slate-900 border-slate-800">
    <CardHeader><CardTitle>Daily peak risk · 7 days UTC</CardTitle></CardHeader>
    <CardContent>
      <div className="grid grid-cols-7 gap-1 text-center text-xs tabular-nums">
        {history.map(({day,peak}) => <div key={day} title={day}>
          <span>{peak ?? '—'}</span>
          <div className="flex items-end bg-slate-800 h-16 my-2 rounded overflow-hidden">
            {peak !== null && <div className="w-full bg-cyan-400" style={{height: peak + '%'}} />}
          </div>
          <span className="text-slate-300">{day.slice(5)}</span>
        </div>)}
      </div>
      <p className="mt-3 text-xs text-slate-400">Highest recorded account score each day, out of 100. A dash means no scores were recorded.</p>
    </CardContent>
  </Card>
}

export function Drift({drift}: Pick<Overview, 'drift'>) {
  return <Card className="bg-slate-900 border-slate-800">
    <CardHeader><CardTitle>Feature drift · 24 hours</CardTitle></CardHeader>
    <CardContent className="space-y-3 text-sm">
      <p className="text-slate-300">{drift.samples} scored events · Up to 2,000 recent events compared with the global training baseline.</p>
      {drift.state === 'ready' ? <>
        <p className="text-slate-400">Largest mean shifts in training standard deviations. A shift can reflect a change in workload. Accuracy requires labeled outcomes.</p>
        {drift.features.map(f => <div key={f.name} className="flex flex-wrap justify-between gap-2 border-t border-slate-800 pt-2">
          <span>{f.name.replaceAll('_',' ')}</span>
          <span className="text-slate-300 tabular-nums">{f.baseline} → {f.current}</span>
          <span className="text-cyan-300">{f.shift === null ? 'Changed from constant' : f.shift + ' σ'}</span>
        </div>)}
      </> : <p>Requires a trained global model and at least 30 scored events.</p>}
    </CardContent>
  </Card>
}

export function Audit({actions}: {actions: Action[]}) {
  return <Card className="bg-slate-900 border-slate-800">
    <CardHeader><CardTitle>Analyst activity · Latest 50 actions</CardTitle></CardHeader>
    <CardContent>
      {!actions.length && <p>No recorded actions yet.</p>}
      {actions.map(entry => <div key={entry.id} className="grid md:grid-cols-4 gap-2 py-3 border-b border-slate-800 text-sm break-words">
        <time className="text-slate-400">{entry.timestamp.slice(0,19).replace('T',' ')} UTC</time>
        <span>{entry.actor}</span><span className="text-cyan-300">{entry.action.replaceAll('_',' ')}</span><span>{entry.target}</span>
      </div>)}
    </CardContent>
  </Card>
}
