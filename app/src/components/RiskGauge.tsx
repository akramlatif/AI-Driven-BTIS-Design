export function RiskGauge({score}: {score: number}) {
  const [level, color] = score >= 75 ? ['Critical', '#f87171']
    : score >= 50 ? ['High', '#fb923c']
    : score >= 25 ? ['Medium', '#facc15'] : ['Low', '#4ade80']
  return (
    <div className="flex justify-between items-center">
      <div>
        <div className="text-3xl font-bold tabular-nums">{score}</div>
        <span className="text-xs font-medium" style={{color}}>{level} risk</span>
      </div>
      <svg viewBox="0 0 100 60" className="w-20" aria-hidden="true">
        <path d="M8 52a42 42 0 0 1 84 0" fill="none" stroke="#334155" strokeWidth="11" />
        <path d="M8 52a42 42 0 0 1 84 0" fill="none" stroke={color} strokeWidth="11"
          pathLength="100" strokeDasharray={score + ' 100'} />
      </svg>
    </div>
  )
}
