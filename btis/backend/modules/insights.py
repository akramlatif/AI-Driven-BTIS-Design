"""Compact UTC risk history and distribution checks for the dashboard."""
from datetime import datetime, timedelta
from sqlalchemy import func

from app import db, ml_engine
from models.behavior import BehaviorLog
from models.risk import RiskScore
from modules.ml_engine import event_features


def risk_history(now):
    today = now.date()
    start = today - timedelta(days=6)
    day = func.date(RiskScore.calculated_at)
    rows = db.session.query(day, func.max(RiskScore.overall_score)).filter(
        RiskScore.calculated_at >= datetime.combine(start, datetime.min.time()),
        RiskScore.calculated_at <= now
    ).group_by(day).all()
    peaks = {str(date): round(peak, 1) for date, peak in rows}
    dates = [(start + timedelta(days=i)).isoformat() for i in range(7)]
    return [dict(day=date, peak=peaks.get(date)) for date in dates]


def feature_shift(now):
    bundle = ml_engine.bundles.get(None)
    if not bundle:
        return dict(samples=0, features=[], state='untrained')
    events = BehaviorLog.query.filter(
        BehaviorLog.processed.is_(True), BehaviorLog.timestamp >= now - timedelta(days=1),
        BehaviorLog.timestamp <= now
    ).order_by(BehaviorLog.timestamp.desc(), BehaviorLog.id.desc()).limit(2000).all()
    if len(events) < 30:
        return dict(samples=len(events), features=[], state='insufficient')
    values = ml_engine.extract_features([event_features(e) for e in events])
    scaler = bundle['scaler']
    means = values.mean(axis=0)
    changes = []
    for name, current, baseline, std in zip(bundle['columns'], means, scaler.mean_, scaler.var_ ** 0.5):
        if std == 0 and current == baseline:
            continue
        shift = round(float((current - baseline) / std), 2) if std else None
        changes.append(dict(name=name, shift=shift, current=round(float(current), 3),
                            baseline=round(float(baseline), 3)))
    changes.sort(key=lambda f: abs(f['shift']) if f['shift'] is not None else float('inf'), reverse=True)
    return dict(samples=len(events), state='ready', features=changes[:5])
