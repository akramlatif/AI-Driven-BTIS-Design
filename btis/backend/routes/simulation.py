"""Only enabled for the separate demo database."""
from datetime import datetime, timedelta
from flask import Blueprint, jsonify
from app import db, ml_engine, risk_engine
from models.user import User
from utils.helpers import baseline_events, suspicious_events

simulation_bp = Blueprint('simulation', __name__)


@simulation_bp.post('/insider-threat')
def simulate_insider_threat():
    return run_simulation('insider_threat')


def run_simulation(kind, user_id=None):
    if kind not in ('normal', 'insider_threat'):
        return jsonify(error='Unknown scenario'), 400
    user = db.session.get(User, user_id) if user_id else User.query.filter_by(username='malicious.user').first()
    if not user or user.role == 'admin':
        return jsonify(error='Select a demo user'), 400
    if kind == 'normal':
        events = list(baseline_events(user.id, 100))[:6]
        for i, event in enumerate(events):
            event.timestamp = datetime.utcnow() - timedelta(minutes=6-i)
            event.raw_data = {'source': 'demo_scenario'}
    else:
        events = list(suspicious_events(user.id))
    try:
        ml_engine.score_events(events)
    except RuntimeError:
        return jsonify(error='Train the demo model before simulating'), 503
    db.session.add_all(events)
    db.session.commit()
    score = risk_engine.calculate_user_risk(user.id)
    if score is None:
        return jsonify(error='Events recorded but risk calculation failed'), 500
    return jsonify(success=True, user=user.username, logs_created=len(events),
                   anomalies=sum(e.is_anomalous for e in events),
                   new_risk_score=score.overall_score, risk_level=score.risk_level)
