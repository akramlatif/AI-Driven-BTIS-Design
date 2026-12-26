"""
Utility Helpers for BTIS
"""

import os
import logging
from datetime import datetime
from app import db

logger = logging.getLogger(__name__)

def create_admin_user():
    from flask import current_app
    from models.user import User, UserProfile
    from getpass import getpass
    if not User.query.filter_by(username='admin').first():
        password = os.getenv('BTIS_ADMIN_PASSWORD') or getpass('Choose initial admin password (12+ characters) ')
        if len(password) < 12:
            raise ValueError('Use at least 12 characters')
        admin = User(username='admin', email='admin@btis.local', role='admin', department='Security')
        admin.set_password(password)
        admin.profile = UserProfile()
        db.session.add(admin)
        db.session.commit()
    if current_app.config['DEMO_MODE']:
        create_demo_users()


DEMO_NAMES = ('john.doe', 'jane.smith', 'bob.wilson', 'alice.brown', 'malicious.user')


def create_demo_users():
    from app import ml_engine, risk_engine
    from models.user import User, UserProfile
    from models.behavior import BehaviorLog
    from secrets import token_urlsafe
    for name in DEMO_NAMES:
        if not User.query.filter_by(username=name).first():
            user = User(username=name, email=f'{name}@example.invalid', role='operator')
            user.set_password(token_urlsafe(32))
            user.profile = UserProfile()
            db.session.add(user)
    db.session.commit()
    if not BehaviorLog.query.filter(BehaviorLog.raw_data['source'].as_string() == 'demo_baseline').first():
        generate_demo_behavior()
        for user in User.query.filter(User.username.in_(DEMO_NAMES)).all():
            risk_engine.calculate_user_risk(user.id)
    if not ml_engine.get_model_stats()['trained']:
        ml_engine.retrain_all_models()


def baseline_events(user_id, seed):
    from models.behavior import BehaviorLog
    from datetime import timedelta
    from random import Random
    rng = Random(seed)
    for day in range(1, 9):
        start = (datetime.utcnow() - timedelta(days=day)).replace(hour=9, minute=0)
        for _ in range(12):
            action = rng.choice(['file_access', 'file_access', 'login', 'command', 'logout'])
            yield BehaviorLog(user_id=user_id, timestamp=start + timedelta(minutes=rng.randrange(480)),
                              action_type=action, sensitivity_level='high' if rng.random() < .08 else 'low',
                              session_duration_minutes=rng.randint(30, 480) if action == 'logout' else 0,
                              raw_data={'source': 'demo_baseline'})


def generate_demo_behavior():
    from models.user import User
    for user in User.query.filter(User.username.in_(DEMO_NAMES)).all():
        db.session.add_all(list(baseline_events(user.id, user.id)))
    db.session.commit()


def suspicious_events(user_id):
    from models.behavior import BehaviorLog
    from datetime import timedelta
    now = datetime.utcnow()
    start = now.replace(hour=2, minute=0, second=0)
    if start + timedelta(minutes=5) > now:
        start -= timedelta(days=1)
    actions = ['login'] + ['file_download'] * 50 + ['data_export', 'privilege_escalation']
    for index, action in enumerate(actions):
        yield BehaviorLog(user_id=user_id, timestamp=start + timedelta(seconds=index * 5),
                          action_type=action, sensitivity_level='critical' if index else 'low',
                          raw_data={'source': 'demo_scenario'})


def evaluation_events():
    # Independent examples only, never persisted or used for model fitting.
    for event in baseline_events(None, 202601):
        yield event, False
    for event in suspicious_events(None):
        yield event, True


def format_datetime(dt):
    """Format datetime for display"""
    if not dt:
        return None
    return dt.strftime('%Y-%m-%d %H:%M:%S')


def calculate_time_diff(start, end):
    """Calculate time difference in minutes"""
    if not start or not end:
        return 0
    diff = end - start
    return int(diff.total_seconds() / 60)


def sanitize_input(text):
    """Sanitize user input"""
    if not text:
        return ''
    # Remove potentially dangerous characters
    import re
    return re.sub(r'[<>&"\']', '', str(text))


def generate_report_filename(report_type, extension='pdf'):
    """Generate standardized report filename"""
    timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
    return f"btis_{report_type}_{timestamp}.{extension}"
