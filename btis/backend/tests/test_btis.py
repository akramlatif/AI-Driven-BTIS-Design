"""Flask integration tests with no external mail, database, or model state."""
import logging
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

storage = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
password = secrets.token_urlsafe(20)
os.environ.update(
    DATABASE_URL=os.getenv('BTIS_TEST_DATABASE_URL', 'sqlite:///:memory:'), BTIS_MODEL_DIR=storage.name,
    BTIS_ADMIN_PASSWORD=password, BTIS_ENV='test', BTIS_DEMO='0',
    PYTHON_DOTENV_DISABLED='1', ALERT_EMAIL_ENABLED='false',
    JWT_SECRET_KEY=secrets.token_urlsafe(40), SECRET_KEY=secrets.token_urlsafe(40)
)
logging.disable(logging.WARNING)
from app import app, db, initialize_system, ml_engine, risk_engine, socketio
from models.alert import Alert
from models.behavior import BehaviorLog
from models.risk import RiskScore
from models.user import User, UserSession
from modules.ml_engine import MLEngine
from utils.helpers import create_demo_users


def tearDownModule():
    with app.app_context():
        db.session.remove()
        db.engine.dispose()
    storage.cleanup()


class SystemTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.config.update(TESTING=True)
        initialize_system()
        with app.app_context():
            admin = User.query.filter_by(username='admin').one()
            for role in ['operator', 'analyst']:
                db.session.add(User(username=role, role=role, email=role + '@example.invalid',
                                    password_hash=admin.password_hash))
            db.session.commit()

    def setUp(self):
        app.config['DEMO_MODE'] = False
        with app.app_context():
            UserSession.query.update({'is_active': False})
            db.session.commit()
        self.client = app.test_client()
        self.headers = self.login('admin')

    def login(self, username):
        response = self.client.post('/api/auth/login', json=dict(username=username, password=password))
        self.assertEqual(response.status_code, 200, response.json)
        return {'Authorization': 'Bearer ' + response.json['access_token']}

    def test_sessions_count_users_and_logout_revokes_only_one_session(self):
        second = self.login('admin')
        overview = self.client.get('/api/dashboard/overview', headers=self.headers)
        self.assertEqual(overview.json['users']['active_now'], 1)
        self.assertEqual(self.client.post('/api/auth/logout', headers=second).status_code, 200)
        self.assertEqual(self.client.get('/api/auth/verify', headers=second).status_code, 401)
        self.assertEqual(self.client.get('/api/auth/verify', headers=self.headers).status_code, 200)

    def test_permissions_and_flags(self):
        operator = self.login('operator')
        analyst = self.login('analyst')
        for headers in (operator, analyst):
            for path in ('users/', 'ml/retrain-all', 'alerts/rules'):
                self.assertEqual(self.client.post('/api/' + path, headers=headers).status_code, 403)
        path = '/api/users/2/flag'
        self.assertEqual(self.client.post(path, headers=operator).status_code, 403)
        self.assertEqual(self.client.post(path, headers=analyst, json={'flag': False}).status_code, 400)
        for flag in (True, False):
            response = self.client.post(path, headers=analyst, json={'is_flagged': flag})
            self.assertEqual(response.json['user']['is_flagged'], flag)

        audit = '/api/dashboard/audit'
        self.assertEqual(self.client.get(audit, headers=operator).status_code, 403)
        entries = self.client.get(audit, headers=analyst).json['actions']
        self.assertEqual([(row['actor'], row['action']) for row in entries[:2]],
                         [('analyst', 'unflag'), ('analyst', 'flag')])

    def test_disable_revokes_session(self):
        credentials = self.login('analyst')
        with app.app_context():
            uid = User.query.filter_by(username='analyst').one().id
        path = f'/api/users/{uid}'
        for data in ({'role': 'unknown'}, {'password': 'short'}):
            response = self.client.put(path, headers=self.headers, json=data)
            self.assertEqual(response.status_code, 400)
        try:
            self.assertEqual(self.client.put(path, headers=self.headers, json={'is_active': False}).status_code, 200)
            self.assertEqual(self.client.get('/api/dashboard/overview', headers=credentials).status_code, 401)
            response = self.client.post('/api/auth/login', json=dict(username='analyst', password=password))
            self.assertEqual(response.status_code, 403)
        finally:
            self.client.put(path, headers=self.headers, json={'is_active': True})
        self.assertEqual(self.client.get('/api/dashboard/overview', headers=credentials).status_code, 401)

    def test_risk_bands(self):
        for score, label in [(0, 'low'), (24.99, 'low'), (25, 'medium'), (50, 'high'), (75, 'critical')]:
            self.assertEqual(risk_engine._get_risk_level(score), label)

    def test_model_unavailable(self):
        invalid = self.client.post('/api/behavior/log', headers=self.headers, json={'action_type': 'test', 'raw_data': []})
        self.assertEqual(invalid.status_code, 400)
        with patch.object(ml_engine, 'bundles', {}):
            self.assertFalse(self.client.get('/api/health').json['trained'])
            for path in ('detect', 'explain', 'detect-batch'):
                response = self.client.post('/api/ml/' + path, headers=self.headers, json={
                    'behavior_data': {'login_hour': 1}, 'behavior_data_list': [{'login_hour': 1}]})
                self.assertEqual(response.status_code, 503)
            with self.assertLogs('routes.behavior', level='ERROR'):
                event = self.client.post('/api/behavior/log', headers=self.headers, json={'action_type': 'login'})
            self.assertEqual(event.status_code, 202)
            self.assertIsNone(event.json['anomaly_detected'])
            with app.app_context():
                self.assertFalse(db.session.get(BehaviorLog, event.json['log_id']).processed)

    def test_demo_disabled(self):
        for path in ('simulation/insider-threat', 'behavior/simulate'):
            self.assertEqual(self.client.post('/api/' + path, headers=self.headers).status_code, 404)

    def test_pipeline(self):
        app.config['DEMO_MODE'] = True
        with app.app_context():
            create_demo_users()
            target = User.query.filter_by(username='malicious.user').one()
            initial = RiskScore.get_current_score(target.id)
            self.assertEqual(initial.risk_level, 'low')
            self.assertFalse(Alert.query.count())
        path = '/api/simulation/insider-threat'
        self.assertEqual(self.client.post(path).status_code, 401)
        self.assertEqual(self.client.post(path, headers=self.login('operator')).status_code, 403)
        self.assertEqual(self.client.post('/api/ml/retrain-all', headers=self.headers).status_code, 200)
        stats = self.client.get('/api/ml/status', headers=self.headers).json['status']
        self.assertTrue(stats['trained'])
        self.assertEqual(stats['samples'], 480)
        self.assertEqual(stats['evaluation']['samples'], 149)
        loaded = MLEngine(storage.name)
        loaded.initialize_models()
        self.assertEqual(stats, loaded.get_model_stats())
        socket = socketio.test_client(app, auth={'token': self.headers['Authorization'].split()[1]})
        self.assertTrue(socket.is_connected())
        self.assertFalse(socketio.test_client(app).is_connected())
        simulation = self.client.post(path, headers=self.headers)
        self.assertEqual(simulation.status_code, 200, simulation.json)
        self.assertEqual(simulation.json['logs_created'], 53)
        self.assertIn('alerts_changed', [event['name'] for event in socket.get_received()])
        socket.disconnect()
        with app.app_context():
            alert = Alert.query.one()
            self.assertEqual(alert.risk_score, simulation.json['new_risk_score'])
            self.assertEqual(alert.risk_score, RiskScore.get_current_score(alert.user_id).overall_score)
            self.assertNotEqual(alert.risk_score, 87.5)
            risk_engine.calculate_user_risk(alert.user_id)
            self.assertEqual(Alert.query.count(), 1)
            url = '/api/alerts/' + alert.alert_id
        users = self.client.get('/api/dashboard/users-at-risk', headers=self.headers).json['users']
        self.assertEqual(users[0]['user']['username'], 'malicious.user')
        for action, status in [('acknowledge', 'acknowledged'), ('resolve', 'resolved')]:
            response = self.client.post(url + '/' + action, headers=self.headers, json={})
            self.assertEqual(response.json['alert']['status'], status)
        self.assertEqual(self.client.post(url + '/acknowledge', headers=self.headers).status_code, 400)
        audit = self.client.get('/api/dashboard/audit', headers=self.headers).json['actions']
        self.assertEqual([a['action'] for a in audit[:2]], ['resolve', 'acknowledge'])
        data = self.client.get('/api/dashboard/overview', headers=self.headers).json
        self.assertEqual(len(data['history']), 7)
        self.assertIsNotNone(data['history'][-1]['peak'])
        self.assertEqual(data['drift']['state'], 'ready')
        self.assertGreater(len(data['drift']['features']), 0)
        event = self.client.post('/api/behavior/log', headers=self.headers, json={'action_type': 'command'})
        self.assertEqual(event.status_code, 201)
        self.assertTrue(event.json['processed'])
        self.assertEqual(self.client.get('/api/dashboard/system-health', headers=self.headers).json['overall_status'], 'healthy')

    def test_z_pagination_and_filters(self):
        with app.app_context():
            admin = User.query.filter_by(username='admin').one()
            for i in range(105):
                user = User(username=f'page-{i}', email=f'p{i}@example.invalid',
                            role='operator', password_hash=admin.password_hash)
                db.session.add(user)
                db.session.flush()
                db.session.add(RiskScore(user_id=user.id, overall_score=60))
                db.session.add(Alert(alert_id=f'page-{i}', title='100% test', description='demo',
                                     category='test', alert_type='test', user_id=user.id,
                                     severity='high' if i < 100 else 'medium', risk_score=60))
            db.session.commit()
        def get(path):
            return self.client.get('/api/' + path, headers=self.headers).json
        first = get('dashboard/users-at-risk?limit=100')
        second = get('dashboard/users-at-risk?limit=100&page=2')
        ids = [r['user']['id'] for r in first['users'] + second['users']]
        self.assertGreaterEqual(len(set(ids)), 105)
        self.assertEqual(len(ids), first['pagination']['total'])
        page = get('alerts/?per_page=10&page=2&severity=high&search=PAGE-')
        self.assertEqual(page['counts'], {'high': 100, 'medium': 5})
        self.assertEqual(page['pagination']['pages'], 10)
        self.assertEqual(len(page['alerts']), 10)
        self.assertEqual(get('alerts/?search=100%25')['pagination']['total'], 105)
