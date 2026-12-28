"""Build public dashboard fixtures exclusively from a fresh synthetic database."""
import json
import os
from pathlib import Path
import secrets
import tempfile


def main():
    password = secrets.token_urlsafe(30)
    with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as storage:
        os.environ.update(
            DATABASE_URL='sqlite:///:memory:', BTIS_MODEL_DIR=storage,
            BTIS_ADMIN_PASSWORD=password, BTIS_ENV='test', BTIS_DEMO='0',
            PYTHON_DOTENV_DISABLED='1', ALERT_EMAIL_ENABLED='false',
            JWT_SECRET_KEY=secrets.token_urlsafe(40), SECRET_KEY=secrets.token_urlsafe(40)
        )
        from app import app, initialize_system
        app.config.update(TESTING=True, DEMO_MODE=True)
        initialize_system()
        client = app.test_client()
        token = client.post('/api/auth/login', json={'username': 'admin', 'password': password}).json['access_token']

        def request(path, method='GET'):
            response = client.open('/api/' + path, method=method, headers={'Authorization': 'Bearer ' + token})
            if response.status_code != 200:
                raise RuntimeError(path)
            return response.json

        def pick(row, fields):
            return {key: row[key] for key in fields.split()}

        def snapshot():
            overview = request('dashboard/overview')
            overview['recent_activity'] = [
                pick(event, 'id username action_type timestamp processed is_anomalous')
                for event in overview['recent_activity']
            ]
            overview['critical_alerts'] = [pick(a, 'severity title') for a in overview['critical_alerts']]
            alerts = [pick(a, 'alert_id username title description severity detected_at status risk_score')
                      for a in request('alerts/')['alerts']]
            users, timelines = [], {}
            for row in request('dashboard/users-at-risk?limit=100')['users']:
                user = pick(row['user'], 'id username role is_flagged last_login')
                user['email'] = user['username'] + '@example.invalid'
                users.append({'user': user, 'risk_score': pick(row['risk_score'], 'overall_score risk_level calculated_at')})
                timeline = request('behavior/timeline/' + str(user['id']))['timeline']
                timelines[user['id']] = [pick(event, 'action_type timestamp') for event in timeline[-10:]]
            return dict(overview=overview, alerts=alerts, users=users, timelines=timelines)

        preview = dict(baseline=snapshot(), model=request('ml/status')['status'])
        preview['simulation'] = request('simulation/insider-threat', 'POST')
        preview['incident'] = snapshot()
        output = Path(__file__).resolve().parents[2] / 'app/src/lib/preview.json'
        output.write_text(json.dumps(preview, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
