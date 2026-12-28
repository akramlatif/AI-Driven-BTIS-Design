"""CI only. Run on the disposable Compose stack before and after restart."""
import os
from pathlib import Path
import sys
import requests

base = 'http://127.0.0.1:8000/api'
session = requests.Session()
session.trust_env = False
token_file = Path('/tmp/test-session')
before = sys.argv[1] == 'before'
if before:
    response = session.post(base + '/auth/login', json={
        'username': 'admin', 'password': os.environ['BTIS_ADMIN_PASSWORD']
    }, timeout=15)
    response.raise_for_status()
    token_file.write_text(response.json()['access_token'])
session.headers['Authorization'] = 'Bearer ' + token_file.read_text()
session.get(base + '/auth/verify', timeout=10).raise_for_status()
if before:
    session.post(base + '/users/1/flag', json={'is_flagged': True}, timeout=10).raise_for_status()
else:
    actions = session.get(base + '/dashboard/audit', timeout=10).json()['actions']
    assert actions[0]['action'] == 'flag' and actions[0]['actor'] == 'admin'
    assert session.get(base + '/dashboard/overview', timeout=10).json()['users']['flagged'] == 1
    session.post(base + '/auth/logout', timeout=10).raise_for_status()
    assert session.get(base + '/auth/verify', timeout=10).status_code == 401
    token_file.unlink()
