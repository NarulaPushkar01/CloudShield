"""Create or reset a user locally; passwords never appear in command arguments."""
import argparse
import getpass
import os
import re
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dashboard.api.src.services.store import Store
from dashboard.api.src.services.auth import hash_password

p = argparse.ArgumentParser()
p.add_argument('username')
p.add_argument('--tenant', default='local')
p.add_argument('--role', choices=['viewer','analyst','admin'], default='admin')
p.add_argument('--db', default=os.getenv('CLOUDSHIELD_DB', 'data/cloudshield.db'))
a = p.parse_args()
if not re.fullmatch(r'[a-z0-9_.-]{1,80}', a.username) or not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', a.tenant):
    p.error('Use a simple username and tenant identifier.')
password = getpass.getpass('New password (at least 12 characters): ')
if len(password) < 12 or password != getpass.getpass('Confirm password: '):
    p.error('Password is too short or confirmation does not match.')
store = Store(a.db)
with store.connect() as db:
    db.execute('INSERT INTO users VALUES (?,?,?,?,1) ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, tenant=excluded.tenant, role=excluded.role, active=1', (a.username, a.tenant, a.role, hash_password(password)))
    db.execute('DELETE FROM sessions WHERE username=?', (a.username,))
    store.event(db, a.tenant, a.username, 'user_configured', 'local_admin', {'role':a.role})
print('User configured; previous sessions revoked.')
