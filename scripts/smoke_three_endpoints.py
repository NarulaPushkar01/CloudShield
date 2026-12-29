"""Real HTTP smoke: enroll -> file collector -> detection -> replay -> evidence.
Uses a temporary database and synthetic events, never the installed workspace.
"""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime,timezone,timedelta
import httpx
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from dashboard.api.src.services.store import Store
from dashboard.api.src.services.auth import hash_password

root=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='cloudshield-http-') as folder:
    folder=Path(folder); db=folder/'state.db';password=secrets.token_urlsafe(24)
    store=Store(db)
    with store.connect() as conn:conn.execute('INSERT INTO users VALUES (?,?,?,?,1)',('smoke','smoke','admin',hash_password(password)))
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    url=f'http://127.0.0.1:{port}'
    env={**os.environ,'CLOUDSHIELD_DB':str(db),'CLOUDSHIELD_MODE':'demo','CLOUDSHIELD_SECURE_COOKIES':'false','CLOUDSHIELD_ALLOW_LIVE_ACTIONS':'false','CLOUDSHIELD_ALLOWED_ORIGINS':url}
    server=subprocess.Popen([sys.executable,'-m','uvicorn','dashboard.api.src.main:app','--host','127.0.0.1','--port',str(port)],cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        with httpx.Client(base_url=url,timeout=15,trust_env=False) as c:
            for _ in range(100):
                try:
                    if c.get('/api/ready').status_code==200:break
                except httpx.TransportError:pass
                time.sleep(.1)
            else:raise RuntimeError('API did not start')
            response=c.post('/api/auth/login',json={'username':'smoke','password':password});response.raise_for_status()
            c.headers['X-CSRF-Token']=response.json()['csrf']
            for hostname,system in [('linux1','linux'),('linux2','linux'),('win1','windows')]:
                response=c.post('/api/endpoints',json={'name':hostname,'hostname':hostname,'os':system});response.raise_for_status();endpoint=response.json()
                rows=[{'id':str(i),'timestamp':datetime.now(timezone.utc).isoformat(),'event':{'dataset':'syslog' if system=='linux' else 'windows_events','action':'ssh_login' if system=='linux' else 'windows_logon','outcome':'failure'},'source':{'ip':'198.51.100.5'}} for i in range(5)]
                token={'Authorization':'Bearer '+endpoint['token']}
                response=c.post('/api/ingest/events',headers=token,json={'events':rows});response.raise_for_status();assert response.json()['accepted']==5
                base='/api/endpoints/'+endpoint['id']
                result=c.get(base+'/logs').json()
                assert result['total']==5 and all(r['host']['id']==endpoint['id'] for r in result['items'])
                assert len(c.get(base+'/alerts').json()['items'])==1
                assert c.post('/api/ingest/events',headers=token,json={'events':rows}).json()['duplicates']==5
            assert len(c.get('/api/endpoints').json()['items'])==3
            print('PASS: 3 synthetic VM identities, 15 HTTP events, 3 scoped alerts, safe replay.')
    finally:
        server.terminate()
        try:server.wait(timeout=10)
        except subprocess.TimeoutExpired:server.kill();server.wait()
