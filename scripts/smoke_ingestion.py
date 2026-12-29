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
            response=c.post('/api/environments',json={'name':'HTTP smoke','account_id':'123456789012','region':'us-east-1'});response.raise_for_status()
            response=c.post('/api/sources',json={'name':'File collector','dataset':'cloudtrail','environment_id':response.json()['id']});response.raise_for_status()
            source=response.json();token_file=folder/'token';token_file.write_text(source['token']);os.chmod(token_file,0o600)
            data=folder/'events.jsonl';anchor=datetime.now(timezone.utc)-timedelta(seconds=50)
            rows=[{'id':f'smoke-{i}','timestamp':(anchor+timedelta(seconds=i*5)).isoformat(),'event':{'dataset':'cloudtrail','action':'ConsoleLogin','outcome':'failure'},'source':{'ip':'198.51.100.25'}} for i in range(6)]
            data.write_text(''.join(json.dumps(r)+'\n' for r in rows))
            args=[sys.executable,str(root/'collector/agent.py'),'--url',url,'--token-file',str(token_file),'--file',str(data),'--checkpoint',str(folder/'checkpoint'),'--deadletter',str(folder/'dead.jsonl'),'--once']
            first=subprocess.run(args,cwd=root,capture_output=True,text=True,check=True)
            assert json.loads(first.stdout)['accepted']==6
            alerts=c.get('/api/alerts').json()['items'];created=[a for a in alerts if a.get('source_id')==source['id']]
            assert len(created)==1
            evidence=c.get('/api/alerts/'+created[0]['id']+'/evidence').json()
            assert evidence['total']==6 and all(e.get('raw_sha256') for e in evidence['items'])
            (folder/'checkpoint').unlink()  # Explicit replay verifies API deduplication.
            second=subprocess.run(args,cwd=root,capture_output=True,text=True,check=True)
            assert json.loads(second.stdout)['duplicates']==6
            assert c.get('/api/sources').json()['items'][0]['accepted']==6
            print('PASS: real HTTP enrollment, authenticated file collection, six evidence records, one correlated detection, replay deduplication.')
    finally:
        server.terminate()
        try:server.wait(timeout=10)
        except subprocess.TimeoutExpired:server.kill();server.wait()
