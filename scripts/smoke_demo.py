"""Exercise the actual local HTTP server with an isolated, disposable demo database."""
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import httpx
from dashboard.api.src.services.auth import hash_password
from dashboard.api.src.services.store import Store


def main():
    with tempfile.TemporaryDirectory(prefix='cloudshield-smoke-') as temporary:
        database = Path(temporary) / 'smoke.db'
        password = secrets.token_urlsafe(24)
        store = Store(database)
        with store.connect() as db:
            db.execute('INSERT INTO users VALUES (?,?,?,?,1)', ('smoke', 'smoke', 'admin', hash_password(password)))
        with socket.socket() as socket_handle:
            socket_handle.bind(('127.0.0.1', 0))
            port = socket_handle.getsockname()[1]
        settings = dict(os.environ, CLOUDSHIELD_DB=str(database), CLOUDSHIELD_MODE='demo', CLOUDSHIELD_SECURE_COOKIES='false')
        settings.pop('CLOUDSHIELD_ALLOW_LIVE_ACTIONS', None)
        command = [sys.executable, '-m', 'uvicorn', 'dashboard.api.src.main:app', '--host', '127.0.0.1', '--port', str(port), '--workers', '1', '--no-proxy-headers']
        with tempfile.TemporaryFile(mode='w+') as output:
            process = subprocess.Popen(command, cwd=ROOT, env=settings, stdout=output, stderr=output)
            try:
                with httpx.Client(base_url=f'http://127.0.0.1:{port}', timeout=10, trust_env=False) as client:
                    for _ in range(100):
                        try:
                            if client.get('/api/ready').status_code == 200:
                                break
                        except httpx.TransportError:
                            pass
                        if process.poll() is not None:
                            raise RuntimeError('Server exited during startup')
                        time.sleep(.1)
                    else:
                        raise RuntimeError('Server did not become ready')
                    assert client.get('/api/alerts').status_code == 401
                    login = client.post('/api/auth/login', json={'username': 'smoke', 'password': password})
                    login.raise_for_status()
                    client.headers['X-CSRF-Token'] = login.json()['csrf']
                    overview = client.get('/api/overview')
                    assert overview.json()['total_alerts'] == 5
                    created = client.post('/api/alerts', json={'rule_name': 'HTTP persistence check', 'risk_score': 0})
                    assert created.status_code == 201
                    case = created.json()['alert']
                    assert store.get('smoke', 'alert', case['id'])['risk_score'] == 0
                    registered = client.post('/api/environments', json={'name': 'HTTP demo environment', 'account_id': '123456789012', 'region': 'us-east-1'})
                    assert registered.status_code == 201
                    job = client.post('/api/actions', json={'action_type': 'environment_verify', 'target': registered.json()['id'], 'reason': 'Disposable smoke test', 'idempotency_key': secrets.token_hex(16)})
                    assert job.status_code == 202
                    for _ in range(50):
                        status = client.get('/api/actions/' + job.json()['id']).json()['action']['status']
                        if status == 'simulated':
                            break
                        assert status in ('queued', 'running'), status
                        time.sleep(.1)
                    else:
                        raise RuntimeError('Demo worker did not complete')
                    assert client.get('/api/health').json()['worker'] == 'running'
                    replay=client.post('/api/demo/scenario',json={})
                    assert replay.status_code==201,replay.text
                    replay=replay.json()
                    assert replay['events_processed']==12 and replay['detections_created']==6
                    detail=client.get('/api/alerts/'+replay['alert_ids'][0]).json()
                    assert len(detail['related_logs'])==5
                    isolation=client.post('/api/actions',json={'action_type':'host_isolation','target':replay['asset_id'],'reason':'Presentation response smoke','idempotency_key':secrets.token_hex(16)}).json()
                    approved=client.post('/api/actions/'+isolation['id']+'/approve',json={'revision':isolation['revision'],'approve':True,'reason':'Reviewed simulation request'})
                    assert approved.status_code==200,approved.text
                    for _ in range(50):
                        result=client.get('/api/actions/'+isolation['id']).json()
                        if result['action']['status']=='simulated':break
                        assert result['action']['status'] in ('queued','running')
                        time.sleep(.1)
                    else:raise RuntimeError('Presentation isolation simulation did not finish')
                    assert [event['event'] for event in result['events']]==['requested','approved','started','simulated']
                    assert client.post('/api/auth/logout').status_code == 200
                    assert client.get('/api/overview').status_code == 401
                print('HTTP smoke passed: authentication, persistent cases, environment jobs, 12-event/6-detection replay, linked evidence, approved simulation and logout.')
            except Exception:
                output.seek(0)
                print(output.read(), file=sys.stderr)
                raise
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


if __name__ == '__main__':
    main()
