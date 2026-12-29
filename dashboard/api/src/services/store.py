"""Tenant-scoped durable records and an append-only event history."""
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def now():
    return datetime.now(timezone.utc).isoformat()


class Conflict(Exception):
    pass


class Store:
    def __init__(self, path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript('''
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS records (
                tenant TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL,
                body TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY(tenant, kind, id));
            CREATE INDEX IF NOT EXISTS record_status ON records(tenant,kind,json_extract(body,'$.status'));
            CREATE INDEX IF NOT EXISTS record_timestamp ON records(tenant,kind,json_extract(body,'$.timestamp') DESC,id DESC);
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL,
                resource TEXT NOT NULL, event TEXT NOT NULL, actor TEXT NOT NULL,
                timestamp TEXT NOT NULL, details TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS events_resource ON events(tenant,resource,seq);
            CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
                BEGIN SELECT RAISE(ABORT,'Audit events cannot be updated'); END;
            CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
                BEGIN SELECT RAISE(ABORT,'Audit events cannot be deleted'); END;
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY, tenant TEXT NOT NULL, role TEXT NOT NULL,
                password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS sessions (
                hash TEXT PRIMARY KEY, username TEXT NOT NULL, csrf TEXT NOT NULL, expires REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS login_attempts (key TEXT NOT NULL, time REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS attempts_time ON login_attempts(key,time);
            CREATE TABLE IF NOT EXISTS idempotency (
                tenant TEXT NOT NULL, key TEXT NOT NULL, fingerprint TEXT NOT NULL,
                action_id TEXT NOT NULL, PRIMARY KEY(tenant,key));
            ''')
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def list(self, tenant, kind):
        with self.connect() as db:
            return [dict(json.loads(r['body']), revision=r['revision']) for r in
                    db.execute('SELECT body,revision FROM records WHERE tenant=? AND kind=?', (tenant, kind))]

    def page(self, tenant, kind, limit, offset, filters=None, query='', search_fields=(), sort='timestamp'):
        fields={'status','severity','action_type','id','rule_name','source_ip','target_resource','mitre_tactic','owner','timestamp','created_at'}
        if sort not in fields or any(f not in fields for f in (*search_fields,*(filters or {}))):
            raise ValueError('Unsupported record field.')
        where=['tenant=?','kind=?'];values=[tenant,kind]
        for field,value in (filters or {}).items():
            if value is not None:
                where.append(f"json_extract(body,'$.{field}')=?");values.append(value)
        if query and search_fields:
            where.append('('+' OR '.join(f"instr(lower(COALESCE(json_extract(body,'$.{field}'),'')),lower(?))>0" for field in search_fields)+')')
            values.extend([query]*len(search_fields))
        condition=' AND '.join(where)
        with self.connect() as db:
            total=db.execute('SELECT count(*) FROM records WHERE '+condition,values).fetchone()[0]
            rows=db.execute(f"SELECT body,revision FROM records WHERE {condition} ORDER BY json_extract(body,'$.{sort}') DESC,id DESC LIMIT ? OFFSET ?",[*values,limit,offset]).fetchall()
        return {'items':[dict(json.loads(r['body']),revision=r['revision']) for r in rows],'total':total,
                'next_cursor':offset+limit if offset+limit<total else None}

    def get(self, tenant, kind, rid):
        with self.connect() as db:
            r = db.execute('SELECT body,revision FROM records WHERE tenant=? AND kind=? AND id=?', (tenant, kind, rid)).fetchone()
        return dict(json.loads(r['body']), revision=r['revision']) if r else None

    def save(self, tenant, kind, body, actor='system', event='updated', expected=None):
        body = dict(body)
        body.pop('revision', None)
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT revision FROM records WHERE tenant=? AND kind=? AND id=?', (tenant, kind, body['id'])).fetchone()
            if expected is not None and (not row or row['revision'] != expected):
                raise Conflict('Record changed. Reload before saving.')
            revision = row['revision'] + 1 if row else 1
            db.execute('INSERT INTO records VALUES (?,?,?,?,?) ON CONFLICT(tenant,kind,id) DO UPDATE SET body=excluded.body, revision=excluded.revision',
                       (tenant, kind, body['id'], json.dumps(body), revision))
            self.event(db, tenant, body['id'], event, actor, {'kind': kind, 'revision': revision, 'status': body.get('status'), 'owner': body.get('owner')})
        return dict(body, revision=revision)

    @staticmethod
    def event(db, tenant, resource, event, actor, details):
        db.execute('INSERT INTO events(tenant,resource,event,actor,timestamp,details) VALUES (?,?,?,?,?,?)',
                   (tenant, resource, event, actor, now(), json.dumps(details)))

    def history(self, tenant, resource):
        with self.connect() as db:
            return [dict(r, details=json.loads(r['details'])) for r in db.execute(
                'SELECT * FROM events WHERE tenant=? AND resource=? ORDER BY seq', (tenant, resource))]

    def action(self, tenant, key, fingerprint, body, actor):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            existing = db.execute('SELECT * FROM idempotency WHERE tenant=? AND key=?', (tenant, key)).fetchone()
            if existing:
                if existing['fingerprint'] != fingerprint:
                    raise Conflict('Idempotency key was used for a different request.')
                r = db.execute("SELECT body,revision FROM records WHERE tenant=? AND kind='action' AND id=?", (tenant, existing['action_id'])).fetchone()
                return dict(json.loads(r['body']), revision=r['revision'])
            db.execute('INSERT INTO idempotency VALUES (?,?,?,?)', (tenant, key, fingerprint, body['id']))
            db.execute('INSERT INTO records VALUES (?,?,?,?,1)', (tenant, 'action', body['id'], json.dumps(body)))
            self.event(db, tenant, body['id'], 'requested', actor, {'action_type': body['action_type'], 'target': body['target'], 'mode': body['mode']})
        return dict(body, revision=1)

    def claim_job(self):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            rows = db.execute("SELECT tenant,id,body,revision FROM records WHERE kind='action' AND json_extract(body,'$.status')='queued' ORDER BY rowid LIMIT 1").fetchall()
            for r in rows:
                body = json.loads(r['body'])
                if body['status'] != 'queued':
                    continue
                body.update(status='running', started_at=now())
                db.execute("UPDATE records SET body=?,revision=revision+1 WHERE tenant=? AND kind='action' AND id=?", (json.dumps(body), r['tenant'], r['id']))
                self.event(db, r['tenant'], r['id'], 'started', 'worker', {})
                return r['tenant'], dict(body, revision=r['revision'] + 1)
        return None

    def recover_jobs(self):
        # A single worker owns execution. Never repeat an external call after an ambiguous crash.
        with self.connect() as db:
            rows = db.execute("SELECT tenant,body,revision FROM records WHERE kind='action'").fetchall()
        for r in rows:
            b = json.loads(r['body'])
            if b['status'] == 'running':
                b.update(status='needs_review', error='Worker interrupted; verify the provider result before retrying.', finished_at=now())
                self.save(r['tenant'], 'action', b, event='interrupted', expected=r['revision'])
