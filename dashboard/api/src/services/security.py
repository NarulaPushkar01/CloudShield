"""TOTP enrollment and encrypted secret storage; all security changes are audited."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from pathlib import Path
from urllib.parse import quote
from cryptography.fernet import Fernet
from fastapi import HTTPException
from .auth import verify_password
from .store import now


def cipher(store):
    key=os.getenv('CLOUDSHIELD_ENCRYPTION_KEY')
    if not key:
        path=Path(store.path).resolve().parent/'cloudshield-secrets.key'
        if not path.exists():
            try:
                fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'wb') as f:f.write(Fernet.generate_key());f.flush();os.fsync(f.fileno())
            except FileExistsError:pass
        key=path.read_bytes()
    return Fernet(key)


def code(secret,step):
    raw=base64.b32decode(secret+'='*((8-len(secret)%8)%8))
    digest=hmac.new(raw,struct.pack('>Q',step),hashlib.sha1).digest()
    offset=digest[-1]&15
    return f'{(struct.unpack(">I",digest[offset:offset+4])[0]&0x7fffffff)%1000000:06}'


def verify_totp(secret,value,last_step=-1):
    if not isinstance(value,str) or len(value)!=6 or not value.isdigit():return None
    step=int(time.time()//30)
    for candidate in (step,step-1,step+1):
        if candidate>last_step and hmac.compare_digest(code(secret,candidate),value):return candidate
    return None


def initialize(store):
    with store.connect() as db:
        db.executescript('''CREATE TABLE IF NOT EXISTS user_mfa (username TEXT PRIMARY KEY, secret TEXT NOT NULL, enabled INTEGER DEFAULT 0,
            last_step INTEGER DEFAULT -1, recovery TEXT NOT NULL, created TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS security_attempts (username TEXT NOT NULL, timestamp REAL NOT NULL);''')


def password_check(store,username,password):
    with store.connect() as db:
        db.execute('DELETE FROM security_attempts WHERE timestamp<?',(time.time()-900,))
        count=db.execute('SELECT count(*) FROM security_attempts WHERE username=?',(username,)).fetchone()[0]
        if count>=10:raise HTTPException(429,'Too many security changes. Try again in 15 minutes.')
        db.execute('INSERT INTO security_attempts VALUES (?,?)',(username,time.time()))
        row=db.execute('SELECT * FROM users WHERE username=? AND active=1',(username,)).fetchone()
    if not row or not verify_password(password,row['password_hash']):raise HTTPException(403,'Current password is incorrect.')


def enroll(store,u,password):
    password_check(store,u['username'],password)
    secret=base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')
    encrypted=cipher(store).encrypt(secret.encode()).decode()
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        current=db.execute('SELECT enabled FROM user_mfa WHERE username=?',(u['username'],)).fetchone()
        if current and current['enabled']:raise HTTPException(409,'Disable existing MFA with a valid code before replacing it.')
        db.execute('INSERT INTO user_mfa VALUES (?,?,0,-1,?,?) ON CONFLICT(username) DO UPDATE SET secret=excluded.secret,created=excluded.created,last_step=-1,recovery=excluded.recovery',(u['username'],encrypted,'[]',now()))
        store.event(db,u['tenant'],u['username'],'mfa_enrollment_started',u['username'],{})
    return {'secret':secret,'uri':f'otpauth://totp/CloudShield:{quote(u["username"])}?secret={secret}&issuer=CloudShield&algorithm=SHA1&digits=6&period=30'}


def confirm(store,u,password,otp,current_session_hash=None):
    password_check(store,u['username'],password)
    recovery=[secrets.token_hex(8) for _ in range(10)]
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT * FROM user_mfa WHERE username=?',(u['username'],)).fetchone()
        if not row or row['enabled']:raise HTTPException(409,'Start a new enrollment first.')
        secret=cipher(store).decrypt(row['secret'].encode()).decode()
        step=verify_totp(secret,otp)
        if step is None:raise HTTPException(422,'Authenticator code did not match.')
        db.execute('UPDATE user_mfa SET enabled=1,last_step=?,recovery=? WHERE username=?',(step,json.dumps([hashlib.sha256(c.encode()).hexdigest() for c in recovery]),u['username']))
        db.execute('DELETE FROM sessions WHERE username=? AND hash<>?',(u['username'],current_session_hash or ''))
        store.event(db,u['tenant'],u['username'],'mfa_enabled',u['username'],{})
    return {'recovery_codes':recovery,'message':'Save these codes privately. Other sessions were revoked. Save the recovery codes before signing out.'}


def consume(store,username,value,db):
    row=db.execute('SELECT * FROM user_mfa WHERE username=? AND enabled=1',(username,)).fetchone()
    if not row:return True
    secret=cipher(store).decrypt(row['secret'].encode()).decode()
    step=verify_totp(secret,value,row['last_step'])
    if step is not None:
        db.execute('UPDATE user_mfa SET last_step=? WHERE username=?',(step,username));return True
    recovery=json.loads(row['recovery']);hashed=hashlib.sha256((value or '').encode()).hexdigest()
    if hashed in recovery:
        recovery.remove(hashed);db.execute('UPDATE user_mfa SET recovery=? WHERE username=?',(json.dumps(recovery),username));return True
    return False


def disable(store,u,password,otp):
    password_check(store,u['username'],password)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not consume(store,u['username'],otp,db):raise HTTPException(403,'Valid MFA or recovery code required.')
        db.execute('DELETE FROM user_mfa WHERE username=?',(u['username'],))
        db.execute('DELETE FROM sessions WHERE username=?',(u['username'],))
        store.event(db,u['tenant'],u['username'],'mfa_disabled',u['username'],{})
    return {'message':'MFA disabled; all sessions revoked.'}
