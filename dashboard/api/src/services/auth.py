import hashlib
import hmac
import os
import secrets
import time
from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field

COOKIE = 'cloudshield_session'


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), 600000).hex()
    return f'pbkdf2_sha256$600000${salt}${digest}'


def verify_password(password, stored):
    try:
        alg, rounds, salt, digest = stored.split('$')
        computed = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), int(rounds)).hex()
        return alg == 'pbkdf2_sha256' and hmac.compare_digest(computed, digest)
    except (ValueError, TypeError):
        return False


DUMMY_HASH = hash_password(secrets.token_urlsafe(24))

def user(request: Request):
    token = request.cookies.get(COOKIE, '')
    with request.app.state.store.connect() as db:
        row = db.execute('SELECT u.username,u.tenant,u.role,s.csrf FROM sessions s JOIN users u ON u.username=s.username WHERE s.hash=? AND s.expires>? AND u.active=1',
                         (hashlib.sha256(token.encode()).hexdigest(), time.time())).fetchone()
    if not row:
        raise HTTPException(401, 'Sign in to continue.')
    if request.method not in ('GET', 'HEAD', 'OPTIONS'):
        if not hmac.compare_digest(request.headers.get('X-CSRF-Token', ''), row['csrf']):
            raise HTTPException(403, 'Invalid session request token. Reload and try again.')
    return dict(row)


def role(*roles):
    def dependency(u=Depends(user)):
        if u['role'] not in roles:
            raise HTTPException(403, 'Your role cannot perform this action.')
        return u
    return dependency


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=1024)
    otp: str = Field(default='',max_length=64)


def login(request, response, payload):
    store = request.app.state.store
    key = hashlib.sha256((payload.username.lower() + ':' + request.client.host).encode()).hexdigest()
    with store.connect() as db:
        db.execute('DELETE FROM login_attempts WHERE time<?', (time.time() - 900,))
        count = db.execute('SELECT count(*) FROM login_attempts WHERE key=?', (key,)).fetchone()[0]
        row = db.execute('SELECT * FROM users WHERE username=? AND active=1', (payload.username.lower(),)).fetchone()
        if count >= 10:
            raise HTTPException(429, 'Too many login attempts. Try again in 15 minutes.')
        db.execute('INSERT INTO login_attempts VALUES (?,?)', (key, time.time()))
    # Keep timing comparable for unknown users.
    stored = row['password_hash'] if row else DUMMY_HASH
    if not verify_password(payload.password, stored) or not row:
        raise HTTPException(401, 'Invalid username or password.')
    from .security import consume
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not consume(store,row['username'],payload.otp,db):
            raise HTTPException(401,'Valid authenticator or recovery code required.')
        db.execute('DELETE FROM sessions WHERE expires<?', (time.time(),))
        db.execute('INSERT INTO sessions VALUES (?,?,?,?)', (hashlib.sha256(token.encode()).hexdigest(), row['username'], csrf, time.time()+28800))
        db.execute('DELETE FROM login_attempts WHERE key=?', (key,))
        store.event(db, row['tenant'], 'session', 'signed_in', row['username'], {})
    response.set_cookie(COOKIE, token, httponly=True, secure=request.app.state.secure_cookies, samesite='strict', max_age=28800, path='/api')
    return {k: row[k] for k in ('username', 'tenant', 'role')} | {'csrf': csrf}
