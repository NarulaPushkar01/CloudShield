#!/usr/bin/env python3
"""Reliable JSONL file collector. Standard library only; no cloud credentials.

Reads complete newline-terminated JSON records, sends bounded batches, and advances
its durable checkpoint only after a server receipt. Rejected records are written to
an explicit dead-letter file. Replays use stable IDs and are deduplicated by the API.
"""
import argparse
import hashlib
import json
import os
import signal
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse


def atomic_json(path, data):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_suffix(path.suffix+'.tmp')
    with open(temporary,'w',encoding='utf-8') as f:
        json.dump(data,f); f.flush(); os.fsync(f.fileno())
    try: os.chmod(temporary,0o600)
    except OSError: pass
    os.replace(temporary,path)


def send(url, token, events, dropped=0):
    request=urllib.request.Request(url.rstrip('/')+'/api/ingest/events',data=json.dumps({'events':events,'dropped':dropped}).encode(),
        headers={'Content-Type':'application/json','Authorization':'Bearer '+token},method='POST')
    with urllib.request.urlopen(request,timeout=25) as response:
        result=json.load(response)
    if not result.get('durable'): raise RuntimeError('Server did not acknowledge durable receipt.')
    return result


def journal_event(raw):
    """Normalize actual journalctl -o json records, using the original event clock."""
    import re
    micros=raw.get('__REALTIME_TIMESTAMP') or raw.get('_SOURCE_REALTIME_TIMESTAMP')
    if not micros: raise ValueError('Journal record has no microsecond timestamp.')
    message=raw.get('MESSAGE','')
    if not isinstance(message,str): raise ValueError('Binary journal messages are unsupported.')
    program=raw.get('SYSLOG_IDENTIFIER') or raw.get('_COMM','unknown')
    action='syslog_message'; outcome='unknown'
    if program in ('sshd','sshd-session'):
        if 'Failed password' in message or 'Invalid user' in message: action='ssh_login';outcome='failure'
        elif 'Accepted password' in message or 'Accepted publickey' in message: action='ssh_login';outcome='success'
    event={'id':raw.get('__CURSOR') or hashlib.sha256(json.dumps(raw,sort_keys=True).encode()).hexdigest(),
        'timestamp':datetime.fromtimestamp(int(micros)/1_000_000,timezone.utc).isoformat(),
        'event':{'dataset':'syslog','action':action,'outcome':outcome},
        'host':{'name':raw.get('_HOSTNAME','unknown')},'process':{'name':program},'message':message,'journal':raw}
    ip=re.search(r' from ([0-9a-fA-F:.]+)(?: port|\s|$)',message)
    if ip: event['source']={'ip':ip.group(1)}
    account=re.search(r'(?:for (?:invalid user )?)([^ ]+) from ',message)
    if account: event['user']={'name':account.group(1)}
    return event


def collect_once(path, checkpoint, deadletter, url, token, format='normalized'):
    path=Path(path); checkpoint=Path(checkpoint); deadletter=Path(deadletter)
    state=json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
    stat=path.stat(); identity=f'{stat.st_dev}:{stat.st_ino}'
    offset=state.get('offset',0) if state.get('identity')==identity and stat.st_size>=state.get('offset',0) else 0
    events=[]; invalid=[]; size=0
    with path.open('rb') as stream:
        stream.seek(offset)
        for _ in range(100):
            start=stream.tell(); line=stream.readline(65538)
            if not line: break
            if len(line)>65536 and not line.endswith(b'\n'):
                # Consume overlong records without retaining the full body in memory.
                while line and not line.endswith(b'\n'): line=stream.readline(65538)
                invalid.append({'offset':start,'error':'Record exceeds 64 KiB.'}); offset=stream.tell(); continue
            if not line.endswith(b'\n'): break  # writer has not finished this record
            if size+len(line)>700000: break
            offset=stream.tell(); size+=len(line)
            try:
                event=json.loads(line)
                if not isinstance(event,dict): raise ValueError('Expected a JSON object')
                if format=='journald': event=journal_event(event)
                event.setdefault('id',hashlib.sha256(f'{path.resolve()}:{identity}:{start}:'.encode()+line).hexdigest())
                events.append(event)
            except (ValueError,UnicodeDecodeError) as e:
                invalid.append({'offset':start,'error':str(e),'raw':line.decode('utf-8',errors='replace')})
    result=send(url,token,events,len(invalid))
    rejects=invalid+[{'event':events[e['index']],'error':e['error']} for e in result['errors']]
    if rejects:
        deadletter.parent.mkdir(parents=True,exist_ok=True)
        with deadletter.open('a',encoding='utf-8') as f:
            try: os.chmod(deadletter,0o600)
            except OSError: pass
            for row in rejects: f.write(json.dumps({'recorded_at':datetime.now(timezone.utc).isoformat(),**row})+'\n')
            f.flush(); os.fsync(f.fileno())
    atomic_json(checkpoint,{'identity':identity,'offset':offset,'path':str(path.resolve())})
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url',required=True,help='CloudShield URL; HTTPS required except localhost.')
    parser.add_argument('--token-file',required=True)
    parser.add_argument('--file',required=True,help='Normalized JSONL file; keep rotated files until drained.')
    parser.add_argument('--format',choices=['normalized','journald'],default='normalized')
    parser.add_argument('--checkpoint',default='collector-state/checkpoint.json')
    parser.add_argument('--deadletter',default='collector-state/rejected.jsonl')
    parser.add_argument('--interval',type=float,default=5)
    parser.add_argument('--once',action='store_true')
    args=parser.parse_args()
    parsed=urlparse(args.url)
    if parsed.scheme!='https' and not(parsed.scheme=='http' and parsed.hostname in ('localhost','127.0.0.1','::1')):
        parser.error('Use HTTPS or a loopback HTTP URL.')
    if parsed.username or parsed.password or parsed.query or parsed.fragment: parser.error('URL must not contain credentials, query or fragment.')
    if args.interval<1: parser.error('Interval must be at least one second.')
    running=True
    def stop(*_):
        nonlocal running
        running=False
    signal.signal(signal.SIGINT,stop); signal.signal(signal.SIGTERM,stop)
    while running:
        try:
            token=Path(args.token_file).read_text().strip()
            result=collect_once(args.file,args.checkpoint,args.deadletter,args.url,token,args.format)
            print(json.dumps({k:result[k] for k in ('accepted','duplicates','rejected')}),flush=True)
        except (OSError,ValueError,RuntimeError,urllib.error.URLError) as e:
            # Never echo credentials or request headers.
            print(f'Collection failed ({type(e).__name__}); checkpoint retained. Check source configuration and server health.',file=sys.stderr,flush=True)
            if args.once: return 1
        if args.once: return 0
        for _ in range(max(1,int(args.interval*10))):
            if not running: break
            time.sleep(.1)
    return 0

if __name__=='__main__': sys.exit(main())
