#!/usr/bin/env python3
"""Windows/Linux VM event agent. Outbound HTTPS, SQLite spool and durable cursors.
No remote command execution; this agent only reads event logs and sends telemetry.
"""
import argparse,hashlib,ipaddress,json,os,platform,sqlite3,ssl,subprocess,sys,time,urllib.request
from pathlib import Path
from datetime import datetime,timezone

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError('Redirects are not allowed for agent credentials.')

def validate_url(url,lab=False):
    from urllib.parse import urlparse
    p=urlparse(url)
    if p.username or p.password or p.query or p.fragment or p.path not in ('','/'):raise ValueError('Use the server origin only.')
    local=p.hostname in ('localhost','127.0.0.1','::1')
    try:private=ipaddress.ip_address(p.hostname).is_private
    except ValueError:private=False
    if p.scheme!='https' and not(p.scheme=='http' and (local or lab and private)):raise ValueError('HTTPS required; explicit lab_http permits only private IP HTTP.')
    return url.rstrip('/')

def windows_event(row):
    import xml.etree.ElementTree as ET
    xml=ET.fromstring(row['xml']);ns={'e':'http://schemas.microsoft.com/win/2004/08/events/event'}
    system=xml.find('e:System',ns);code=int(system.findtext('e:EventID',namespaces=ns));data={x.get('Name'):x.text for x in xml.findall('e:EventData/e:Data',ns)}
    channel=system.findtext('e:Channel',namespaces=ns);record=system.findtext('e:EventRecordID',namespaces=ns);stamp=system.find('e:TimeCreated',ns).get('SystemTime')
    action={4624:'windows_logon',4625:'windows_logon',4688:'process_created',4720:'user_created',1102:'audit_log_cleared',4672:'privileged_logon',4104:'powershell_script'}.get(code,'windows_event')
    event={'id':hashlib.sha256((channel+':'+record+':'+stamp).encode()).hexdigest(),'timestamp':stamp,'event':{'dataset':'windows_events','code':str(code),'action':action,'outcome':'failure' if code==4625 else 'success' if code in (4624,4720,4688,1102,4672) else 'unknown'},'winlog':{'channel':channel,'record_id':int(record),'event_data':data},'host':{'name':system.findtext('e:Computer',namespaces=ns)},'user':{'name':data.get('TargetUserName') or data.get('SubjectUserName') or 'unknown'},'message':row.get('message','')[:12000]}
    try:event['source']={'ip':str(ipaddress.ip_address(data.get('IpAddress','')))}
    except ValueError:pass
    if code==4688:event['process']={'name':(data.get('NewProcessName') or '').replace('\\','/').split('/')[-1],'command_line':data.get('CommandLine','')}
    return event

def linux_event(raw):
    # Enhanced journald / syslog normalizer for Kali and standard Linux distros.
    import re
    message = raw.get('MESSAGE', '')
    program = raw.get('SYSLOG_IDENTIFIER') or raw.get('_COMM', 'unknown')
    if not isinstance(message, str): message = '[binary journal message]'
    action = 'syslog_message'
    outcome = 'unknown'
    cmd_line = None

    # Detect authentication failures, logins, sudo, and account operations
    if 'authentication failure' in message or 'Failed password' in message or 'FAILED' in message or 'incorrect password' in message or 'Invalid user' in message:
        outcome = 'failure'
        if program in ('sshd', 'sshd-session') or 'tty=ssh' in message or 'sshd:auth' in message:
            action = 'ssh_login'
        elif program == 'sudo' or 'sudo:auth' in message:
            action = 'sudo_command'
        elif program == 'su' or 'su:auth' in message:
            action = 'su_elevation'
        else:
            action = 'user_login'
    elif 'Accepted password' in message or 'Accepted publickey' in message:
        action = 'ssh_login'
        outcome = 'success'
    elif program == 'sudo' and 'COMMAND=' in message:
        action = 'sudo_command'
        outcome = 'success'
        cmd_m = re.search(r'COMMAND=(.+?)(?:$|\s*;)', message)
        if cmd_m: cmd_line = cmd_m.group(1).strip()
    elif program == 'su' and 'Successful su' in message:
        action = 'su_elevation'
        outcome = 'success'
    elif 'new user:' in message or program in ('useradd', 'adduser'):
        action = 'user_account_created'
        outcome = 'success'
    elif 'audit_log_cleared' in message or 'log cleared' in message:
        action = 'audit_log_cleared'
        outcome = 'success'
    elif 'session opened for user' in message:
        action = 'user_login'
        outcome = 'success'

    event = {
        'id': raw.get('__CURSOR') or hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest(),
        'timestamp': datetime.fromtimestamp(int(raw.get('__REALTIME_TIMESTAMP', time.time() * 1e6)) / 1e6, timezone.utc).isoformat(),
        'event': {'dataset': 'syslog', 'action': action, 'outcome': outcome},
        'host': {'name': raw.get('_HOSTNAME', 'unknown')},
        'process': {'name': program},
        'message': message[:12000]
    }
    if cmd_line:
        event['process']['command'] = cmd_line
        event['process']['command_line'] = cmd_line

    # Extract source IP
    ip_m = re.search(r'(?:from |rhost=)([0-9a-fA-F:.]+)', message)
    if ip_m:
        try:
            event['source'] = {'ip': str(ipaddress.ip_address(ip_m.group(1)))}
        except ValueError:
            pass
    if 'source' not in event:
        event['source'] = {'ip': '127.0.0.1'}

    # Extract username
    user_m = re.search(r'(?:for (?:invalid user )?|user=|name=)([a-zA-Z0-9_.-]+)', message)
    if user_m:
        event['user'] = {'name': user_m.group(1)}
    elif program == 'sudo':
        event['user'] = {'name': message.split(':', 1)[0].strip()}
    else:
        event['user'] = {'name': 'unknown'}

    return event

class Agent:
    def __init__(self,config):
        self.config=config;self.url=validate_url(config['server'],config.get('lab_http',False))
        self.db=sqlite3.connect(config.get('spool','agent-state.db'))
        self.db.executescript('CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY,body TEXT NOT NULL); CREATE TABLE IF NOT EXISTS cursors(channel TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS rejected(id TEXT PRIMARY KEY,body TEXT NOT NULL,error TEXT NOT NULL);')
        try:os.chmod(config.get('spool','agent-state.db'),0o600)
        except OSError:pass
        ctx=ssl.create_default_context(cafile=config.get('ca_file'))
        self.http=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=ctx))
    def cursor(self,channel):
        r=self.db.execute('SELECT value FROM cursors WHERE channel=?',(channel,)).fetchone();return r[0] if r else None
    def enqueue(self,channel,rows,cursor):
        with self.db:
            for row in rows:self.db.execute('INSERT OR IGNORE INTO pending VALUES (?,?)',(row['id'],json.dumps(row)))
            if cursor is not None:self.db.execute('INSERT OR REPLACE INTO cursors VALUES (?,?)',(channel,str(cursor)))
    def collect_linux(self):
        cursor=self.cursor('journal');cmd=['journalctl','--output=json','--no-pager','--quiet']
        cmd+=['--after-cursor',cursor] if cursor else ['--since','-5 minutes']
        p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        rows=[];last=cursor
        try:
            for line in p.stdout:
                raw=json.loads(line);rows.append(linux_event(raw));last=raw['__CURSOR']
                if len(rows)>=100:break
            if len(rows)<100:
                p.wait(timeout=10)
                if p.returncode:raise RuntimeError('Journal read failed; check journal permissions or archived cursor. Cursor retained.')
        finally:
            if p.poll() is None:p.terminate()
            p.communicate(timeout=10)
        self.enqueue('journal',rows,last)
    def collect_windows(self):
        for channel in self.config.get('channels',['Security','System','Application','Microsoft-Windows-PowerShell/Operational']):
            if channel not in ['Security','System','Application','Microsoft-Windows-PowerShell/Operational']:raise ValueError('Unsupported Windows channel.')
            cursor=self.cursor(channel);floor=int(cursor) if cursor else 0
            # Oldest first ensures no records are skipped by a batch limit. Initial tail starts at five minutes ago.
            query=f'*[System[EventRecordID > {floor}]]' if cursor else '*[System[TimeCreated[timediff(@SystemTime) <= 300000]]]'
            script=f"[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new();$ErrorActionPreference='Stop'; try {{$events=@(Get-WinEvent -LogName '{channel}' -FilterXPath '{query}' -Oldest -MaxEvents 100 -ErrorAction Stop); @($events | ForEach-Object {{@{{xml=$_.ToXml();message=$_.Message}}}}) | ConvertTo-Json -Compress -Depth 6}} catch {{if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {{'[]'}} else {{exit 2}}}}"
            result=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',script],capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=30)
            if result.returncode:raise RuntimeError('Windows channel unavailable: '+channel+'. Run with Event Log Readers rights; cursor retained.')
            raw=json.loads(result.stdout.lstrip('\ufeff') or '[]');raw=raw if isinstance(raw,list) else [raw]
            rows=[windows_event(r) for r in raw]
            self.enqueue(channel,rows,max((r['winlog']['record_id'] for r in rows),default=floor) if rows else cursor)
    def flush(self):
        rows=[];size=0
        for rid,body in self.db.execute('SELECT id,body FROM pending ORDER BY rowid LIMIT 20').fetchall():
            length=len(body.encode())
            if length>65000:
                with self.db:
                    self.db.execute('INSERT OR REPLACE INTO rejected VALUES (?,?,?)',(rid,body,'Event exceeds collection limit.'))
                    self.db.execute('DELETE FROM pending WHERE id=?',(rid,))
                continue
            if size+length>700000:break
            size+=length;rows.append((rid,body))
        events=[json.loads(r[1]) for r in rows]
        token=Path(self.config['token_file']).read_text().strip()
        request=urllib.request.Request(self.url+'/api/ingest/events',data=json.dumps({'events':events}).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'},method='POST')
        with self.http.open(request,timeout=25) as response:result=json.load(response)
        if not result.get('durable') or result.get('accepted',0)+result.get('duplicates',0)+result.get('rejected',0)!=len(rows):raise RuntimeError('Incomplete server receipt; spool retained.')
        errors={r['index']:r['error'] for r in result.get('errors',[])}
        with self.db:
            for i,(rid,body) in enumerate(rows):
                if i in errors:self.db.execute('INSERT OR REPLACE INTO rejected VALUES (?,?,?)',(rid,body,errors[i]))
                self.db.execute('DELETE FROM pending WHERE id=?',(rid,))
        return {k:result.get(k,0) for k in ['accepted','duplicates','rejected']}
    def once(self):
        # Stop reading when backlog reaches 10k; never discard old unacknowledged records.
        if self.db.execute('SELECT count(*) FROM pending').fetchone()[0]<10000:
            try:
                if self.config.get('os',platform.system().lower())=='windows':self.collect_windows()
                else:self.collect_linux()
            except Exception as e:print('Collection unavailable ('+type(e).__name__+'). Check log permissions/cursors; existing spool will still be delivered.',file=sys.stderr)
        return self.flush()

def main():
    p=argparse.ArgumentParser();p.add_argument('config');p.add_argument('--once',action='store_true');a=p.parse_args()
    path=Path(a.config).resolve();config=json.loads(path.read_text());os.chdir(path.parent);agent=Agent(config)
    while True:
        try:print(json.dumps(agent.once()),flush=True)
        except KeyboardInterrupt:break
        except Exception as e:print('Delivery failed ('+type(e).__name__+'); spool retained. Check server, token and network.',file=sys.stderr)
        if a.once:break
        time.sleep(max(2,config.get('interval',5)))
if __name__=='__main__':main()
