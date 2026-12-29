import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { Page, Field, ErrorBox, Resource, Time, useResource, useSession } from '../components/Common';
import { get, post, patch, apiClient, errorText } from '../api/client';
import NewRuleModal from '../components/NewRuleModal';

const cleanRule = r => Object.fromEntries(Object.entries(r).filter(([k]) => !['revision','version','updated_at','updated_by'].includes(k)));
const template = {id:'RULE-CUSTOM-001',name:'Repeated authentication failures',description:'Investigate repeated failed sign-ins.',severity:'HIGH',mitre_tactic:'Credential Access',mitre_technique:'T1110.001',enabled:true,condition:{dataset:'cloudtrail',action:'ConsoleLogin',outcome:'failure'},threshold:{field:'source.ip',count:5,time_window_seconds:60},suppression_seconds:300};
const sample = () => JSON.stringify(Array.from({length:5},(_,i)=>({id:`test-${i}`,timestamp:new Date(Date.now()-60000+i*10000).toISOString(),event:{dataset:'cloudtrail',action:'ConsoleLogin',outcome:'failure'},source:{ip:'198.51.100.25'}})),null,2);

export function Sources() {
  const resource=useResource('/sources',{},10000), envs=useResource('/environments');
  const {user}=useSession(), admin=user.role==='admin';
  const [error,setError]=useState(''),[secret,setSecret]=useState(null),[busy,setBusy]=useState(false);
  const [form,setForm]=useState({name:'',environment_id:'',dataset:'syslog',stale_seconds:300});
  async function run(fn) { setBusy(true); setError(''); try { const r=await fn(); if(r.token)setSecret(r); resource.refresh(); }catch(e){setError(errorText(e));}finally{setBusy(false);} }
  return <Page title="Source Health" subtitle="Authenticated collectors, event freshness and durable delivery" actions={<button onClick={resource.refresh}>Refresh</button>}>
    <ErrorBox message={error}/><ErrorBox message={envs.error}/>
    <Resource resource={resource}>{d=><>
      <div className="kpis"><div className="kpi"><span>Enrolled sources</span><strong>{d.items.length}</strong></div><div className="kpi"><span>Awaiting Elasticsearch</span><strong>{d.pending_index}</strong></div><div className="kpi"><span>Mode</span><strong>{d.mode}</strong></div></div>
      <p className="notice">Demo mode stores received events locally and labels them simulated. Live mode indexes them in Elasticsearch; pending events remain durable and their detection evidence is immediately available.</p>
      <div className="table-wrap"><table><thead><tr>{['Source','Dataset / environment','Connection / telemetry','Events/sec','Accepted / replayed','Rejected / dropped','Late rule matches','Lag','Last received','Controls'].map(x=><th key={x}>{x}</th>)}</tr></thead><tbody>{d.items.map(s=><tr key={s.id}><td>{s.name}<small>{s.id}</small></td><td>{s.dataset}<small>{s.environment}</small></td><td>{s.status}<small>{s.telemetry_status}</small></td><td>{s.events_per_second}</td><td>{s.accepted} / {s.duplicates}</td><td>{s.rejected} / {s.dropped}</td><td>{s.late}</td><td>{s.lag==null?'Unknown':`${Math.round(s.lag)}s`}</td><td><Time value={s.last_received_at}/></td><td>{admin&&<><button disabled={busy} onClick={()=>run(()=>patch(`/sources/${s.id}`,{revision:s.revision,enabled:!s.enabled}))}>{s.enabled?'Disable':'Enable'}</button><button disabled={busy} onClick={()=>{if(window.confirm('Rotate this source credential? The current collector must be updated with the new credential.'))run(()=>patch(`/sources/${s.id}`,{revision:s.revision,rotate:true}));}}>Rotate credential</button></>}</td></tr>)}</tbody></table></div>
      {!d.items.length&&<p>No sources enrolled. Register an environment, then enroll a collector below.</p>}
      {d.warnings.filter(w=>w.status==='disconnected').map(w=><p role="alert" className="notice error" key={w.id}>{w.name}: collector heartbeat overdue. Last transition <Time value={w.timestamp}/>.</p>)}
    </>}</Resource>
    {secret&&<section className="card"><h2>Save the source credential</h2><p>This credential permits ingestion only for source {secret.id}. Save it in a private file on the collector host. It will not be shown again after dismissal.</p><textarea aria-label="New source credential" readOnly value={secret.token}/><button onClick={()=>setSecret(null)}>I saved the credential</button></section>}
    {admin&&<form className="card" onSubmit={e=>{e.preventDefault();run(()=>post('/sources',form));}}><h2>Enroll a source</h2><div className="filters"><Field label="Source name"><input required value={form.name} onChange={e=>setForm({...form,name:e.target.value})}/></Field><Field label="Environment"><select required value={form.environment_id} onChange={e=>setForm({...form,environment_id:e.target.value})}><option value="">Select environment</option>{envs.data?.filter(e=>e.status!=='inactive').map(e=><option key={e.id} value={e.id}>{e.name}</option>)}</select></Field><Field label="Dataset"><select value={form.dataset} onChange={e=>setForm({...form,dataset:e.target.value})}>{['syslog','cloudtrail','windows_events','vpc_flow','s3_access'].map(d=><option key={d}>{d}</option>)}</select></Field><Field label="Stale after (seconds)"><input type="number" min="60" max="86400" value={form.stale_seconds} onChange={e=>setForm({...form,stale_seconds:Number(e.target.value)})}/></Field></div><button disabled={busy||!form.environment_id}>Enroll source</button><p>Use the included <code>collector/agent.py</code> to tail normalized JSONL files. Source credentials inherit their tenant and environment from this enrollment; incoming payloads cannot change that scope.</p></form>}
  </Page>;
}

export function Rules() {
  const resource=useResource('/rules'), {user}=useSession(), admin=user.role==='admin';
  const [selected,setSelected]=useState(null),[editor,setEditor]=useState(JSON.stringify(template,null,2)),[events,setEvents]=useState(sample),[result,setResult]=useState(null),[history,setHistory]=useState(null),[error,setError]=useState(''),[busy,setBusy]=useState(false),[message,setMessage]=useState('');
  const [showNewModal, setShowNewModal] = useState(false);
  async function run(fn) {setBusy(true);setError('');setMessage('');try{await fn();}catch(e){setError(e instanceof SyntaxError?'Invalid JSON: '+e.message:errorText(e));}finally{setBusy(false);}}
  function choose(r){setSelected(r);setEditor(JSON.stringify(cleanRule(r),null,2));setResult(null);setHistory(null);setMessage('');}
  return <Page title="Detection Rules" subtitle="Version, test and publish tenant-specific detections" actions={admin && <button onClick={()=>setShowNewModal(true)}>+ New Rule</button>}>
    <ErrorBox message={error}/>{message&&<p role="status">{message}</p>}
    <Resource resource={resource}>{d=><div className="table-wrap"><table><thead><tr>{['Rule','Severity','Technique','Version','State','Controls'].map(x=><th key={x}>{x}</th>)}</tr></thead><tbody>{d.items.map(r=><tr key={r.id}><td>{r.name}<small>{r.id}</small></td><td>{r.severity}</td><td>{r.mitre_technique}</td><td>{r.version}</td><td>{r.enabled?'Enabled':'Disabled'}</td><td><button onClick={()=>choose(r)}>Inspect / edit</button>{admin&&<button disabled={busy} onClick={()=>run(async()=>{await post('/rules',{rule:{...cleanRule(r),enabled:!r.enabled},revision:r.revision});resource.refresh();setMessage('Rule state published as a new version.');})}>{r.enabled?'Disable':'Enable'}</button>}</td></tr>)}</tbody></table></div>}</Resource>
    <section className="card"><h2>{selected?`Edit ${selected.id}`:'Create rule'}</h2><p>Conditions support exact values, <code>in</code> and <code>gte</code>. Thresholds use event time and persist across restarts. Publishing a version starts a new threshold state; old evidence retains its original rule.</p><Field label="Rule JSON"><textarea className="code-editor" spellCheck="false" value={editor} readOnly={!admin} onChange={e=>{setEditor(e.target.value);setResult(null);}}/></Field>
      <div className="toolbar">{admin&&<button disabled={busy} onClick={()=>run(async()=>{const saved=await post('/rules',{rule:JSON.parse(editor),revision:selected?.revision??null});choose(saved);resource.refresh();setMessage(`Published version ${saved.version}.`);})}>Validate and publish</button>}{selected&&<button disabled={busy} onClick={()=>run(async()=>setHistory((await get(`/rules/${selected.id}/versions`)).items))}>Version history</button>}</div>
      {history&&<details open><summary>Previous versions</summary>{history.map(v=><article key={v.version}><h3>Version {v.version} · {v.actor}</h3><Time value={v.created}/><pre>{JSON.stringify(v.body,null,2)}</pre>{admin&&<button onClick={()=>{setEditor(JSON.stringify(cleanRule(v.body),null,2));setMessage('Historical version loaded. Publish to restore it as a new version.');}}>Load this version</button>}</article>)}</details>}
    </section>
    {user.role!=='viewer'&&<section className="card"><h2>Test against events</h2><p>Test malicious and benign samples before publishing. This uses the same ingestion and correlation engine in an isolated database.</p><Field label="Test events JSON array"><textarea className="code-editor" spellCheck="false" value={events} onChange={e=>setEvents(e.target.value)}/></Field><button disabled={busy} onClick={()=>run(async()=>setResult(await post('/rules/test',{rule:JSON.parse(editor),events:JSON.parse(events)})))}>Run isolated test</button>{result&&<><p role="status">{result.accepted} accepted · {result.rejected} rejected · {result.detections.length} detections</p><pre>{JSON.stringify(result,null,2)}</pre></>}</section>}
    <NewRuleModal
      isOpen={showNewModal}
      onClose={() => setShowNewModal(false)}
      onCreated={() => {
        resource.refresh();
        setMessage('New detection rule deployed successfully.');
      }}
    />
  </Page>;
}

export function Correlations() {
  const groups=useResource('/correlations',{},15000), exceptions=useResource('/exceptions'), rules=useResource('/rules'),envs=useResource('/environments');
  const {user}=useSession(),admin=user.role==='admin'; const [error,setError]=useState(''),[busy,setBusy]=useState(false);
  const [form,setForm]=useState({rule_id:'',environment_id:'',field:'source.ip',value:'',reason:'',expires_at:''});
  async function run(fn){setBusy(true);setError('');try{await fn();exceptions.refresh();}catch(e){setError(errorText(e));}finally{setBusy(false);}}
  return <Page title="Correlations & Exceptions" subtitle="Related signals and documented, expiring noise controls">
    <ErrorBox message={error}/><ErrorBox message={rules.error||envs.error}/>
    <p className="notice">Correlation groups share an environment and asset, user or IP within a fixed 15-minute event-time bucket. They show related signals, not proof of a coordinated attack. Repeat matches within a rule's suppression period enrich its incident without resetting analyst decisions.</p>
    <Resource resource={groups}>{d=>d.items.length?<div className="table-wrap"><table><thead><tr><th>Entity / environment</th><th>Distinct rules</th><th>Linked incidents</th><th>Last seen</th></tr></thead><tbody>{d.items.map(g=><tr key={g.id}><td>{g.entity}<small>{g.environment_id}</small></td><td>{g.rule_ids.length}</td><td>{g.alert_ids.map(id=><div key={id}><Link to={`/alerts/${id}`}>{id}</Link></div>)}</td><td><Time value={g.last_seen}/></td></tr>)}</tbody></table></div>:<p>Correlations appear after authenticated ingestion generates detections.</p>}</Resource>
    <h2>Detection exceptions</h2><Resource resource={exceptions}>{d=><div className="table-wrap"><table><thead><tr><th>Rule / environment</th><th>Match</th><th>Reason</th><th>Expires</th><th>State</th><th>Control</th></tr></thead><tbody>{d.items.map(x=><tr key={x.id}><td>{x.rule_id}<small>{x.environment_id}</small></td><td>{x.field}: {x.value}</td><td>{x.reason}</td><td><Time value={x.expires_at}/></td><td>{!x.enabled?'Disabled':new Date(x.expires_at)<new Date()?'Expired':'Active'}</td><td>{admin&&x.enabled&&<button disabled={busy} onClick={()=>run(()=>patch(`/exceptions/${x.id}`,{revision:x.revision,enabled:false}))}>Disable exception</button>}</td></tr>)}</tbody></table></div>}</Resource>
    {admin&&<form className="card" onSubmit={e=>{e.preventDefault();run(()=>post('/exceptions',{...form,expires_at:new Date(form.expires_at).toISOString()}));}}><h2>Add time-limited exception</h2><p>Exceptions suppress detections for the exact rule, environment and grouping value. Logs remain searchable and suppression is audited. Maximum duration: 30 days.</p><div className="filters"><Field label="Rule"><select required value={form.rule_id} onChange={e=>{const r=rules.data.items.find(r=>r.id===e.target.value);setForm({...form,rule_id:r?.id||'',field:r?.threshold.field||'source.ip'});}}><option value="">Select rule</option>{rules.data?.items.map(r=><option key={r.id} value={r.id}>{r.name}</option>)}</select></Field><Field label="Environment"><select required value={form.environment_id} onChange={e=>setForm({...form,environment_id:e.target.value})}><option value="">Select environment</option>{envs.data?.map(x=><option key={x.id} value={x.id}>{x.name}</option>)}</select></Field><Field label={`Exact ${form.field}`}><input required value={form.value} onChange={e=>setForm({...form,value:e.target.value})}/></Field><Field label="Expires at (local time)"><input type="datetime-local" required value={form.expires_at} onChange={e=>setForm({...form,expires_at:e.target.value})}/></Field></div><Field label="Reason"><textarea required minLength="10" value={form.reason} onChange={e=>setForm({...form,reason:e.target.value})}/></Field><button disabled={busy}>Create exception</button></form>}
  </Page>;
}

export function Audit() {
  const [q,setQ]=useState(''),[offset,setOffset]=useState(0),r=useResource('/audit',{q,offset,limit:100});
  const [exporting, setExporting] = useState(false);

  async function handleExport() {
    setExporting(true);
    try {
      const resp = await apiClient.get('/audit/export', { responseType: 'blob' });
      const blob = new Blob([resp.data], { type: 'text/csv;charset=utf-8;' });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `cloudshield_audit_history_${new Date().toISOString().slice(0, 10)}.csv`);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      alert('Failed to export audit history: ' + errorText(err));
    } finally {
      setExporting(false);
    }
  }

  return (
    <Page
      title="Audit History"
      subtitle="Tenant-scoped administrative and investigation activity"
      actions={
        <button disabled={exporting} onClick={handleExport}>
          {exporting ? 'Exporting...' : '📥 Export to Excel (.csv)'}
        </button>
      }
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', marginBottom: '16px', gap: '16px' }}>
        <Field label="Filter event, actor or resource" style={{ flex: 1, margin: 0 }}>
          <input placeholder="Search audit logs by actor, resource or action..." value={q} onChange={e=>{setQ(e.target.value);setOffset(0);}}/>
        </Field>
        <button disabled={exporting} onClick={handleExport} className="secondary">
          {exporting ? 'Exporting...' : 'Export to Excel (.csv)'}
        </button>
      </div>
      <Resource resource={r}>
        {d=><>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Actor</th>
                  <th>Event</th>
                  <th>Resource</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map(x=><tr key={x.seq}>
                  <td><Time value={x.timestamp}/></td>
                  <td><strong>{x.actor}</strong></td>
                  <td><code>{x.event}</code></td>
                  <td>{x.resource}</td>
                  <td><details><summary>Inspect</summary><pre>{JSON.stringify(x.details,null,2)}</pre></details></td>
                </tr>)}
              </tbody>
            </table>
          </div>
          <div className="toolbar" style={{ display: 'flex', gap: '8px', marginTop: '14px' }}>
            <button disabled={!offset} onClick={()=>setOffset(Math.max(0,offset-100))}>Previous</button>
            <button disabled={d.items.length<100} onClick={()=>setOffset(offset+100)}>Next</button>
          </div>
        </>}
      </Resource>
    </Page>
  );
}

export function EvidencePanel({alert}) {
  const [offset,setOffset]=useState(0),r=useResource(`/alerts/${alert.id}/evidence`,{offset,limit:50});
  return <section className="card"><h2>Detection provenance</h2>{alert.risk_factors&&<table><thead><tr><th>Risk factor</th><th>Points</th><th>Evidence</th></tr></thead><tbody>{alert.risk_factors.map(f=><tr key={f.factor}><td>{f.factor}</td><td>{f.points}</td><td>{f.evidence}</td></tr>)}</tbody></table>}<p>Rule version: {alert.evidence?.rule_version??'Legacy / sample'} · Evidence count: {alert.evidence?.matched_event_count??'Unknown'}</p>{alert.correlation_id&&<Link to="/correlations">View related signals</Link>}<Resource resource={r}>{d=><><p>{d.total} linked events</p>{d.linked_actions?.length>0&&<><h3>Linked response actions</h3>{d.linked_actions.map(a=><p key={a.id}><Link to="/actions">{a.id}</Link> · {a.action_type} · {a.status}</p>)}</>}{d.items.map(e=><details key={e.id}><summary>{e.original_event_id||e.id} · {e.event?.action||e.event_action}</summary><p>Original JSON SHA-256: {e.raw_sha256||'Not recorded for legacy sample'}</p><pre>{JSON.stringify(e,null,2)}</pre></details>)}<button disabled={!offset} onClick={()=>setOffset(Math.max(0,offset-50))}>Previous evidence</button><button disabled={d.next_cursor==null} onClick={()=>setOffset(d.next_cursor)}>Next evidence</button></>}</Resource></section>;
}