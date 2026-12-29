import React,{useState} from 'react';
import { Link } from 'react-router-dom';
import { Page,Field,Resource,ErrorBox,useResource,useSession,Time } from '../components/Common';
import { post,patch,errorText } from '../api/client';
export function AttackChains(){const r=useResource('/attack-chains',{},5000),status=useResource('/pipeline/status',{},5000);return <Page title="Attack Chains" subtitle="Ordered YAML rules with Redis-backed time windows"><Resource resource={status}>{s=><section className="card"><p>Pipeline: {s.mode} · Pending Kafka delivery: {s.pending_kafka} · Pending indexing: {s.pending_elasticsearch}</p><p>{s.note}</p></section>}</Resource><Resource resource={r}>{d=><><p>State backend: {d.state_backend}</p>{d.rules.map(r=><section className="card" key={r.id}><h2>{r.name}</h2><p>{r.mitre_technique} · {r.window_seconds}s · Grouped by {r.group_by} within one environment</p><ol>{r.steps.map((s,i)=><li key={i}>{s.dataset}: {s.action} / {s.outcome}</li>)}</ol></section>)}<section className="card"><h2>Detected sequences</h2>{d.detections.map(a=><p key={a.id}><Link to={'/alerts/'+a.id}>{a.rule_name}</Link> · <Time value={a.timestamp}/></p>)}{!d.detections.length&&<p>No completed attack chains recorded.</p>}</section></>}</Resource></Page>;}
export function SoarPolicies(){const r=useResource('/soar/policies'),env=useResource('/environments'),rules=useResource('/rules'),chains=useResource('/attack-chains'),{user}=useSession();const [form,setForm]=useState({name:'',rule_id:'',environment_id:'',action_type:'host_isolation',target:'',enabled:false}),[error,setError]=useState(''),[busy,setBusy]=useState(false);const set=(k,v)=>setForm(f=>({...f,[k]:v}));return <Page title="SOAR Playbooks" subtitle="Scoped, pre-authorized AWS response to high-severity detections"><ErrorBox message={error}/><Resource resource={r}>{d=><section className="card"><p>Mode: {d.mode}. Automatic live execution: {d.automatic_enabled?'enabled by deployment':'disabled by deployment'}.</p>{d.items.map(p=><p key={p.id}>{p.name} · {p.action_type} · {p.enabled?'enabled':'disabled'} {user.role==='admin'&&<button onClick={async()=>{try{await patch('/soar/policies/'+p.id,{revision:p.revision,enabled:!p.enabled});r.refresh();}catch(e){setError(errorText(e));}}}>{p.enabled?'Disable':'Enable'}</button>}</p>)}</section>}</Resource>{user.role==='admin'&&<form className="card" onSubmit={async e=>{e.preventDefault();setBusy(true);setError('');try{await post('/soar/policies',{...form,target:form.target||null});r.refresh();}catch(e){setError(errorText(e));}finally{setBusy(false);}}}><h2>Authorize a playbook</h2><p>An enabled policy may execute automatically when its exact rule and AWS environment match. Live execution also requires deployment enablement. VM agents in this release collect logs; they do not execute remote response commands.</p><Field label="Policy name"><input required value={form.name} onChange={e=>set('name',e.target.value)}/></Field><Field label="AWS environment"><select required value={form.environment_id} onChange={e=>set('environment_id',e.target.value)}><option value="">Select environment</option>{env.data?.filter(e=>(e.provider||'aws')==='aws').map(e=><option key={e.id} value={e.id}>{e.name}</option>)}</select></Field><Field label="Trigger rule"><select required value={form.rule_id} onChange={e=>set('rule_id',e.target.value)}><option value="">Select rule</option>{[...(rules.data?.items||[]),...(chains.data?.rules||[])].map(r=><option key={r.id} value={r.id}>{r.name}</option>)}</select></Field><Field label="Playbook"><select value={form.action_type} onChange={e=>set('action_type',e.target.value)}>{['host_isolation','block_ip','iam_revocation'].map(x=><option key={x}>{x}</option>)}</select></Field><Field label="Inventory target ID (required for IAM; otherwise uses alert asset)"><input value={form.target} onChange={e=>set('target',e.target.value)}/></Field><Field label="Authorize automatic execution for this policy"><input type="checkbox" checked={form.enabled} onChange={e=>set('enabled',e.target.checked)}/></Field><button disabled={busy}>Save policy</button></form>}<Link to="/actions">View execution status and audit evidence →</Link></Page>;}
export function GeminiNarrative({asset}){const [result,setResult]=useState(null),[error,setError]=useState(''),[busy,setBusy]=useState(false);const {user}=useSession();return <section className="card"><h2>AI impact narrative</h2><p>Send this graph’s asset names and dependency context to Google Gemini. The narrative describes potential impact; it does not prove a compromise or execute a response.</p><ErrorBox message={error}/>{user.role!=='viewer'&&<button disabled={busy} onClick={async()=>{setBusy(true);setError('');try{setResult(await post('/blast-radius/narrative',{asset_id:asset}));}catch(e){setError(errorText(e));}finally{setBusy(false);}}}>{busy?'Generating…':'Generate Gemini narrative'}</button>}{result&&<><p>{result.provider} · <Time value={result.generated_at}/></p><pre>{result.text}</pre></>}</section>;}

export function Validation() {
  const runs = useResource('/validation');
  const endpoints = useResource('/endpoints');
  const {user} = useSession();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event) {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(event.currentTarget));
    setBusy(true);
    setError('');
    try {
      await post('/validation', {
        ...data,
        start: new Date(data.start).toISOString(),
        end: new Date(data.end).toISOString(),
      });
      runs.refresh();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return <Page title="Purple Team Validation" subtitle="Compare recorded lab activity with retained endpoint detections">
    <ErrorBox message={error}/>
    <Resource resource={runs}>{data => <section className="card">
      {data.items.map(run => <p key={run.id}>
        {run.tool} · {run.technique} · {run.result.replaceAll('_', ' ')}{' '}
        {run.alert_ids.map(id => <Link key={id} to={'/alerts/'+id}>{id} </Link>)}
      </p>)}
      {!data.items.length && <p>No lab observations recorded.</p>}
    </section>}</Resource>
    {user.role !== 'viewer' && <form className="card" onSubmit={submit}>
      <Field label="Endpoint"><select name="endpoint_id" required>
        <option value="">Select an endpoint</option>
        {endpoints.data?.items.map(e => <option key={e.id} value={e.id}>{e.name}</option>)}
      </select></Field>
      <Field label="Tool"><select name="tool">
        <option>Atomic Red Team</option><option>MITRE Caldera</option>
      </select></Field>
      <Field label="Technique ID"><input name="technique" placeholder="T1110.001" required/></Field>
      <Field label="Expected rule ID"><input name="rule_id" required/></Field>
      <Field label="Start (local time)"><input name="start" type="datetime-local" required/></Field>
      <Field label="End (local time)"><input name="end" type="datetime-local" required/></Field>
      <Field label="Redacted tool output"><textarea name="output" minLength={10} maxLength={20000} required/></Field>
      <p>The platform stores the output hash and any matching alert IDs. Retain your tool report separately.</p>
      <button disabled={busy}>Check and record result</button>
    </form>}
  </Page>;
}
