import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { Page, Resource, ErrorBox, Badge, Time, useResource, useSession, canEdit } from '../components/Common';
import { post, errorText } from '../api/client';
export default function Walkthrough() {
  const health = useResource('/health');
  if (!health.data) return <Page title="Presentation walkthrough"><Resource resource={health}>{() => null}</Resource></Page>;
  if (health.data.mode !== 'demo') return <Page title="Live workspace"><p>The presentation walkthrough is available in demo workspaces.</p><Link to="/">Open Command Center</Link></Page>;
  return <DemoWalkthrough />;
}
function DemoWalkthrough() {
  const { user } = useSession();
  const resource = useResource('/demo/scenario');
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  async function prepare() {
    setBusy(true); setError('');
    try { await post('/demo/scenario', {}); resource.refresh(); }
    catch (e) { setError(errorText(e)); }
    finally { setBusy(false); }
  }
  return <Page title="From signal to response" subtitle="A guided CloudShield security investigation">
    <section className="walkthrough-hero card"><div><p className="eyebrow">INTERACTIVE DEMONSTRATION · AWS SCENARIO</p><h2>One investigation. The complete analyst workflow.</h2><p>Follow suspicious access from sample telemetry to detections, affected assets and an approved response simulation.</p><div className="scenario-tags"><span>12 sample events</span><span>6 evaluated detections</span><span>2 benign controls</span></div></div><div className="scenario-emblem" aria-hidden="true">CS<span>SECURITY OPERATIONS</span></div></section>
    <ErrorBox message={error} />
    <Resource resource={resource}>{({run}) => <>
      <section className="card scenario-launch"><div><h2>{run ? 'Your investigation is ready' : 'Prepare the investigation'}</h2><p className="meta">{run ? <>Prepared <Time value={run.created_at} />. Reopening this page preserves your notes and action history.</> : 'Runs the bundled rules against a controlled event sequence and saves the evidence in this workspace.'}</p></div>{!run && <button className="primary" onClick={prepare} disabled={busy || !canEdit(user)}>{busy ? 'Evaluating sample events…' : 'Prepare demo investigation'}</button>}{run && <Badge>Ready</Badge>}{!canEdit(user) && !run && <p>An analyst or administrator can prepare the walkthrough.</p>}</section>
      {run && <div className="scenario-metrics"><div><strong>{run.events_processed}</strong><span>Events evaluated</span></div><div><strong>{run.detections_created}</strong><span>Rule matches</span></div><div><strong>{run.benign_controls}</strong><span>Controls excluded</span></div></div>}
      <div className="walkthrough-grid">
        <article className="card walkthrough-step"><span className="step-number">01</span><h2>Inspect the signals</h2><p>Five failed sign-ins, an administrator policy attachment, a suspicious port, account activity and a large sensitive-object read.</p><Link className="button" to="/logs?q=user%3Ademo.operator">Open scenario logs →</Link></article>
        <article className="card walkthrough-step"><span className="step-number">02</span><h2>Investigate with evidence</h2><p>Review matching events, rule predicates and score source. Assign the case, add a note and move it to Investigating.</p>{run ? <div className="scenario-detections">{(run.detections || run.alert_ids.map((id,i)=>({id,title:'Detection '+(i+1)}))).map(d => <Link key={d.id} to={'/alerts/'+d.id}>{d.title} →</Link>)}</div> : <span className="meta">Available after preparation</span>}</article>
        <article className="card walkthrough-step"><span className="step-number">03</span><h2>Explore potential impact</h2><p>Trace the web server’s dependencies to application and data assets. Inspect paths and explain the reachability score.</p><Link className="button" to={'/blast-radius?asset='+encodeURIComponent(run?.asset_id || 'i-0a1b2c3d4e5f0001')}>Analyze the web server →</Link></article>
        <article className="card walkthrough-step"><span className="step-number">04</span><h2>Review the response</h2><p>Request host isolation from the simulation, review the request, then approve it. The worker records a simulated result and audit history.</p><Link className="button" to="/actions">Open response queue →</Link></article>
      </div>
      <section className="card"><h2>What this demonstration proves</h2><p>Local rule evaluation, evidence linking, case persistence, topology analysis and the approval workflow. Events and inventory are samples. Response actions are simulated; no AWS resources are changed.</p><div className="toolbar"><Link className="button" to="/mitre">Inspect rule coverage</Link><Link className="button" to="/environments">Inspect the sample environment</Link><Link className="button" to="/">Command Center</Link></div></section>
    </>}</Resource>
  </Page>;
}
