import React, { useState } from 'react';
import { Link, useParams, useNavigate } from 'react-router-dom';
import { Page, Field, Resource, ErrorBox, Time, Pager, useResource, useSession } from '../components/Common';
import { post, patch, remove, errorText } from '../api/client';

export function Endpoints() {
  const r = useResource('/endpoints', {}, 5000), { user } = useSession();
  const [name, setName] = useState(''), [hostname, setHost] = useState(''), [os, setOS] = useState('linux'), [ip, setIP] = useState(''), [error, setError] = useState(''), [busy, setBusy] = useState(false), [enrolled, setEnrolled] = useState(null);

  async function enroll(e) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      setEnrolled(await post('/endpoints', { name, hostname, os, ip }));
      setName('');
      setHost('');
      setIP('');
      r.refresh();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function deleteEndpoint(id, epName) {
    if (!window.confirm(`Remove endpoint "${epName}"? Telemetry ingestion and its linked environment will be deleted.`)) return;
    setBusy(true);
    setError('');
    try {
      await remove('/endpoints/' + id);
      r.refresh();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Page title="Endpoints" subtitle="Connect Windows and Linux virtual machines and analyse their logs separately">
      <ErrorBox message={error} />
      <Resource resource={r}>
        {(d) => (
          <section className="card">
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Endpoint</th>
                    <th>Hostname / OS</th>
                    <th>IP Address</th>
                    <th>Status</th>
                    <th>Last heartbeat</th>
                    <th>Accepted events</th>
                    <th>Rejected</th>
                    {user.role === 'admin' && <th>Actions</th>}
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((e) => (
                    <tr key={e.id}>
                      <td><Link to={'/endpoints/' + e.id}>{e.name}</Link></td>
                      <td>{e.hostname} · {e.os}</td>
                      <td><code>{e.ip || '—'}</code></td>
                      <td>
                        <span className={`badge ${e.status === 'online' ? 'success' : e.status === 'offline' ? 'warning' : ''}`}>
                          {e.status}
                        </span>
                      </td>
                      <td><Time value={e.last_seen} /></td>
                      <td>{e.accepted}</td>
                      <td>{e.rejected}</td>
                      {user.role === 'admin' && (
                        <td>
                          <button
                            className="danger"
                            disabled={busy}
                            onClick={() => deleteEndpoint(e.id, e.name)}
                            title="Remove this endpoint"
                          >
                            Remove
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!d.items.length && <p>No endpoints enrolled. Add your first endpoint below, then run its agent inside that VM.</p>}
          </section>
        )}
      </Resource>

      {user.role === 'admin' && (
        <form className="card" onSubmit={enroll}>
          <h2>Add Endpoint</h2>
          <p>Register a Windows or Linux machine. Telemetry will be collected and analyzed against MITRE ATT&CK detection rules.</p>
          <div className="form-grid">
            <Field label="Endpoint Name">
              <input required placeholder="e.g. Kali-Attacker-Lab or Web-Prod-VM" value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label="Hostname">
              <input required pattern="[A-Za-z0-9_.-]+" placeholder="e.g. kali-linux or win10-vm" value={hostname} onChange={(e) => setHost(e.target.value)} />
            </Field>
            <Field label="Operating System">
              <select value={os} onChange={(e) => setOS(e.target.value)}>
                <option value="linux">Linux</option>
                <option value="windows">Windows</option>
              </select>
            </Field>
            <Field label="Endpoint IP Address (Required)">
              <input required placeholder="e.g. 192.168.206.130" value={ip} onChange={(e) => setIP(e.target.value)} />
            </Field>
          </div>
          <button disabled={busy} type="submit">Add Endpoint</button>
        </form>
      )}

      {enrolled && (
        <section className="card">
          <h2>Save this Endpoint Credential</h2>
          <p>Shown once. Each endpoint must have its own enrollment and token.</p>
          <Field label="Agent token">
            <textarea readOnly value={enrolled.token} />
          </Field>
          <p>Create <code>agent.token</code> inside the VM containing only this token. Copy <code>agents/endpoint_agent.py</code> from the project and create <code>config.json</code>:</p>
          <pre>{JSON.stringify({
            server: window.location.origin,
            os: enrolled.os,
            token_file: 'agent.token',
            spool: 'agent-state.db',
            interval: 5,
            lab_http: window.location.protocol === 'http:'
          }, null, 2)}</pre>
          <p>Replace localhost in the server address with the SIEM host’s VM-accessible IP. Private HTTP is only for an isolated lab; use HTTPS elsewhere.</p>
          <pre>{enrolled.os === 'windows' ? 'python endpoint_agent.py config.json' : 'sudo python3 endpoint_agent.py config.json'}</pre>
          <p>See <code>docs/VM_LAB.md</code> for permissions, VM networking and a three-machine test.</p>
          <button onClick={() => setEnrolled(null)}>I saved the credential</button>
        </section>
      )}
    </Page>
  );
}

export function EndpointDetail() {
  const { id } = useParams(), { user } = useSession(), navigate = useNavigate();
  const r = useResource('/endpoints/' + id, {}, 5000), alerts = useResource('/endpoints/' + id + '/alerts', {}, 5000);
  const [q, setQ] = useState(''), [outcome, setOutcome] = useState(''), [offset, setOffset] = useState(0), [error, setError] = useState(''), [token, setToken] = useState(''), [busy, setBusy] = useState(false);
  const logs = useResource('/endpoints/' + id + '/logs', { q, offset, limit: 50, ...(outcome ? { outcome } : {}) }, 5000);

  async function change(payload) {
    setError('');
    try {
      const result = await patch('/endpoints/' + id, { revision: r.data.source_revision, ...payload });
      setToken(result.token || '');
      r.refresh();
    } catch (e) {
      setError(errorText(e));
    }
  }

  async function deleteCurrentEndpoint() {
    if (!window.confirm(`Remove endpoint "${r.data?.name || id}"? This will permanently delete this endpoint and its telemetry configuration.`)) return;
    setBusy(true);
    setError('');
    try {
      await remove('/endpoints/' + id);
      navigate('/endpoints');
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
    }
  }

  return (
    <Page title={r.data?.name || 'Endpoint'} subtitle="Live heartbeat, machine-scoped events and linked detections">
      <Link to="/endpoints">← All endpoints</Link>
      <ErrorBox message={error} />
      <Resource resource={r}>
        {(e) => (
          <section className="card">
            <h2>{e.hostname} · {e.os} ({e.ip || 'No IP specified'})</h2>
            <p>
              Status: <span className={`badge ${e.status === 'online' ? 'success' : 'warning'}`}>{e.status}</span> ·
              Last heartbeat: <Time value={e.last_seen} /> ·
              Accepted: {e.accepted} · Rejected: {e.rejected} · Duplicates: {e.duplicates}
            </p>
            <Link to={'/blast-radius?asset=' + encodeURIComponent(e.id)}>Analyse this endpoint's blast radius</Link>
            {user.role === 'admin' && (
              <div className="toolbar" style={{ marginTop: '14px', display: 'flex', gap: '8px' }}>
                <button onClick={() => change({ enabled: !e.enabled })}>
                  {e.enabled ? 'Disable ingestion' : 'Enable ingestion'}
                </button>
                <button onClick={() => {
                  if (window.confirm('Replace this endpoint credential? Update agent.token on that machine afterwards.')) change({ rotate: true });
                }}>
                  Rotate credential
                </button>
                <button className="danger" disabled={busy} onClick={deleteCurrentEndpoint}>
                  Remove Endpoint
                </button>
              </div>
            )}
          </section>
        )}
      </Resource>

      {token && (
        <section className="card">
          <Field label="Replacement token">
            <textarea readOnly value={token} />
          </Field>
          <button onClick={() => setToken('')}>I saved the credential</button>
        </section>
      )}

      <section className="card">
        <h2>Machine logs</h2>
        <div className="filters">
          <Field label="Search this VM’s logs">
            <input value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} />
          </Field>
          <Field label="Outcome">
            <select value={outcome} onChange={(e) => { setOutcome(e.target.value); setOffset(0); }}>
              <option value="">All outcomes</option>
              {['success', 'failure', 'unknown'].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </Field>
        </div>
        <Resource resource={logs}>
          {(d) => (
            <>
              <p>{d.total} matching events</p>
              {d.items.map((e) => (
                <details key={e.id}>
                  <summary>{e.timestamp} · {e.event.action} · {e.event.outcome} · {e.source?.ip || 'No source IP'}</summary>
                  <pre>{JSON.stringify(e, null, 2)}</pre>
                </details>
              ))}
              <Pager total={d.total} offset={offset} limit={50} onChange={setOffset} />
            </>
          )}
        </Resource>
      </section>

      <section className="card">
        <h2>Machine alerts</h2>
        <Resource resource={alerts}>
          {(d) => (
            d.items.length ? (
              d.items.map((a) => (
                <p key={a.id}>
                  <Link to={'/alerts/' + a.id}>{a.rule_name}</Link> · {a.severity} · {a.status}
                </p>
              ))
            ) : (
              <p>No detections for this VM yet.</p>
            )
          )}
        </Resource>
      </section>
    </Page>
  );
}
