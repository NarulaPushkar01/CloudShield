import { GeminiNarrative } from "./CloudShieldPages";
import { EvidencePanel } from "./OperationsPages";
import NewRuleModal from "../components/NewRuleModal";
import React, { useState, useEffect, useContext } from "react";
import {
  Link,
  useNavigate,
  useParams,
  useSearchParams,
} from "react-router-dom";
import ReactFlow, { Background, Controls, MiniMap } from "reactflow";
import "reactflow/dist/style.css";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
} from "recharts";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { get, post, patch, remove, errorText } from "../api/client";
import {
  Page,
  Resource,
  Meta,
  Badge,
  Pager,
  Modal,
  Field,
  Empty,
  ErrorBox,
  Time,
  useSession,
  useResource,
  Timezone,
  canEdit,
  newKey,
  toISO,
} from "../components/Common";
import { logParams, searchParams, localDateInput } from "../utils/search";
const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const statuses = ["NEW", "INVESTIGATING", "CONTAINED", "RESOLVED"];
const transitions = {
  NEW: ["NEW", "INVESTIGATING"],
  INVESTIGATING: ["INVESTIGATING", "CONTAINED", "RESOLVED"],
  CONTAINED: ["CONTAINED", "INVESTIGATING", "RESOLVED"],
  RESOLVED: ["RESOLVED", "INVESTIGATING"],
};
const Refresh = ({ resource }) => (
  <button onClick={resource.refresh} disabled={resource.loading}>
    {resource.loading ? "Refreshing…" : "Refresh"}
  </button>
);
function AlertTable({ rows }) {
  return (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            {[
              "Incident",
              "Severity",
              "Rule / title",
              "Target",
              "Risk",
              "Status",
              "Owner",
              "Timestamp",
            ].map((h) => (
              <th key={h}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((a) => (
            <tr key={a.id}>
              <td>
                <Link to={"/alerts/" + encodeURIComponent(a.id)}>{a.id}</Link>
                <small>{a.kind || "detection"}</small>
              </td>
              <td>
                <Badge>{a.severity}</Badge>
              </td>
              <td>
                {a.rule_name}
                <small>{a.mitre_technique || "Unmapped"}</small>
              </td>
              <td>{a.target_resource || "Unknown"}</td>
              <td>{a.risk_score ?? "Unknown"}</td>
              <td>
                <Badge>{a.status}</Badge>
              </td>
              <td>{a.owner || "Unassigned"}</td>
              <td>
                <Time value={a.timestamp} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export function Overview() {
  const zone = useContext(Timezone);
  const [hours, setHours] = useState("all");
  const [range, setRange] = useState({});
  const r = useResource("/overview", range, 30000);
  const recent = useResource("/alerts", { limit: 5 }, 30000);
  const health = useResource("/health");
  return (
    <Page
      title="SOC Command Center"
      subtitle="Telemetry, open investigations and asset inventory"
      actions={<Refresh resource={r} />}
    >
      {health.data?.mode === 'demo' && <section className="card scenario-launch"><div><p className="eyebrow">PRESENTATION LAB</p><h2>Take a signal through the full investigation</h2><p className="meta">Evaluate sample events, inspect evidence and run an approved response simulation.</p></div><Link className="button primary" to="/demo">Start the walkthrough →</Link></section>}
      <div className="toolbar card">
        <Field label="Telemetry time window">
          <select
            value={hours}
            onChange={(e) => {
              setHours(e.target.value);
              setRange(
                e.target.value === "all"
                  ? {}
                  : {
                      start_time: new Date(
                        Date.now() - Number(e.target.value) * 3600000,
                      ).toISOString(),
                      end_time: new Date().toISOString(),
                    },
              );
            }}
          >
            <option value="all">All available history</option>
            <option value="24">Last 24 hours (snapshot)</option>
            <option value="168">Last 7 days (snapshot)</option>
          </select>
        </Field>
        <span className="meta">
          Incident counts reflect current cases across all time. Refreshes every
          30 seconds.
        </span>
      </div>
      <Resource resource={r}>
        {(d) => (
          <>
            <Meta meta={d.meta} />
            <div className="kpis">
              {[
                ["Telemetry events", d.total_logs_ingested],
                ["Open investigations", d.active_alerts],
                ["Contained incidents", d.contained_threats],
                ["Inventory assets", d.monitored_assets],
              ].map(([label, n]) => (
                <div className="card kpi" key={label}>
                  <span>{label}</span>
                  <strong>{n.toLocaleString()}</strong>
                </div>
              ))}
            </div>
            <div className="columns">
              <section className="card">
                <h2>Recorded event volume</h2>
                <p className="meta">
                  Events per time bucket ({zone === "UTC" ? "UTC" : "Local"}) · Last event{" "}
                  <Time value={d.log_stats.latest_event_at} />
                </p>
                {d.log_stats.series.length ? (
                  <div style={{ height: 260 }}>
                    <ResponsiveContainer>
                      <BarChart data={d.log_stats.series}>
                        <XAxis
                          dataKey="time"
                          tickFormatter={(s) =>
                            new Intl.DateTimeFormat("en-GB", {day:"2-digit", month:"short", hour:"2-digit", minute:"2-digit", timeZone: zone === "UTC" ? "UTC" : undefined}).format(new Date(s))
                          }
                          minTickGap={30}
                          stroke="#91a4bd"
                        />
                        <YAxis allowDecimals={false} stroke="#91a4bd" />
                        <Tooltip labelFormatter={(s) => new Intl.DateTimeFormat("en-GB", {dateStyle:"medium",timeStyle:"short",timeZone:zone === "UTC" ? "UTC" : undefined}).format(new Date(s))} />
                        <Bar dataKey="events" fill="#38bdf8" />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                ) : (
                  <Empty>No events in this time window.</Empty>
                )}
                <details>
                  <summary>View chart data</summary>
                  <table>
                    <thead>
                      <tr>
                        <th>Bucket (UTC)</th>
                        <th>Events</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.log_stats.series.map((x) => (
                        <tr key={x.time}>
                          <td>
                            <Time value={x.time} />
                          </td>
                          <td>{x.events}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </details>
              </section>
              <section className="card">
                <h2>Dataset totals</h2>
                <table>
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Events</th>
                      <th>Share</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(d.log_stats.by_dataset).map(([k, v]) => (
                      <tr key={k}>
                        <td>{k}</td>
                        <td>{v}</td>
                        <td>
                          {d.total_logs_ingested
                            ? ((100 * v) / d.total_logs_ingested).toFixed(1)
                            : "0.0"}
                          %
                        </td>
                      </tr>
                    ))}
                  </tbody>
                  <tfoot>
                    <tr>
                      <th>Total</th>
                      <td>{d.total_logs_ingested}</td>
                      <td>{d.total_logs_ingested ? "100%" : "—"}</td>
                    </tr>
                  </tfoot>
                </table>
                <h3>Analyst dispositions</h3>
                <p>
                  {d.false_positive_rate == null
                    ? "False positive rate unavailable: no adjudicated incidents."
                    : `${d.false_positive_rate}% false positives across ${d.adjudicated_count} adjudicated incidents.`}
                </p>
                <p>
                  {d.critical_assets} assets classified critical. Unknown
                  classifications remain unknown.
                </p>
              </section>
            </div>
          </>
        )}
      </Resource>
      <section className="card">
        <div className="section-heading">
          <h2>Recent incidents</h2>
          <Link to="/alerts">View all incidents</Link>
        </div>
        <Resource resource={recent}>
          {(d) =>
            d.items.length ? (
              <AlertTable rows={d.items} />
            ) : (
              <Empty>No incidents recorded.</Empty>
            )
          }
        </Resource>
      </section>
    </Page>
  );
}
function NewCase({ onClose, onSaved }) {
  const inventory = useResource("/topology");
  const [f, set] = useState({
      asset_id: null,
      rule_name: "",
      severity: "HIGH",
      status: "NEW",
      risk_score: 70,
      target_resource: "",
      source_ip: "",
      target_user: "",
      description: "",
      mitre_tactic: "",
      mitre_technique: "",
      kind: "case",
      related_alert_ids: [],
    }),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  const text = (key, label, extra = {}) => (
    <Field label={label}>
      <input
        {...extra}
        value={f[key]}
        onChange={(e) => set({ ...f, [key]: e.target.value })}
      />
    </Field>
  );
  return (
    <Modal title="Open security case" onClose={onClose}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          try {
            const r = await post("/alerts", f);
            onSaved(r.alert);
          } catch (e) {
            setError(errorText(e));
          } finally {
            setBusy(false);
          }
        }}
      >
        <ErrorBox message={error} />
        {text("rule_name", "Case title", { required: true, maxLength: 240 })}
        <div className="form-grid">
          <Field label="Severity">
            <select
              value={f.severity}
              onChange={(e) => set({ ...f, severity: e.target.value })}
            >
              {severities.map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </Field>
          <Field label="Risk score (0–100)">
            <input
              type="number"
              min="0"
              max="100"
              value={f.risk_score}
              onChange={(e) =>
                set({ ...f, risk_score: Number(e.target.value) })
              }
            />
          </Field>
          <Field label="Inventory asset (optional)"><select value={f.asset_id || ''} onChange={e=>set({...f,asset_id:e.target.value || null,target_resource:e.target.value || f.target_resource})}><option value="">Choose an asset or enter a target below</option>{inventory.data?.nodes.map(n=><option key={n.id} value={n.id}>{n.data.label}</option>)}</select></Field>
          {text("source_ip", "Source IP")}
          {text("target_resource", "Target resource / canonical asset ID")}
          {text("target_user", "Target identity")}
          {text("mitre_tactic", "MITRE tactic (optional)")}
          {text("mitre_technique", "Technique ID (optional)")}
        </div>
        <Field label="Related alert IDs (comma separated)">
          <input
            onChange={(e) =>
              set({
                ...f,
                related_alert_ids: e.target.value
                  .split(",")
                  .map((x) => x.trim())
                  .filter(Boolean),
              })
            }
          />
        </Field>
        <Field label="Investigation context">
          <textarea
            value={f.description}
            onChange={(e) => set({ ...f, description: e.target.value })}
          />
        </Field>
        <div className="toolbar">
          <button type="button" onClick={onClose}>
            Cancel
          </button>
          <button className="primary" disabled={busy}>
            Create case
          </button>
        </div>
      </form>
    </Modal>
  );
}
export function Alerts() {
  const { user } = useSession();
  const nav = useNavigate();
  const [q, setQ] = useState(""),
    [severity, setSeverity] = useState(""),
    [status, setStatus] = useState(""),
    [offset, setOffset] = useState(0),
    [modal, setModal] = useState(false);
  const r = useResource("/alerts", {
    q,
    severity: severity || undefined,
    status: status || undefined,
    offset,
    limit: 25,
  });
  const change = (setter) => (e) => {
    setter(e.target.value);
    setOffset(0);
  };
  return (
    <Page
      title="Incidents & Cases"
      subtitle="Investigate, assign and document security events"
      actions={
        <>
          <Refresh resource={r} />
          {canEdit(user) && (
            <button className="primary" onClick={() => setModal(true)}>
              New case
            </button>
          )}
        </>
      }
    >
      <div className="card toolbar">
        <Field label="Search incidents">
          <input
            value={q}
            onChange={change(setQ)}
            placeholder="Rule, IP, resource or owner"
          />
        </Field>
        <Field label="Severity">
          <select value={severity} onChange={change(setSeverity)}>
            <option value="">All severities</option>
            {severities.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </Field>
        <Field label="Status">
          <select value={status} onChange={change(setStatus)}>
            <option value="">All statuses</option>
            {statuses.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </Field>
      </div>
      <Resource resource={r}>
        {(d) => (
          <section className="card">
            <Meta meta={d.meta} />
            {d.items.length ? (
              <AlertTable rows={d.items} />
            ) : (
              <Empty>No matching incidents.</Empty>
            )}
            <Pager
              total={d.total}
              offset={offset}
              limit={25}
              onChange={setOffset}
            />
          </section>
        )}
      </Resource>
      {modal && (
        <NewCase
          onClose={() => setModal(false)}
          onSaved={(a) => nav("/alerts/" + a.id)}
        />
      )}
    </Page>
  );
}
function EditCase({ alert, onSave }) {
  const users = useResource("/users");
  const [status, setStatus] = useState(alert.status),
    [owner, setOwner] = useState(alert.owner || ""),
    [disposition, setDisposition] = useState(alert.disposition || ""),
    [note, setNote] = useState(""),
    [evidence, setEvidence] = useState(""),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  return (
    <form
      className="card"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
          await patch("/alerts/" + encodeURIComponent(alert.id), {
            revision: alert.revision,
            status,
            owner: owner || null,
            disposition: disposition || null,
            note,
            evidence,
          });
          onSave();
        } catch (e) {
          setError(errorText(e));
        } finally {
          setBusy(false);
        }
      }}
    >
      <h2>Update investigation</h2>
      <ErrorBox message={error} />
      <div className="form-grid">
        <Field label="Case status">
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            {transitions[alert.status].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </Field>
        <Field label="Owner">
          <select value={owner} onChange={(e) => setOwner(e.target.value)}>
            <option value="">Unassigned</option>
            {users.data?.map((u) => (
              <option key={u.username}>{u.username}</option>
            ))}
          </select>
        </Field>
        <Field label="Disposition">
          <select
            value={disposition}
            onChange={(e) => setDisposition(e.target.value)}
          >
            <option value="">Not adjudicated</option>
            {["true_positive", "false_positive", "benign", "undetermined"].map(
              (x) => (
                <option key={x} value={x}>
                  {x.replaceAll("_", " ")}
                </option>
              ),
            )}
          </select>
        </Field>
        <Field label="Evidence reference">
          <input
            value={evidence}
            onChange={(e) => setEvidence(e.target.value)}
            placeholder="Log ID, document reference or action ID"
          />
        </Field>
      </div>
      <Field label="Investigation note">
        <textarea
          value={note}
          onChange={(e) => setNote(e.target.value)}
          placeholder="Required for containment or resolution"
        />
      </Field>
      <button disabled={busy} className="primary">
        Save investigation
      </button>
    </form>
  );
}
export function AlertDetail() {
  const { alertId } = useParams();
  const { user } = useSession();
  const r = useResource("/alerts/" + encodeURIComponent(alertId));
  return (
    <Page
      title="Incident investigation"
      subtitle={alertId}
      actions={<Link to="/alerts">Back to incidents</Link>}
    >
      <Resource resource={r}>
        {(d) => (
          <>
            <Meta meta={d.meta} />

            <section className="card">
              <div className="section-heading">
                <h2>{d.alert.rule_name}</h2>
                <Badge>{d.alert.severity}</Badge>
              </div>
              <p>{d.alert.description || "No description provided."}</p>
              <div className="facts">
                {[
                  ["Target", d.alert.target_resource],
                  ["Identity", d.alert.target_user],
                  ["Source IP", d.alert.source_ip],
                  ["Status", d.alert.status],
                  ["Owner", d.alert.owner],
                  ["Technique", d.alert.mitre_technique],
                  ["Risk score", d.alert.risk_score],
                ].map(([l, v]) => (
                  <div key={l}>
                    <span>{l}</span>
                    <strong>{v === "" || v == null ? "Unknown" : v}</strong>
                  </div>
                ))}
              </div>
              <p className="meta"><strong>Score source:</strong> {d.alert.risk_source?.replaceAll('_', ' ') || 'Imported priority'} · {d.alert.risk_explanation || 'Supplied by the source detection. Not an attack probability.'}</p>
              <p>
                Event timestamp: <Time value={d.alert.timestamp} />
              </p>
              {d.resolved_asset_id ? (
                <Link
                  className="button"
                  to={
                    "/blast-radius?asset=" +
                    encodeURIComponent(d.resolved_asset_id) + "&incident=" + encodeURIComponent(d.alert.id)
                  }
                >
                  Simulate this asset’s blast radius
                </Link>
              ) : (
                <p className="notice">
                  This target has no unique topology match.{" "}
                  <Link to="/topology">Inspect the inventory</Link> before
                  choosing an asset.
                </p>
              )}
              {d.alert.related_alert_ids?.length > 0 && (
                <p>
                  Related alerts:{" "}
                  {d.alert.related_alert_ids.map((id) => (
                    <Link
                      className="inline-link"
                      key={id}
                      to={"/alerts/" + encodeURIComponent(id)}
                    >
                      {id}
                    </Link>
                  ))}
                </p>
              )}
            </section>
            {canEdit(user) && (
              <EditCase
                key={d.alert.revision}
                alert={d.alert}
                onSave={r.refresh}
              />
            )}
            {d.related_logs?.length > 0 && <section className="card"><h2>Matching event evidence</h2><p className="meta">Persisted logs referenced by this detection. Validate the context before deciding on a response.</p><div className="table-scroll"><table><thead><tr><th>Timestamp</th><th>Event</th><th>Source</th><th>Evidence</th></tr></thead><tbody>{d.related_logs.map(log => <tr key={log.id}><td><Time value={log.timestamp} /></td><td>{log.event_action}</td><td>{log.source_ip}</td><td><details><summary>{log.id}</summary><pre>{JSON.stringify(log,null,2)}</pre></details></td></tr>)}</tbody></table></div></section>}
            <section className="card">
              <h2>Recorded activity</h2>
              <p className="meta">
                Only persisted application events are shown. Demo imports do not
                prove notification or containment.
              </p>
              <ol className="timeline">
                {d.timeline.map((t) => (
                  <li key={t.seq}>
                    <strong>{t.event.replaceAll("_", " ")}</strong>
                    <span>
                      {t.actor} · <Time value={t.timestamp} />
                    </span>
                    <pre>{JSON.stringify(t.details, null, 2)}</pre>
                  </li>
                ))}
              </ol>
            </section>
            <section className="card">
              <h2>Analyst notes</h2>
              {d.alert.notes?.length ? (
                d.alert.notes.map((n, i) => (
                  <article key={i}>
                    <p>{n.text}</p>
                    {n.evidence && <p>Evidence: {n.evidence}</p>}
                    <small>
                      {n.actor} · <Time value={n.timestamp} />
                    </small>
                  </article>
                ))
              ) : (
                <Empty>No investigation notes yet.</Empty>
              )}
            </section>
            {d.alert.evidence && <EvidencePanel alert={d.alert} />}
            {d.alert.evidence && (
              <section className="card">
                <h2>Original evidence</h2>
                <pre>{JSON.stringify(d.alert.evidence, null, 2)}</pre>
              </section>
            )}
          </>
        )}
      </Resource>
    </Page>
  );
}
export function Logs() {
  const [url, setUrl] = useSearchParams();
  const params = logParams(url);
  const r = useResource("/logs/search", params);
  const saved = useResource("/searches");
  const [query, setQuery] = useState(params.q),
    [saveName, setSaveName] = useState(""),
    [error, setError] = useState(""),
    [expanded, setExpanded] = useState(null);
  useEffect(() => setQuery(url.get("q") || "*"), [url]);
  const update = (values, reset = false) => {
    setExpanded(null);
    setUrl(searchParams(url, { offset: 0, ...values }, reset));
  };
  return (
    <Page
      title="Security Log Search"
      subtitle="Literal text terms and field:value filters; combine terms with spaces or AND"
      actions={<Refresh resource={r} />}
    >
      <form
        className="card"
        onSubmit={(e) => {
          e.preventDefault();
          update({ q: query });
        }}
      >
        <div className="toolbar">
          <Field label="Search query">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="outcome:failure source_ip:198.51.100.25"
            />
          </Field>
          <button className="primary">Search</button>
        </div>
        <p className="meta">
          Fields: outcome, dataset, source_ip, user, event_action. Use quotes
          for values containing spaces. OR, NOT and wildcard terms are not
          supported.
        </p>
        <div className="toolbar">
          <Field label="Dataset">
            <select
              value={params.dataset || ""}
              onChange={(e) => update({ dataset: e.target.value })}
            >
              <option value="">All datasets</option>
              {[
                "cloudtrail",
                "vpc_flow",
                "windows_events",
                "syslog",
                "s3_access",
              ].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </Field>
          <Field label="Start time (local input)">
            <input
              type="datetime-local"
              onChange={(e) => update({ start_time: toISO(e.target.value) })}
              key={"start" + (params.start_time || "")}
              defaultValue={localDateInput(params.start_time)}
            />
          </Field>
          <Field label="End time (local input)">
            <input
              type="datetime-local"
              onChange={(e) => update({ end_time: toISO(e.target.value) })}
              key={"end" + (params.end_time || "")}
              defaultValue={localDateInput(params.end_time)}
            />
          </Field>
        </div>
        <div className="toolbar quick-filters">
          {[
            ["Failures only", "outcome:failure"],
            ["Console logins", "event_action:ConsoleLogin"],
            ["IAM policies", "event_action:AttachUserPolicy"],
          ].map(([label, q]) => (
            <button type="button" key={q} onClick={() => update({ q })}>
              {label}
            </button>
          ))}
          <button type="button" onClick={() => update({ q: "*" }, true)}>
            Reset all
          </button>
        </div>
      </form>
      <div className="card toolbar">
        <Field label="Saved searches">
          <select
            defaultValue=""
            onChange={(e) => {
              const s = saved.data?.find((x) => x.id === e.target.value);
              if (s)
                update(
                  {
                    q: s.query,
                    dataset: s.dataset,
                    start_time: s.start_time,
                    end_time: s.end_time,
                  },
                  true,
                );
            }}
          >
            <option value="">Choose a saved search</option>
            {saved.data?.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Save current search as">
          <input
            value={saveName}
            onChange={(e) => setSaveName(e.target.value)}
            maxLength={80}
          />
        </Field>
        <button
          disabled={!saveName.trim()}
          onClick={async () => {
            try {
              await post("/searches", {
                name: saveName,
                query: params.q,
                dataset: params.dataset,
                start_time: params.start_time,
                end_time: params.end_time,
              });
              setSaveName("");
              saved.refresh();
              setError("");
            } catch (e) {
              setError(errorText(e));
            }
          }}
        >
          Save search
        </button>
      </div>
      <ErrorBox message={error} />
      <Resource resource={r}>
        {(d) => (
          <section className="card">
            <Meta meta={d.meta} />
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    {[
                      "Timestamp",
                      "Dataset",
                      "Event",
                      "Outcome",
                      "Source IP",
                      "Identity",
                      "Evidence",
                    ].map((h) => (
                      <th key={h}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((row) => (
                    <React.Fragment key={row.id}>
                      <tr>
                        <td>
                          <Time value={row.timestamp} />
                        </td>
                        <td>{row.dataset}</td>
                        <td>{row.event_action}</td>
                        <td>
                          <Badge>{row.outcome}</Badge>
                        </td>
                        <td>{row.source_ip || "Unknown"}</td>
                        <td>{row.user || "Unknown"}</td>
                        <td>
                          <button
                            aria-expanded={expanded === row.id}
                            onClick={() =>
                              setExpanded(expanded === row.id ? null : row.id)
                            }
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                      {expanded === row.id && (
                        <tr>
                          <td colSpan={7}>
                            <pre>{JSON.stringify(row.raw || row, null, 2)}</pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            {!d.items.length && <Empty>No records match this search.</Empty>}
            <Pager
              total={d.total}
              offset={params.offset}
              limit={50}
              onChange={(offset) => update({ offset })}
            />
          </section>
        )}
      </Resource>
    </Page>
  );
}
function AssetGraph({ data, onSelect }) {
  const [view, setView] = useState("services");
  const all = data.nodes || [];
  const selected = all.filter(n => view === 'all' || (view === 'critical' ? n.data.criticality === 'CRITICAL' : !['network','iam'].includes(n.data.asset_type)));
  const visible = new Set(selected.map(n => n.id));
  const nodes = selected.map((n,i) => ({...n,position:{x:(i%3)*310,y:Math.floor(i/3)*130}}));
  const edges = (data.edges || []).filter(e => visible.has(e.source) && visible.has(e.target));
  return <>
    <div className="toolbar graph-toolbar"><Field label="Graph view"><select value={view} onChange={e=>setView(e.target.value)}><option value="services">Applications & data</option><option value="all">All inventory</option><option value="critical">Critical assets</option></select></Field><span className="meta">Showing {nodes.length} of {all.length} assets · Select an asset for details</span></div>
    <div className="graph-legend"><span className="legend-critical">Critical</span><span className="legend-high">High</span><span className="legend-medium">Medium</span><span className="legend-low">Low</span><span>Gray = unknown</span></div>
    <div className="graph"><ReactFlow key={view} nodes={nodes} edges={edges} onNodeClick={(_,node)=>onSelect?.(node)} fitView fitViewOptions={{padding:0.12,maxZoom:1}} minZoom={0.3} nodesDraggable={false}><Background /><Controls /><MiniMap /></ReactFlow></div>
  </>;
}

function AssetDetails({ node, onClose }) {
  return (
    <Modal title="Asset details" onClose={onClose}>
      <dl className="facts">
        {Object.entries({ id: node.id, ...node.data }).map(([k, v]) => (
          <div key={k}>
            <dt>{k.replaceAll("_", " ")}</dt>
            <dd>{v == null ? "Unknown" : String(v)}</dd>
          </div>
        ))}
      </dl>
      <Link
        className="button"
        to={"/blast-radius?asset=" + encodeURIComponent(node.id)}
      >
        Simulate blast radius
      </Link>
    </Modal>
  );
}
export function Topology() {
  const r = useResource("/topology"),
    paths = useResource("/attack-paths");
  const [node, setNode] = useState(null),
    [offset, setOffset] = useState(0);
  return (
    <Page
      title="Asset Topology"
      subtitle="Inventory relationships and potential reachability; exploitability must be validated"
      actions={
        <button
          onClick={() => {
            r.refresh();
            paths.refresh();
          }}
        >
          Refresh topology
        </button>
      }
    >
      <Resource resource={r}>
        {(d) => (
          <>
            <Meta meta={d.meta} />
            <section className="card">
              <h2>
                {d.node_count} assets · {d.edge_count} relationships
              </h2>
              {d.nodes.length ? (
                <AssetGraph data={d} onSelect={setNode} />
              ) : (
                <Empty>
                  No inventory snapshot. Register and verify an environment to
                  collect one.
                </Empty>
              )}
              <details>
                <summary>Accessible asset list</summary>
                <div className="asset-list">
                  {d.nodes.map((n) => (
                    <button key={n.id} onClick={() => setNode(n)}>
                      {n.data.label} · {n.data.asset_type}
                    </button>
                  ))}
                </div>
              </details>
            </section>
          </>
        )}
      </Resource>
      <Resource resource={paths}>
        {(d) => (
          <section className="card">
            <h2>Potential paths to critical assets</h2>
            <p className="meta">
              Membership edges are excluded. Paths are limited to five hops.
              {d.truncated
                ? " The result cap was reached; this is a partial list."
                : ""}
            </p>
            {d.attack_paths.slice(offset, offset + 10).map((p, i) => (
              <details className="path" key={offset + i}>
                <summary>
                  {p.entry_name} → {p.target_name} · {p.hop_count} hops
                </summary>
                <ol>
                  {p.hops.map((h, j) => (
                    <li key={j}>
                      {h.from_name} → {h.to_name}{" "}
                      <small>
                        {h.relation}
                        {h.port ? " · port " + h.port : ""}
                      </small>
                    </li>
                  ))}
                </ol>
              </details>
            ))}
            {!d.attack_paths.length && (
              <Empty>
                No modeled paths found. This does not prove isolation.
              </Empty>
            )}
            <Pager
              total={d.total_attack_paths}
              offset={offset}
              limit={10}
              onChange={setOffset}
            />
            <h3>Intermediate assets on modeled paths</h3>
            {d.choke_points.map((c) => (
              <p key={c.asset_id}>
                {c.asset_name}: {c.paths_blocked} paths
              </p>
            ))}
          </section>
        )}
      </Resource>
      {node && <AssetDetails node={node} onClose={() => setNode(null)} />}
    </Page>
  );
}
function RequestAction({ type, target, onClose, onDone }) {
  const [search] = useSearchParams();
  const [incidentId, setIncidentId] = useState(search.get("incident") || "");
  const [reason, setReason] = useState(""),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false),
    [key] = useState(newKey);
  return (
    <Modal title="Review action request" onClose={onClose}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          try {
            const r = await post("/actions", {
              action_type: type,
              target,
              reason,
              idempotency_key: key,
              ...(incidentId ? {incident_id: incidentId} : {}),
            });
            onDone(r);
          } catch (e) {
            setError(errorText(e));
          } finally {
            setBusy(false);
          }
        }}
      >
        <p>
          <strong>{type.replaceAll("_", " ")}</strong>
        </p>
        <p className="wrap">Target: {target}</p>
        <p>
          {type === "host_isolation"
            ? "Host isolation can interrupt network service. An administrator must approve the request. Demo actions simulate execution."
            : "This queues an inventory permission check and collection job for the selected environment."}
        </p>
        <ErrorBox message={error} />
        <Field label="Linked incident ID (optional)"><input value={incidentId} onChange={e => setIncidentId(e.target.value)} /></Field>
        <Field label="Reason for this action">
          <textarea
            required
            minLength={5}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </Field>
        <div className="toolbar">
          <button type="button" onClick={onClose}>
            Cancel
          </button>
          <button disabled={busy} className="primary">
            Request action
          </button>
        </div>
      </form>
    </Modal>
  );
}
function BlastResult({ asset }) {
  const { user } = useSession();
  const nav = useNavigate();
  const r = useResource("/blast-radius", { asset_id: asset });
  const [node, setNode] = useState(null),
    [action, setAction] = useState(null);
  return (
    <Resource resource={r}>
      {(d) => (
        <>
          <Meta meta={d.meta} />
          <div className="kpis">
            {[
              [
                "Reachability score",
                d.analysis.blast_radius_metrics.blast_score + "/100",
              ],
              [
                "Assets within 3 hops",
                d.analysis.blast_radius_metrics.total_impacted_assets,
              ],
              [
                "Critical assets",
                d.analysis.blast_radius_metrics.critical_assets_threatened,
              ],
            ].map(([label, n]) => (
              <div className="card kpi" key={label}>
                <span>{label}</span>
                <strong>{n}</strong>
              </div>
            ))}
          </div>
          <GeminiNarrative key={asset} asset={asset}/><section className="card"><h2>Upstream dependencies</h2>{(d.analysis.upstream_assets||[]).map(a=><p key={a.asset_id}>{a.name} · {a.path.join(" → ")}</p>)}</section>
          <section className="card markdown">
            <p className="eyebrow">DETERMINISTIC BRIEFING · SIMULATION</p>
            <Markdown remarkPlugins={[remarkGfm]} skipHtml>
              {d.ai_narrative}
            </Markdown>
          </section>
          <section className="card">
            <h2>Propagation model</h2>
            <AssetGraph data={d.graph} onSelect={setNode} />
            <details>
              <summary>Asset details</summary>
              {d.graph.nodes.map((n) => (
                <button key={n.id} onClick={() => setNode(n)}>
                  {n.data.label}
                </button>
              ))}
            </details>
          </section>
          <div className="columns">
            <section className="card">
              <h2>Reachable assets</h2>
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Type</th>
                      <th>Criticality</th>
                      <th>Hops</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.analysis.threatened_assets.map((a) => (
                      <tr key={a.asset_id}>
                        <td>{a.name}</td>
                        <td>{a.type}</td>
                        <td>
                          <Badge>{a.criticality}</Badge>
                        </td>
                        <td>{a.distance}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {!d.analysis.threatened_assets.length && (
                <Empty>No downstream assets within this model.</Empty>
              )}
            </section>
            <section className="card">
              <h2>Recommended response review</h2>
              {d.analysis.recommended_soar_playbooks.map((p) => (
                <article className="playbook" key={p.playbook_id}>
                  <h3>{p.action.replaceAll("_", " ")}</h3>
                  <p>{p.description}</p>
                  <p className="wrap meta">
                    Target: {p.target || "Select during manual review"}
                  </p>
                  {p.supported ? (
                    <button
                      disabled={!canEdit(user)}
                      onClick={() => setAction(p)}
                    >
                      Request approval
                    </button>
                  ) : (
                    <p className="notice">{p.unavailable_reason}</p>
                  )}
                </article>
              ))}
            </section>
          </div>
          {node && <AssetDetails node={node} onClose={() => setNode(null)} />}{" "}
          {action && (
            <RequestAction
              type={action.action}
              target={action.target}
              onClose={() => setAction(null)}
              onDone={() => nav("/actions")}
            />
          )}
        </>
      )}
    </Resource>
  );
}
export function BlastRadius() {
  const [url, setUrl] = useSearchParams();
  const asset = url.get("asset") || "";
  const [input, setInput] = useState(asset);
  const topology = useResource("/topology");
  useEffect(() => setInput(asset), [asset]);
  return (
    <Page
      title="Blast Radius Simulation"
      subtitle="Explore a hypothetical compromise of a selected inventory asset"
    >
      <form
        className="card toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          setUrl({ asset: input });
        }}
      >
        <Field label="Inventory asset">
          <select
            required
            value={input}
            onChange={(e) => setInput(e.target.value)}
          >
            <option value="">Select an asset</option>
            {topology.data?.nodes.map((n) => (
              <option key={n.id} value={n.id}>
                {n.data.label} · {n.data.asset_type}
              </option>
            ))}
          </select>
        </Field>
        <button className="primary">Analyze reachability</button>
      </form>
      <ErrorBox message={topology.error} />
      {asset ? (
        <BlastResult key={asset} asset={asset} />
      ) : (
        <Empty>Select an asset to generate a simulation.</Empty>
      )}
    </Page>
  );
}
export function MitreHeatmap() {
  const r = useResource("/mitre/coverage");
  const { user } = useSession();
  const admin = user.role === "admin";
  const [selectedTactic, setSelectedTactic] = useState("Credential Access");
  const [selectedTechnique, setSelectedTechnique] = useState(null);
  const [search, setSearch] = useState("");
  const [showModal, setShowModal] = useState(false);

  const DEFAULT_TACTICS_META = [
    { name: "Reconnaissance", id: "TA0043", description: "Adversaries gathering information to plan future attacks." },
    { name: "Resource Development", id: "TA0042", description: "Establishing resources, accounts, or infrastructure to support operations." },
    { name: "Initial Access", id: "TA0001", description: "Techniques used to gain an initial foothold within a network." },
    { name: "Execution", id: "TA0002", description: "Techniques that result in adversary-controlled code running on a local or remote system." },
    { name: "Persistence", id: "TA0003", description: "Maintaining access across restarts, changed credentials, and interruptions." },
    { name: "Privilege Escalation", id: "TA0004", description: "Gaining higher-level permissions on a system or network." },
    { name: "Defense Evasion", id: "TA0005", description: "Avoiding detection throughout their compromise lifecycle." },
    { name: "Credential Access", id: "TA0006", description: "Stealing account credentials, hashes, and passwords." },
    { name: "Discovery", id: "TA0007", description: "Observing and surveying the internal environment and configurations." },
    { name: "Lateral Movement", id: "TA0008", description: "Accessing and controlling remote systems across the environment." },
    { name: "Collection", id: "TA0009", description: "Gathering data of interest to adversary goals." },
    { name: "Command and Control", id: "TA0011", description: "Communicating with compromised systems from adversary infrastructure." },
    { name: "Exfiltration", id: "TA0010", description: "Stealing and transferring sensitive data outside the environment." },
    { name: "Impact", id: "TA0040", description: "Manipulating, interrupting, or destroying systems, services, and data." }
  ];

  const SEVERITY_ORDER = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

  return (
    <Page
      title="Detection Rule Coverage"
      subtitle="MITRE ATT&CK® Enterprise Matrix v14.1 — Adversary Tactics, Techniques & Real-Time SIEM Mappings"
      actions={
        <div style={{ display: "flex", gap: "10px", alignItems: "center" }}>
          {admin && (
            <button className="primary" onClick={() => setShowModal(true)}>
              + Deploy New Rule
            </button>
          )}
          <Refresh resource={r} />
        </div>
      }
    >
      <Resource resource={r}>
        {(d) => {
          const tacticsMeta = d.tactics_meta || DEFAULT_TACTICS_META;
          const techniqueNames = d.technique_names || {};
          const query = search.toLowerCase().trim();

          // Group each tactic's rules by technique_id
          const tacticGroups = tacticsMeta.map((tMeta) => {
            const rawRules = d.coverage[tMeta.name] || [];
            const byTech = {};
            for (const rule of rawRules) {
              const tid = rule.technique_id || "Unspecified";
              if (!byTech[tid]) {
                byTech[tid] = {
                  id: tid,
                  name: rule.technique_name || techniqueNames[tid] || `Technique ${tid}`,
                  rules: [],
                  maxSeverity: "LOW"
                };
              }
              byTech[tid].rules.push(rule);
              const curRank = SEVERITY_ORDER[byTech[tid].maxSeverity] || 0;
              const ruleRank = SEVERITY_ORDER[rule.severity] || 0;
              if (ruleRank > curRank) byTech[tid].maxSeverity = rule.severity;
            }

            // Filter techniques based on query
            const filteredTechs = Object.values(byTech).filter((tech) => {
              if (!query) return true;
              return (
                tech.id.toLowerCase().includes(query) ||
                tech.name.toLowerCase().includes(query) ||
                tech.rules.some((rl) => rl.rule_name.toLowerCase().includes(query) || rl.rule_id.toLowerCase().includes(query))
              );
            });

            return {
              meta: tMeta,
              techniques: filteredTechs,
              totalRules: rawRules.length
            };
          });

          // Active inspection details
          const activeTacticMeta = tacticsMeta.find((tm) => tm.name === selectedTactic) || tacticsMeta[0];
          const activeTacticRules = d.coverage[selectedTactic] || [];
          const activeFilteredRules = selectedTechnique
            ? activeTacticRules.filter((rl) => rl.technique_id === selectedTechnique.id)
            : activeTacticRules;

          const coveragePercent = Math.round((d.covered_tactics / (d.total_tactics || 14)) * 100);

          return (
            <>
              <div className="notice" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span>{d.scope}</span>
                <span style={{ fontSize: "12px", color: "var(--accent)" }}>NIST SP 800-53 Rev. 5 Aligned</span>
              </div>

              {/* KPI Summary Cards */}
              <div className="kpis">
                <div className="card kpi">
                  <span>Tactics with Mapped Rules</span>
                  <strong>
                    {d.covered_tactics} / {d.total_tactics}{" "}
                    <span style={{ fontSize: "14px", color: "#38bdf8", fontWeight: "normal" }}>
                      ({coveragePercent}%)
                    </span>
                  </strong>
                </div>
                <div className="card kpi">
                  <span>Distinct Techniques Covered</span>
                  <strong>{d.total_techniques_covered}</strong>
                </div>
                <div className="card kpi">
                  <span>Active Catalog Rules</span>
                  <strong>{d.total_rules_loaded}</strong>
                </div>
                <div className="card kpi">
                  <span>Enterprise Framework</span>
                  <strong style={{ fontSize: "18px" }}>ATT&CK® v14.1</strong>
                </div>
              </div>

              {/* Search, Filter & Legend Bar */}
              <div className="mitre-toolbar">
                <div className="mitre-search-box">
                  <span style={{ fontSize: "14px" }}>🔍</span>
                  <input
                    type="text"
                    placeholder="Search by technique (e.g. T1110, Sudo, SSH) or rule..."
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                  />
                  {search && (
                    <button className="secondary" style={{ padding: "4px 8px" }} onClick={() => setSearch("")}>
                      Clear
                    </button>
                  )}
                </div>

                <div className="mitre-legend">
                  <span style={{ fontWeight: "700", color: "var(--text)" }}>Severity:</span>
                  <span className="legend-pill"><span className="legend-dot critical"></span> CRITICAL</span>
                  <span className="legend-pill"><span className="legend-dot high"></span> HIGH</span>
                  <span className="legend-pill"><span className="legend-dot medium"></span> MEDIUM</span>
                  <span className="legend-pill"><span className="legend-dot low"></span> LOW</span>
                </div>
              </div>

              {/* Official 14-Column MITRE Matrix Board */}
              <div className="mitre-matrix-board">
                <div className="mitre-columns-grid">
                  {tacticGroups.map(({ meta, techniques, totalRules }) => {
                    const isSelected = selectedTactic === meta.name;
                    const hasRules = totalRules > 0;

                    return (
                      <div
                        key={meta.name}
                        className={`mitre-tactic-col ${hasRules ? "has-rules" : "empty-tactic"}`}
                      >
                        <div
                          className={`mitre-tactic-header ${isSelected ? "selected" : ""}`}
                          onClick={() => {
                            setSelectedTactic(meta.name);
                            setSelectedTechnique(null);
                          }}
                          title={meta.description}
                        >
                          <div className="tactic-name">{meta.name}</div>
                          <div className="tactic-meta">
                            <span className="tactic-id-badge">{meta.id}</span>
                            <span className="tactic-count-badge">
                              {techniques.length} {techniques.length === 1 ? "tech" : "techs"} · {totalRules} {totalRules === 1 ? "rule" : "rules"}
                            </span>
                          </div>
                        </div>

                        <div className="mitre-techniques-list">
                          {techniques.length > 0 ? (
                            techniques.map((tech) => {
                              const isTechSelected =
                                selectedTechnique?.id === tech.id && selectedTactic === meta.name;

                              return (
                                <div
                                  key={tech.id}
                                  className={`mitre-tech-card ${isTechSelected ? "selected" : ""}`}
                                  onClick={() => {
                                    setSelectedTactic(meta.name);
                                    setSelectedTechnique(tech);
                                  }}
                                >
                                  <div className="mitre-tech-card-header">
                                    <span className="mitre-tech-id">{tech.id}</span>
                                    <span className={`mitre-severity-pill ${tech.maxSeverity}`}>
                                      {tech.maxSeverity}
                                    </span>
                                  </div>
                                  <div className="mitre-tech-name">{tech.name}</div>
                                  <div className="mitre-rule-count">
                                    <span>🛡️</span> {tech.rules.length} {tech.rules.length === 1 ? "rule" : "rules"}
                                  </div>
                                </div>
                              );
                            })
                          ) : (
                            <div className="mitre-empty-placeholder">
                              <span>No mapped rules</span>
                              {admin && (
                                <button
                                  onClick={(ev) => {
                                    ev.stopPropagation();
                                    setSelectedTactic(meta.name);
                                    setShowModal(true);
                                  }}
                                >
                                  + Map rule
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Technique & Tactic Inspector Panel */}
              <section className="mitre-inspector-card">
                <div className="mitre-inspector-header">
                  <div>
                    <div style={{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "6px" }}>
                      <span className="tactic-id-badge" style={{ fontSize: "12px", padding: "4px 8px" }}>
                        {activeTacticMeta.id}
                      </span>
                      <h2 style={{ margin: 0, fontSize: "1.3rem" }}>
                        {selectedTechnique ? (
                          <>
                            <span style={{ color: "var(--accent)" }}>{selectedTechnique.id}:</span>{" "}
                            {selectedTechnique.name}
                          </>
                        ) : (
                          activeTacticMeta.name
                        )}
                      </h2>
                    </div>
                    <p style={{ margin: 0, color: "var(--muted)", fontSize: "13px" }}>
                      {selectedTechnique ? (
                        <>
                          Mapped under MITRE ATT&CK Tactic: <strong>{activeTacticMeta.name}</strong> ·{" "}
                          <a
                            href={`https://attack.mitre.org/techniques/${selectedTechnique.id.replace(".", "/")}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            style={{ color: "#38bdf8", textDecoration: "underline" }}
                          >
                            View MITRE Knowledge Base ↗
                          </a>
                        </>
                      ) : (
                        activeTacticMeta.description
                      )}
                    </p>
                  </div>

                  <div style={{ display: "flex", gap: "10px" }}>
                    {selectedTechnique && (
                      <button
                        className="secondary"
                        onClick={() => setSelectedTechnique(null)}
                      >
                        Show all {activeTacticMeta.name} rules
                      </button>
                    )}
                    {admin && (
                      <button
                        className="primary"
                        onClick={() => setShowModal(true)}
                      >
                        + Add Rule for {activeTacticMeta.name}
                      </button>
                    )}
                  </div>
                </div>

                {activeFilteredRules.length ? (
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Technique</th>
                          <th>Rule Name & ID</th>
                          <th>Severity</th>
                          <th>Description & Analyst Guidance</th>
                          <th>Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {activeFilteredRules.map((rl) => (
                          <tr key={rl.rule_id}>
                            <td>
                              <strong style={{ fontFamily: "monospace", color: "#38bdf8" }}>
                                {rl.technique_id}
                              </strong>
                              <br />
                              <small style={{ color: "var(--muted)" }}>
                                {rl.technique_name || techniqueNames[rl.technique_id] || "Technique"}
                              </small>
                            </td>
                            <td>
                              <strong>{rl.rule_name}</strong>
                              <br />
                              <code>{rl.rule_id}</code>
                            </td>
                            <td>
                              <Badge>{rl.severity}</Badge>
                            </td>
                            <td style={{ maxWidth: "420px" }}>{rl.description}</td>
                            <td>
                              <Link to="/rules" className="button secondary" style={{ fontSize: "11px", padding: "4px 8px" }}>
                                Inspect Rule
                              </Link>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <Empty>
                    No detection rules mapped for this selection. Click "+ Add Rule" above to create one.
                  </Empty>
                )}
              </section>

              {/* New Rule Modal */}
              <NewRuleModal
                isOpen={showModal}
                onClose={() => setShowModal(false)}
                onCreated={() => {
                  r.refresh();
                }}
                initialTactic={selectedTactic}
              />
            </>
          );
        }}
      </Resource>
    </Page>
  );
}
function RegisterEnvironment({ onClose, onDone, mode }) {
  const [f, set] = useState({
      name: "",
      account_id: "",
      region: "us-east-1",
      role_arn: "",
      external_id: "",
      quarantine_security_group: "",
    }),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  return (
    <Modal title="Register AWS environment" onClose={onClose}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          try {
            await post("/environments", f);
            onDone();
          } catch (e) {
            setError(errorText(e));
          } finally {
            setBusy(false);
          }
        }}
      >
        <p>
          Registration stores configuration. Use Verify & Collect after
          registration to check AWS access. Collector ingestion is verified
          separately.
        </p>
        <ErrorBox message={error} />
        <div className="form-grid">
          {[
            ["name", "Environment name"],
            ["account_id", "12-digit AWS account ID"],
            ["region", "AWS region"],
            ["role_arn", "Cross-account role ARN"],
            ["external_id", "External ID"],
            [
              "quarantine_security_group",
              "Quarantine security group (optional)",
            ],
          ].map(([key, label]) => (
            <Field key={key} label={label}>
              <input
                value={f[key]}
                required={
                  ["name", "account_id", "region"].includes(key) ||
                  (mode === "live" && ["role_arn", "external_id"].includes(key))
                }
                pattern={key === "account_id" ? "[0-9]{12}" : undefined}
                onChange={(e) => set({ ...f, [key]: e.target.value })}
              />
            </Field>
          ))}
        </div>
        <div className="toolbar">
          <button type="button" onClick={onClose}>
            Cancel
          </button>
          <button className="primary" disabled={busy}>
            Register environment
          </button>
        </div>
      </form>
    </Modal>
  );
}
export function Environments() {
  const { user } = useSession(),
    nav = useNavigate();
  const r = useResource("/environments", {}, 10000),
    health = useResource("/health");
  const [show, setShow] = useState(false),
    [action, setAction] = useState(null),
    [archive, setArchive] = useState(null),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  return (
    <Page
      title="Cloud Environments"
      subtitle="Register accounts, verify inventory permissions and track collection"
      actions={
        <>
          <Refresh resource={r} />
          {user.role === "admin" && (
            <button className="primary" onClick={() => setShow(true)}>
              Register environment
            </button>
          )}
        </>
      }
    >
      <ErrorBox message={error} />
      <Resource resource={r}>
        {(rows) => (
          <section className="card">
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    {[
                      "Environment",
                      "Account / region",
                      "Verification",
                      "Collector",
                      "Last scan",
                      "Actions",
                    ].map((h) => (
                      <th key={h}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((env) => (
                    <tr key={env.id}>
                      <td>{env.name}</td>
                      <td>
                        {env.account_id}
                        <small>{env.region}</small>
                      </td>
                      <td>
                        <Badge>{env.status}</Badge>
                      </td>
                      <td>{env.collector_status || "Unverified"}</td>
                      <td>
                        <Time value={env.last_scan_at} />
                      </td>
                      <td>
                        {user.role === "admin" && (
                          <div className="toolbar">
                            <button
                              disabled={env.status === "inactive" || env.provider === "onprem" || env.provider === "vm"}
                              onClick={() =>
                                setAction({
                                  target: env.id,
                                  type: "environment_verify",
                                })
                              }
                            >
                              Verify & collect
                            </button>
                            <button
                              disabled={env.status === "inactive" || env.provider === "onprem" || env.provider === "vm"}
                              onClick={() =>
                                setAction({
                                  target: env.id,
                                  type: "environment_scan",
                                })
                              }
                            >
                              Scan
                            </button>
                            <button
                              onClick={async () => {
                                try {
                                  await patch("/environments/" + env.id, {
                                    revision: env.revision,
                                    status:
                                      env.status === "inactive"
                                        ? "registered"
                                        : "inactive",
                                  });
                                  r.refresh();
                                } catch (e) {
                                  setError(errorText(e));
                                }
                              }}
                            >
                              {env.status === "inactive"
                                ? "Enable verification"
                                : "Pause"}
                            </button>
                            <button onClick={() => setArchive(env)}>
                              Archive
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!rows.length && <Empty>No environments registered.</Empty>}
          </section>
        )}
      </Resource>
      <div className="notice">
        Verified inventory access does not imply that CloudTrail, VPC or host
        collectors are delivering events. The collector column stays unverified
        until a configured collector provides evidence.
      </div>
      {show && (
        <RegisterEnvironment
          mode={health.data?.mode}
          onClose={() => setShow(false)}
          onDone={() => {
            setShow(false);
            r.refresh();
          }}
        />
      )}
      {action && (
        <RequestAction
          type={action.type}
          target={action.target}
          onClose={() => setAction(null)}
          onDone={() => nav("/actions")}
        />
      )}{" "}
      {archive && (
        <Modal title="Archive environment" onClose={() => setArchive(null)}>
          <p>
            Archive {archive.name}? Its audit history will be retained. Active
            jobs must be completed or rejected first.
          </p>
          <div className="toolbar">
            <button onClick={() => setArchive(null)}>Cancel</button>
            <button
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await remove("/environments/" + archive.id, {
                    revision: archive.revision,
                  });
                  setArchive(null);
                  r.refresh();
                } catch (e) {
                  setError(errorText(e));
                  setArchive(null);
                } finally {
                  setBusy(false);
                }
              }}
            >
              Archive environment
            </button>
          </div>
        </Modal>
      )}
    </Page>
  );
}
function ActionDetails({ id, onClose, onUpdated }) {
  const { user } = useSession();
  const r = useResource("/actions/" + id, {}, 5000);
  const [reason, setReason] = useState(""),
    [reconciled, setReconciled] = useState(false),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const submit = async (operation, approve) => {
    setBusy(true);
    try {
      await post("/actions/" + id + "/" + operation, {
        revision: r.data.action.revision,
        approve,
        reason,
      });
      setReason("");
      r.refresh();
      onUpdated();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title="Response action history" onClose={onClose}>
      <Resource resource={r}>
        {(d) => (
          <>
            <div className="facts">
              <div>
                <span>Action</span>
                <strong>{d.action.action_type}</strong>
              </div>
              <div>
                <span>Mode</span>
                <strong>{d.action.mode}</strong>
              </div>
              <div>
                <span>Status</span>
                <Badge>{d.action.status}</Badge>
              </div>
              <div>
                <span>Requested by</span>
                <strong>{d.action.requested_by}</strong>
              </div>
            </div>
            <p className="wrap">Target: {d.action.target}</p>
            <p>Reason: {d.action.reason}</p>
            <p>Attempt: {d.action.attempt}</p>
            <ErrorBox message={d.action.error} />
            {d.action.result && (
              <pre>{JSON.stringify(d.action.result, null, 2)}</pre>
            )}
            <ol className="timeline">
              {d.events.map((e) => (
                <li key={e.seq}>
                  <strong>{e.event}</strong>
                  <span>
                    {e.actor} · <Time value={e.timestamp} />
                  </span>
                </li>
              ))}
            </ol>
            {user.role === "admin" &&
              ["pending_approval", "failed", "needs_review"].includes(
                d.action.status,
              ) && (
                <>
                  <ErrorBox message={error} />
                  <Field label="Review decision / reason">
                    <textarea
                      minLength={5}
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                    />
                  </Field>
                  {d.action.status === "pending_approval" ? (
                    <>
                      <p>
                        Live host isolation can interrupt service and requires a
                        different administrator’s approval.
                      </p>
                      <div className="toolbar">
                        <button
                          disabled={busy || reason.trim().length < 5}
                          onClick={() => submit("approve", false)}
                        >
                          Reject
                        </button>
                        <button
                          className="primary"
                          disabled={
                            busy ||
                            reason.trim().length < 5 ||
                            (d.action.mode === "live" &&
                              d.action.requested_by === user.username)
                          }
                          onClick={() => submit("approve", true)}
                        >
                          Approve execution
                        </button>
                      </div>
                    </>
                  ) : (
                    <>
                      <label className="checkbox">
                        <input
                          type="checkbox"
                          checked={reconciled}
                          onChange={(e) => setReconciled(e.target.checked)}
                        />{" "}
                        I checked the provider state and confirmed that retrying
                        is appropriate.
                      </label>
                      <button
                        disabled={
                          busy || !reconciled || reason.trim().length < 5
                        }
                        onClick={() => submit("retry", true)}
                      >
                        Request retry
                      </button>
                    </>
                  )}
                </>
              )}
          </>
        )}
      </Resource>
    </Modal>
  );
}
export function Actions() {
  const [type, setType] = useState(""),
    [status, setStatus] = useState(""),
    [offset, setOffset] = useState(0),
    [id, setId] = useState(null);
  const r = useResource(
    "/actions",
    {
      action_type: type || undefined,
      status: status || undefined,
      limit: 25,
      offset,
    },
    5000,
  );
  return (
    <Page
      title="Response Actions"
      subtitle="Durable requests, approvals and execution results; auto-refreshes every five seconds"
      actions={<Refresh resource={r} />}
    >
      <div className="card toolbar">
        <Field label="Action type">
          <select
            value={type}
            onChange={(e) => {
              setType(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">All types</option>
            {[
              "host_isolation",
                  "host_restore", "iam_revocation", "secret_rotation",
              "environment_scan",
              "environment_verify",
            ].map((t) => (
              <option key={t} value={t}>
                {t.replaceAll("_", " ")}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Execution status">
          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">All statuses</option>
            {[
              "pending_approval",
              "queued",
              "running",
              "completed",
              "simulated",
              "failed",
              "needs_review",
              "rejected", "cancelled",
            ].map((s) => (
              <option key={s} value={s}>
                {s.replaceAll("_", " ")}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <Resource resource={r}>
        {(d) => (
          <section className="card">
            <Meta meta={d.meta} />
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    {[
                      "Action",
                      "Type",
                      "Target",
                      "Status",
                      "Mode",
                      "Requester",
                      "Requested at",
                      "History",
                    ].map((h) => (
                      <th key={h}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((a) => (
                    <tr key={a.id}>
                      <td className="wrap">{a.id}</td>
                      <td>{a.action_type}</td>
                      <td className="wrap">{a.target}</td>
                      <td>
                        <Badge>{a.status}</Badge>
                      </td>
                      <td>{a.mode}</td>
                      <td>{a.requested_by}</td>
                      <td>
                        <Time value={a.created_at} />
                      </td>
                      <td>
                        <button onClick={() => setId(a.id)}>Review</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!d.items.length && (
              <Empty>
                No response actions recorded. Requests appear here after they
                are submitted.
              </Empty>
            )}
            <Pager
              total={d.total}
              offset={offset}
              limit={25}
              onChange={setOffset}
            />
          </section>
        )}
      </Resource>
      {id && (
        <ActionDetails
          id={id}
          onClose={() => setId(null)}
          onUpdated={r.refresh}
        />
      )}
    </Page>
  );
}
