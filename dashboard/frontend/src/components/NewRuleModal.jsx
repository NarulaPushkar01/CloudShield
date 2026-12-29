import React, { useState } from 'react';
import { Field, ErrorBox } from './Common';
import { post, errorText } from '../api/client';

export const OFFICIAL_TACTICS = [
  'Reconnaissance',
  'Resource Development',
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Collection',
  'Command and Control',
  'Exfiltration',
  'Impact'
];

export const DATASETS = [
  'syslog',
  'windows_events',
  'cloudtrail',
  'vpc_flow',
  's3_access'
];

export default function NewRuleModal({ isOpen, onClose, onCreated, initialTactic }) {
  const [id, setId] = useState(`RULE-CUSTOM-${Date.now().toString().slice(-4)}`);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [severity, setSeverity] = useState('HIGH');
  const [tactic, setTactic] = useState(initialTactic || 'Credential Access');
  const [technique, setTechnique] = useState('T1110.001');
  const [dataset, setDataset] = useState('syslog');
  const [action, setAction] = useState('ssh_login');
  const [outcome, setOutcome] = useState('failure');
  const [field, setField] = useState('source.ip');
  const [count, setCount] = useState(5);
  const [windowSec, setWindowSec] = useState(60);
  const [suppression, setSuppression] = useState(300);
  const [isAdvanced, setIsAdvanced] = useState(false);
  const [rawJson, setRawJson] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  if (!isOpen) return null;

  async function handleSubmit(e) {
    e.preventDefault();
    setBusy(true);
    setError('');

    try {
      let rulePayload;
      if (isAdvanced) {
        rulePayload = JSON.parse(rawJson);
      } else {
        rulePayload = {
          id: id.trim(),
          name: name.trim(),
          description: description.trim() || `Detects ${name.trim()} behavior.`,
          severity,
          mitre_tactic: tactic,
          mitre_technique: technique.trim().toUpperCase(),
          enabled: true,
          condition: {
            dataset,
            action: action.trim(),
            ...(outcome ? { outcome } : {})
          },
          threshold: {
            field: field.trim(),
            count: Number(count),
            time_window_seconds: Number(windowSec)
          },
          suppression_seconds: Number(suppression)
        };
      }

      const result = await post('/rules', { rule: rulePayload, revision: null });
      if (onCreated) onCreated(result);
      onClose();
    } catch (err) {
      setError(err instanceof SyntaxError ? 'Invalid JSON format: ' + err.message : errorText(err));
    } finally {
      setBusy(false);
    }
  }

  function switchToAdvanced() {
    const currentObj = {
      id: id.trim(),
      name: name.trim() || 'Custom SIEM Detection Rule',
      description: description.trim() || 'Detection logic generated via CloudShield Console.',
      severity,
      mitre_tactic: tactic,
      mitre_technique: technique.trim(),
      enabled: true,
      condition: { dataset, action, ...(outcome ? { outcome } : {}) },
      threshold: { field, count: Number(count), time_window_seconds: Number(windowSec) },
      suppression_seconds: Number(suppression)
    };
    setRawJson(JSON.stringify(currentObj, null, 2));
    setIsAdvanced(true);
  }

  return (
    <div className="auth-overlay" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000 }}>
      <div
        className="card"
        style={{
          width: 'min(780px, 94vw)',
          maxHeight: '90vh',
          overflowY: 'auto',
          background: 'var(--panel)',
          border: '1px solid var(--accent)',
          boxShadow: '0 20px 60px rgba(0,0,0,0.7)',
          padding: '24px'
        }}
      >
        <div className="dialog-title" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid var(--line)', paddingBottom: '12px' }}>
          <div>
            <h2 style={{ margin: 0, fontSize: '1.3rem' }}>Deploy New Detection Rule</h2>
            <small style={{ color: 'var(--muted)' }}>Register a real-time rule mapped to the MITRE ATT&CK framework</small>
          </div>
          <button
            type="button"
            className="secondary"
            onClick={onClose}
            style={{ padding: '4px 10px', fontSize: '16px' }}
          >
            ✕
          </button>
        </div>

        <ErrorBox message={error} />

        <form onSubmit={handleSubmit} style={{ marginTop: '16px' }}>
          {!isAdvanced ? (
            <>
              <div className="form-grid" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '14px' }}>
                <Field label="Rule ID">
                  <input
                    required
                    pattern="^[A-Za-z0-9_-]{3,80}$"
                    placeholder="e.g. RULE-VM-AUTH-001"
                    value={id}
                    onChange={(e) => setId(e.target.value)}
                  />
                </Field>

                <Field label="Rule Name">
                  <input
                    required
                    placeholder="e.g. Linux Sudo Authentication Failure"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </Field>

                <Field label="Severity">
                  <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                    <option value="LOW">LOW</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="HIGH">HIGH</option>
                    <option value="CRITICAL">CRITICAL</option>
                  </select>
                </Field>

                <Field label="MITRE ATT&CK Tactic">
                  <select value={tactic} onChange={(e) => setTactic(e.target.value)}>
                    {OFFICIAL_TACTICS.map((t) => (
                      <option key={t} value={t}>{t}</option>
                    ))}
                  </select>
                </Field>

                <Field label="MITRE Technique ID">
                  <input
                    required
                    pattern="^T\d{4}(\.\d{3})?$"
                    placeholder="e.g. T1110.001 or T1548.003"
                    value={technique}
                    onChange={(e) => setTechnique(e.target.value)}
                  />
                </Field>

                <Field label="Dataset Telemetry Source">
                  <select value={dataset} onChange={(e) => setDataset(e.target.value)}>
                    {DATASETS.map((d) => (
                      <option key={d} value={d}>{d}</option>
                    ))}
                  </select>
                </Field>

                <Field label="Condition Action">
                  <input
                    required
                    placeholder="e.g. ssh_login, sudo_command, ConsoleLogin"
                    value={action}
                    onChange={(e) => setAction(e.target.value)}
                  />
                </Field>

                <Field label="Event Outcome">
                  <select value={outcome} onChange={(e) => setOutcome(e.target.value)}>
                    <option value="failure">failure</option>
                    <option value="success">success</option>
                    <option value="">any</option>
                  </select>
                </Field>

                <Field label="Threshold Group Field">
                  <input
                    required
                    placeholder="e.g. source.ip, user.name, endpoint.id"
                    value={field}
                    onChange={(e) => setField(e.target.value)}
                  />
                </Field>

                <Field label="Threshold Count">
                  <input
                    type="number"
                    min="1"
                    max="10000"
                    required
                    value={count}
                    onChange={(e) => setCount(e.target.value)}
                  />
                </Field>

                <Field label="Time Window (Seconds)">
                  <input
                    type="number"
                    min="1"
                    max="86400"
                    required
                    value={windowSec}
                    onChange={(e) => setWindowSec(e.target.value)}
                  />
                </Field>

                <Field label="Suppression (Seconds)">
                  <input
                    type="number"
                    min="0"
                    max="86400"
                    required
                    value={suppression}
                    onChange={(e) => setSuppression(e.target.value)}
                  />
                </Field>
              </div>

              <Field label="Description & Remediation Guidance">
                <textarea
                  rows="3"
                  placeholder="Explain the threat, behavior indicators, and suggested analyst response..."
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                />
              </Field>
            </>
          ) : (
            <Field label="Raw Rule JSON Specification">
              <textarea
                className="code-editor"
                rows="14"
                spellCheck="false"
                value={rawJson}
                onChange={(e) => setRawJson(e.target.value)}
              />
            </Field>
          )}

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '20px', borderTop: '1px solid var(--line)', paddingTop: '16px' }}>
            <button
              type="button"
              className="secondary"
              onClick={() => isAdvanced ? setIsAdvanced(false) : switchToAdvanced()}
            >
              {isAdvanced ? '← Structured Form Mode' : 'Switch to Raw JSON'}
            </button>

            <div style={{ display: 'flex', gap: '10px' }}>
              <button type="button" className="secondary" onClick={onClose}>
                Cancel
              </button>
              <button disabled={busy} type="submit">
                {busy ? 'Publishing...' : 'Deploy Rule'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
