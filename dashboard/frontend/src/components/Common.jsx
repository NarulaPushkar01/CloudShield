import React, {
  createContext,
  useContext,
  useState,
  useEffect,
  useCallback,
  useRef,
} from "react";
import { get, errorText } from "../api/client";
export const Session = createContext(null);
export const useSession = () => useContext(Session);
export const Timezone = createContext("UTC");
export function Time({ value }) {
  const zone = useContext(Timezone);
  if (!value) return <span>Unknown</span>;
  const date = new Date(value);
  return (
    <time dateTime={value}>
      {Number.isNaN(date.valueOf())
        ? "Unknown"
        : new Intl.DateTimeFormat("en-GB", {
            dateStyle: "medium",
            timeStyle: "medium",
            timeZone: zone === "local" ? undefined : "UTC",
          }).format(date)}{" "}
      {zone === "UTC"
        ? "UTC"
        : Intl.DateTimeFormat().resolvedOptions().timeZone}
    </time>
  );
}
export function useResource(path, params = {}, interval = 0) {
  const key = JSON.stringify(params);
  const [state, set] = useState({ data: null, error: "", loading: true });
  const [revision, bump] = useState(0);
  const refresh = useCallback(() => bump((v) => v + 1), []);
  useEffect(() => {
    let active = true;
    set((s) => ({ ...s, loading: true, error: "" }));
    get(path, JSON.parse(key))
      .then((data) => {
        if (active) set({ data, error: "", loading: false });
      })
      .catch((e) => {
        if (active) set((s) => ({ ...s, error: errorText(e), loading: false }));
      });
    return () => {
      active = false;
    };
  }, [path, key, revision]);
  useEffect(() => {
    if (!interval) return;
    const id = setInterval(refresh, interval);
    return () => clearInterval(id);
  }, [interval, refresh]);
  return { ...state, refresh };
}
export function Page({ title, subtitle, children, actions }) {
  return (
    <section className="page">
      <header className="page-heading">
        <div>
          <h1>{title}</h1>
          <p>{subtitle}</p>
        </div>
        <div className="toolbar">{actions}</div>
      </header>
      {children}
    </section>
  );
}
export function ErrorBox({ message }) {
  return message ? (
    <div className="notice error" role="alert">
      {message}
    </div>
  ) : null;
}
export function Resource({ resource, children }) {
  return (
    <>
      <ErrorBox message={resource.error} />
      {resource.loading && resource.data && !resource.error && (
        <p className="meta" role="status">
          Updating results…
        </p>
      )}
      {resource.error ? null : resource.loading && !resource.data ? (
        <p role="status">Loading…</p>
      ) : resource.data ? (
        children(resource.data)
      ) : null}
    </>
  );
}
export function Meta({ meta }) {
  return meta ? (
    <p className="meta">
      {meta.mode === "demo" ? "DEMO DATA · " : ""}
      {meta.source} · Updated <Time value={meta.generated_at} />
      {meta.snapshot_at && (
        <>
          {" "}
          · Oldest snapshot <Time value={meta.snapshot_at} />
        </>
      )}
    </p>
  ) : null;
}
export function Badge({ children }) {
  return (
    <span
      className={"badge " + String(children).toLowerCase().replaceAll(" ", "-")}
    >
      {children ?? "UNKNOWN"}
    </span>
  );
}
export function Pager({ total, offset, limit, onChange }) {
  return (
    <div className="pager">
      <span>
        {total === 0
          ? "0 results"
          : `${offset + 1}–${Math.min(offset + limit, total)} of ${total}`}
      </span>
      <button
        disabled={!offset}
        onClick={() => onChange(Math.max(0, offset - limit))}
      >
        Previous
      </button>
      <button
        disabled={offset + limit >= total || offset + limit >= 10000}
        onClick={() => onChange(offset + limit)}
      >
        Next
      </button>
      {offset + limit >= 10000 && (
        <span>Narrow the time range to see more results.</span>
      )}
    </div>
  );
}
export function Modal({ title, onClose, children }) {
  const ref = useRef();
  useEffect(() => {
    const d = ref.current;
    d.showModal();
    return () => d.close();
  }, []);
  return (
    <dialog ref={ref} onCancel={onClose} aria-label={title}>
      <div className="dialog-title">
        <h2>{title}</h2>
        <button aria-label="Close dialog" onClick={onClose}>
          ×
        </button>
      </div>
      {children}
    </dialog>
  );
}
export function Field({ label, children }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
    </label>
  );
}
export function Empty({ children }) {
  return <div className="empty">{children}</div>;
}
export const canEdit = (u) => ["analyst", "admin"].includes(u?.role);
export function newKey() {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
export const toISO = (v) => (v ? new Date(v).toISOString() : undefined);
