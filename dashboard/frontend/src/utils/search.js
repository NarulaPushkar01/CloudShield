export function logParams(params) {
  return {
    q: params.get("q") || "*",
    dataset: params.get("dataset") || undefined,
    start_time: params.get("start_time") || undefined,
    end_time: params.get("end_time") || undefined,
    offset: Math.max(0, Number(params.get("offset")) || 0),
    size: 50,
  };
}
export function searchParams(current, updates, reset = false) {
  const next = reset ? new URLSearchParams() : new URLSearchParams(current);
  for (const [k, v] of Object.entries(updates)) {
    if (v === undefined || v === null || v === "") next.delete(k);
    else next.set(k, String(v));
  }
  return next;
}

export function localDateInput(value) {
  if (!value) return "";
  const d = new Date(value);
  return Number.isNaN(d.valueOf())
    ? ""
    : new Date(d.getTime() - d.getTimezoneOffset() * 60000)
        .toISOString()
        .slice(0, 16);
}
