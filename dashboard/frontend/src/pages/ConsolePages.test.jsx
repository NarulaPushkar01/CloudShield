import React from "react";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, waitFor, cleanup } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Routes, Route, useLocation } from "react-router-dom";
import { Session, Timezone } from "../components/Common";
import {
  Overview,
  Alerts,
  AlertDetail,
  Logs,
  Topology,
  BlastRadius,
  MitreHeatmap,
  Environments,
  Actions,
} from "./ConsolePages";
import { get, post } from "../api/client";
import fixtures from "../test-fixtures.json";
import { logParams, searchParams } from "../utils/search";
vi.mock("../api/client", () => ({
  get: vi.fn(),
  post: vi.fn(),
  patch: vi.fn(),
  remove: vi.fn(),
  errorText: (e) => e.message || "request failed",
}));
// DOM tests exercise our rendering and request contracts; graph layout is covered by the build, not jsdom.
vi.mock("reactflow", () => ({
  default: ({ nodes, onNodeClick }) => (
    <div>
      {nodes.map((n) => (
        <button key={n.id} onClick={() => onNodeClick?.({}, n)}>
          {n.data.label}
        </button>
      ))}
    </div>
  ),
  Background: () => null,
  Controls: () => null,
  MiniMap: () => null,
}));
vi.mock("recharts", () => ({
  ResponsiveContainer: ({ children }) => <div>{children}</div>,
  BarChart: () => null,
  Bar: () => null,
  XAxis: () => null,
  YAxis: () => null,
  Tooltip: () => null,
}));
const actor = { username: "admin", role: "admin", tenant: "one" };
function renderPage(C, path = "/", pattern = "*") {
  return render(
    <Session.Provider value={{ user: actor, logout: vi.fn() }}>
      <Timezone.Provider value="UTC">
        <MemoryRouter
          future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
          initialEntries={[path]}
        >
          <Routes>
            <Route path={pattern} element={<C />} />
          </Routes>
        </MemoryRouter>
      </Timezone.Provider>
    </Session.Provider>,
  );
}
beforeEach(() => {
  get.mockImplementation(async (path, params) => {
    if (path === "/health") return fixtures.health;
    if (path === "/overview") return fixtures.overview;
    if (path === "/alerts") return fixtures.alerts;
    if (path.endsWith("/evidence")) return { items: [], total: 0, next_cursor: null };
    if (path.startsWith("/alerts/")) return fixtures.detail;
    if (path === "/logs/search")
      return params?.q === "outcome:failure"
        ? {
            ...fixtures.logs,
            items: fixtures.logs.items.filter((x) => x.outcome === "failure"),
            total: 4,
          }
        : fixtures.logs;
    if (path === "/topology") return fixtures.topology;
    if (path === "/attack-paths") return fixtures.paths;
    if (path === "/mitre/coverage") return fixtures.coverage;
    if (path === "/blast-radius") return fixtures.blast;
    if (path === "/users") return [actor];
    if (path === "/actions")
      return {
        items: [],
        total: 0,
        meta: { mode: "demo", source: "demo fixtures" },
      };
    if (path === "/environments" || path === "/searches") return [];
    throw Error(path);
  });
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function () {
    this.open = false;
  };
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

it("URL parsing preserves filters and zero offset", () => {
  expect(
    logParams(new URLSearchParams("q=outcome%3Afailure&dataset=cloudtrail")),
  ).toMatchObject({ q: "outcome:failure", dataset: "cloudtrail", offset: 0 });
  expect(
    searchParams(
      new URLSearchParams("dataset=cloudtrail"),
      { q: "*" },
      true,
    ).toString(),
  ).toBe("q=*");
});

it("global query URL becomes the actual search request", async () => {
  renderPage(Logs, "/logs?q=198.51.100.25");
  await waitFor(() =>
    expect(get).toHaveBeenCalledWith(
      "/logs/search",
      expect.objectContaining({ q: "198.51.100.25" }),
    ),
  );
  expect(screen.getByLabelText("Search query")).toHaveValue("198.51.100.25");
});

it("quick filters submit the new query and remove successful results", async () => {
  renderPage(Logs, "/logs");
  await screen.findAllByText("Success", { exact: false }).catch(() => []);
  await userEvent.click(screen.getByRole("button", { name: "Failures only" }));
  await waitFor(() =>
    expect(get).toHaveBeenLastCalledWith(
      "/logs/search",
      expect.objectContaining({ q: "outcome:failure" }),
    ),
  );
  await waitFor(() =>
    expect(
      screen.queryByText("success", { exact: true }),
    ).not.toBeInTheDocument(),
  );
  expect(screen.getByLabelText("Search query")).toHaveValue("outcome:failure");
});

it("reset removes dataset and time range together", async () => {
  renderPage(
    Logs,
    "/logs?q=x&dataset=cloudtrail&start_time=2026-01-01T00:00:00Z",
  );
  await userEvent.click(screen.getByRole("button", { name: "Reset all" }));
  await waitFor(() =>
    expect(get).toHaveBeenLastCalledWith("/logs/search", {
      q: "*",
      offset: 0,
      size: 50,
    }),
  );
});

it("topology renders object hops without React child errors", async () => {
  renderPage(Topology);
  expect(
    await screen.findByText(/assets · .* relationships/),
  ).toBeInTheDocument();
  await waitFor(() =>
    expect(screen.getAllByText(/hops/).length).toBeGreaterThan(0),
  );
  expect(screen.queryByText(/Minified React error/)).not.toBeInTheDocument();
});

it("incident blast link uses its canonical asset", async () => {
  renderPage(AlertDetail, "/alerts/ALT-2026-004", "/alerts/:alertId");
  expect(
    await screen.findByRole("link", { name: /Simulate this asset/ }),
  ).toHaveAttribute("href", "/blast-radius?asset=i-0a1b2c3d4e5f0001&incident=" + fixtures.detail.alert.id);
});

it("blast briefing renders a real table and structured descriptions", async () => {
  renderPage(BlastRadius, "/blast-radius?asset=i-0a1b2c3d4e5f0001");
  expect(
    await screen.findByText(/Replace all instance security groups/),
  ).toBeInTheDocument();
  expect(screen.getAllByRole("table").length).toBeGreaterThanOrEqual(2);
  expect(screen.getByText(/SIMULATION/)).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Execute" }),
  ).not.toBeInTheDocument();
});

it.each([
  [Overview, "SOC Command Center"],
  [Alerts, "Incidents & Cases"],
  [MitreHeatmap, "Detection Rule Coverage"],
  [Environments, "Cloud Environments"],
  [Actions, "Response Actions"],
])("renders remaining route %s", async (C, title) => {
  renderPage(C);
  expect(
    screen.getByRole("heading", { name: title, level: 1 }),
  ).toBeInTheDocument();
  await waitFor(() =>
    expect(screen.queryByText("Loading…")).not.toBeInTheDocument(),
  );
});

it("case form keeps zero risk score", async () => {
  renderPage(Alerts);
  await userEvent.click(screen.getByRole("button", { name: "New case" }));
  await userEvent.type(screen.getByLabelText("Case title"), "Zero score test");
  const score = screen.getByLabelText("Risk score (0–100)");
  await userEvent.clear(score);
  await userEvent.type(score, "0");
  post.mockRejectedValue(new Error("intentional test stop"));
  await userEvent.click(screen.getByRole("button", { name: "Create case" }));
  await waitFor(() =>
    expect(post).toHaveBeenCalledWith(
      "/alerts",
      expect.objectContaining({ risk_score: 0 }),
    ),
  );
});
