// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "../test-utils";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { I18nProvider } from "../i18n";
import RunDetail from "../pages/RunDetail";

const run = {
  id: "coverage-run", name: "Coverage run", status: "completed", control_type: "tls", queued_at: "2026-12-03T10:00:00Z",
  duration_seconds: 5, initiated_by: "u", summary: null, reports: [], endpoints: [], findings: [], policy_versions: [],
  ipsec_observations: [], ssh_observations: [], host_discovery_observations: [],
  coverage_summary: {
    available: true, as_of: "2026-12-03T10:00:00Z", run_status: "completed",
    totals: { planned: 1, observed: 0, indeterminate: 0, not_observed: 1, pending: 0 },
    disabled_controls: ["ipsec", "ssh"], planned_controls: ["tls"],
    items: [{ target: "silent.example.org", control: "tls", state: "not_observed", observation_count: 0,
      reason: "No observation was persisted for this target/control in the completed run; absence is not inferred." }],
    items_truncated: false,
    limitation: "This summary uses only this run's immutable plan and persisted observations. No observation is not proof of target or service absence, and coverage state is not a compliance verdict.",
  },
};

vi.mock("../auth/AuthContext", () => ({ useAuth: () => ({ user: { id: "u", role: "USER" }, atLeast: () => false }) }));
vi.mock("../api/client", async (original) => ({ ...(await original<object>()), api: vi.fn(async () => run) }));

afterEach(cleanup);

describe("observed run coverage", () => {
  it("shows non-observation separately from compliance and links the target to its result section", async () => {
    render(<I18nProvider initial="en"><MemoryRouter initialEntries={["/scans/coverage-run"]}><Routes>
      <Route path="/scans/:id" element={<RunDetail />} />
    </Routes></MemoryRouter></I18nProvider>);

    const header = await screen.findByRole("heading", { name: "Observed scan coverage" });
    const card = header.closest<HTMLElement>("div.card");
    expect(card).not.toBeNull();
    expect(within(card!).getByText("No persisted observation")).toBeInTheDocument();
    expect(within(card!).getByText("Not observed")).toBeInTheDocument();
    expect(within(card!).getByText(/absence is not inferred/)).toBeInTheDocument();
    expect(within(card!).getByRole("link", { name: "TLS / PKI" })).toHaveAttribute("href", "#run-tls");
    expect(within(card!).getByText(/IPsec \/ IKE, SSH/)).toBeInTheDocument();
  });
});
