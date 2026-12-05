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
  ipsec_observations: [
    { target: "192.168.1.0", port: 500, status: "indeterminate", ike_version: "", exchange: "", proposal: {}, verdict: "indeterminate", evidence: {} },
    { target: "192.168.1.8", port: 500, status: "observed", ike_version: "IKEv2", exchange: "ike_sa_init", proposal: { encryption: "AES" }, verdict: "compliant", evidence: {} },
  ],
  ssh_observations: [
    { target: "192.168.1.41", port: 22, status: "indeterminate", verdict: "indeterminate", banner: "", algorithms: {}, host_keys: [], fingerprints: {}, evidence: {} },
    { target: "192.168.1.7", port: 22, status: "observed", verdict: "compliant", banner: "OpenSSH", algorithms: {}, host_keys: [], fingerprints: {}, evidence: {} },
  ],
  service_observations: [{
    target: "192.168.1.7", address: "192.168.1.7", port: 22, transport: "tcp", service: "ssh",
    product: "OpenSSH", version: "9.0", confidence: 1, status: "observed", source: "nmap",
    observation_type: "nse", script_id: "ssh-hostkey", data: {}, output: "host key fingerprint",
  }],
  host_discovery_observations: [],
  coverage_summary: {
    available: true, as_of: "2026-12-03T10:00:00Z", run_status: "completed",
    totals: { planned: 5, observed: 2, indeterminate: 2, not_observed: 1, pending: 0 },
    disabled_controls: [], planned_controls: ["ipsec", "ssh", "tls"],
    items: [
      { target: "192.168.1.0", control: "ipsec", state: "indeterminate", observation_count: 2, reason: "2 persisted record(s)." },
      { target: "192.168.1.8", control: "ipsec", state: "observed", observation_count: 2, reason: "" },
      { target: "192.168.1.41", control: "ssh", state: "indeterminate", observation_count: 1, reason: "1 persisted record(s)." },
      { target: "192.168.1.7", control: "ssh", state: "observed", observation_count: 1, reason: "" },
      { target: "silent.example.org", control: "tls", state: "not_observed", observation_count: 0,
        reason: "No observation was persisted for this target/control in the completed run; absence is not inferred." },
    ],
    items_truncated: false,
    limitation: "This summary uses only this run's immutable plan and persisted observations. No observation is not proof of target or service absence, and coverage state is not a compliance verdict.",
  },
};

vi.mock("../auth/AuthContext", () => ({ useAuth: () => ({ user: { id: "u", role: "USER" }, atLeast: () => false }) }));
vi.mock("../api/client", async (original) => ({ ...(await original<object>()), api: vi.fn(async () => run) }));

afterEach(cleanup);

describe("observed run coverage", () => {
  it("shows only targets whose scans produced useful observations", async () => {
    render(<I18nProvider initial="en"><MemoryRouter initialEntries={["/scans/coverage-run"]}><Routes>
      <Route path="/scans/:id" element={<RunDetail />} />
    </Routes></MemoryRouter></I18nProvider>);

    const header = await screen.findByRole("heading", { name: "Observed scan coverage" });
    const card = header.closest<HTMLElement>("div.card");
    expect(card).not.toBeNull();
    expect(within(card!).getByText("192.168.1.7")).toBeInTheDocument();
    expect(within(card!).getByText("192.168.1.8")).toBeInTheDocument();
    expect(within(card!).queryByText("192.168.1.41")).not.toBeInTheDocument();
    expect(within(card!).queryByText("192.168.1.0")).not.toBeInTheDocument();
    expect(within(card!).queryByText("silent.example.org")).not.toBeInTheDocument();
  });

  it("places Nmap service observations before SSH audit results", async () => {
    render(<I18nProvider initial="en"><MemoryRouter initialEntries={["/scans/coverage-run"]}><Routes>
      <Route path="/scans/:id" element={<RunDetail />} />
    </Routes></MemoryRouter></I18nProvider>);

    const nmap = await screen.findByRole("heading", { name: "Nmap port and service observations" });
    const ssh = screen.getByRole("heading", { name: "SSH audit" });
    expect(nmap.compareDocumentPosition(ssh) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
});
