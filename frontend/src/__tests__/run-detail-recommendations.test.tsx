// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, within } from "../test-utils";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { I18nProvider } from "../i18n";
import RunDetail from "../pages/RunDetail";
import type { HostDiscoveryObservation } from "../api/types";

const run = {
  id: "r1", name: "TLS audit", status: "completed", control_type: "tls", queued_at: "2026-11-24T10:00:00Z", duration_seconds: 5,
  initiated_by: "u", summary: null, reports: [], endpoints: [
    { endpoint_id: "good:443/tcp", hostname: "good", ip_address: "192.0.2.10", port: "443", grade: "A", crypto_grade: "A", pki_status: "TRUSTED_PUBLIC", compliance_status: "compliant", highest_severity: "", tls_versions: ["TLSv1.3"], certificate: { subject: "CN=good", valid_until: "2027-01-01", trust_classification: "PUBLIC_TRUSTED" }, errors: [], untested_checks: [] },
    { endpoint_id: "untrusted:443/tcp", hostname: "untrusted", ip_address: "192.0.2.11", port: "443", grade: "T", crypto_grade: "A+", pki_status: "UNTRUSTED", pki_issues: ["chain_untrusted"], compliance_status: "non_compliant", highest_severity: "high", tls_versions: ["TLSv1.3"], certificate: { subject: "CN=untrusted", valid_until: "2027-01-01", trust_classification: "UNTRUSTED" }, errors: [], untested_checks: [] },
  ], policy_versions: [], trust_stores: [], skipped_hosts: [],
  findings: [
    { finding_id: "TLS_WEAK_CIPHER", title: "Weak cipher accepted", severity: "high", status: "open", category: "TLS", evidence: "TLS 1.2 CBC suite negotiated", remediation: "Disable CBC cipher suites and allow only approved AEAD suites.", affected_endpoint_ids: [] },
    { finding_id: "TLS_UNKNOWN_REMEDIATION", title: "Unmapped observation", severity: "low", status: "open", category: "TLS", evidence: "No remediation supplied", remediation: "  ", affected_endpoint_ids: [] },
  ],
  host_discovery_observations: [] as HostDiscoveryObservation[],
};

vi.mock("../auth/AuthContext", () => ({ useAuth: () => ({ user: { id: "u", role: "USER" }, atLeast: (role: string) => role !== "OPERATOR" && role !== "ADMIN" }) }));
vi.mock("../api/client", async (original) => ({ ...(await original<object>()), api: vi.fn(async () => run) }));

afterEach(() => {
  cleanup();
  run.host_discovery_observations = [];
});

describe("scan findings recommendations", () => {
  it("separates the colored encryption grade from the T certificate indicator and keeps header controls", async () => {
    render(<I18nProvider initial="en"><MemoryRouter initialEntries={["/scans/r1"]}><Routes>
      <Route path="/scans/:id" element={<RunDetail />} />
    </Routes></MemoryRouter></I18nProvider>);

    const tables = await screen.findAllByRole("table");
    const endpoints = tables[0];
    expect(within(endpoints).getByRole("columnheader", { name: "Encryption grade" })).toBeInTheDocument();
    expect(within(endpoints).getByRole("columnheader", { name: "Certificate" })).toBeInTheDocument();
    expect(within(endpoints).getByText("A+", { selector: ".security-grade" })).toHaveClass("grade-a-plus");
    expect(within(endpoints).getByText("T", { selector: ".security-grade" })).toHaveClass("grade-t");
    expect(within(endpoints).getAllByRole("button", { name: "Filter" }).length).toBeGreaterThan(0);
    expect(within(endpoints).getByRole("button", { name: /Encryption grade/ })).toBeInTheDocument();
  });

  it("shows actionable remediation in its own column and labels missing recommendations", async () => {
    render(<I18nProvider initial="en"><MemoryRouter initialEntries={["/scans/r1"]}><Routes>
      <Route path="/scans/:id" element={<RunDetail />} />
    </Routes></MemoryRouter></I18nProvider>);

    const recommendationHeader = await screen.findByRole("columnheader", { name: "Recommendation" });
    const table = recommendationHeader.closest("table");
    expect(table).not.toBeNull();
    expect(within(table!).getByRole("columnheader", { name: "Recommendation" })).toBeInTheDocument();
    expect(within(table!).getByText("Disable CBC cipher suites and allow only approved AEAD suites.")).toBeInTheDocument();
    expect(within(table!).getByText("No recommendation documented")).toBeInTheDocument();
    expect(within(table!).getByText("TLS 1.2 CBC suite negotiated")).toBeInTheDocument();
  });

  it("searches only the current run's central result rows and keeps matching evidence intact", async () => {
    const api = (await import("../api/client")).api as ReturnType<typeof vi.fn>;
    render(<I18nProvider initial="en"><MemoryRouter initialEntries={["/scans/r1"]}><Routes>
      <Route path="/scans/:id" element={<RunDetail />} />
    </Routes></MemoryRouter></I18nProvider>);

    const search = await screen.findByRole("searchbox", { name: "Search this scan’s results" });
    const callsBeforeSearch = api.mock.calls.length;
    fireEvent.change(search, { target: { value: "cBc" } });

    expect(await screen.findByText("TLS 1.2 CBC suite negotiated")).toBeInTheDocument();
    expect(screen.getByText("Disable CBC cipher suites and allow only approved AEAD suites.")).toBeInTheDocument();
    expect(screen.queryByText("untrusted:443")).not.toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("1 of 4 result rows");
    expect(api).toHaveBeenCalledTimes(callsBeforeSearch);

    fireEvent.change(search, { target: { value: "no such result" } });
    expect(await screen.findByText("No result rows match this search.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear results search" }));
    expect(await screen.findAllByText("untrusted:443")).toHaveLength(2);
  });

  it("keeps remote host observations distinct and shows their probe and zone", async () => {
    run.host_discovery_observations = [
      { target: "node.example", address: "192.0.2.10", protocol: "icmpv4", method: "icmp_v4", status: "response", source: "remote probe", probe_id: "p1", probe_name: "Probe West", zone_name: "West", observed_at: "2026-12-02T00:00:00Z" },
      { target: "node.example", address: "192.0.2.10", protocol: "icmpv4", method: "icmp_v4", status: "no_response", source: "remote probe", probe_id: "p2", probe_name: "Probe East", zone_name: "East", observed_at: "2026-12-02T00:00:00Z" },
    ];
    render(<I18nProvider initial="en"><MemoryRouter initialEntries={["/scans/r1"]}><Routes>
      <Route path="/scans/:id" element={<RunDetail />} />
    </Routes></MemoryRouter></I18nProvider>);

    const header = await screen.findByRole("columnheader", { name: "Source" });
    const table = header.closest("table");
    expect(table).not.toBeNull();
    expect(within(table!).getAllByText("node.example")).toHaveLength(2);
    expect(within(table!).getByText("Probe West")).toBeInTheDocument();
    expect(within(table!).getByText("West")).toBeInTheDocument();
    expect(within(table!).getByText("Probe East")).toBeInTheDocument();
    expect(within(table!).getByText("East")).toBeInTheDocument();
  });
});
