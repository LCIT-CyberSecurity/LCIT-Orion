// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen } from "../test-utils";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { I18nProvider } from "../i18n";
import RunDetail from "../pages/RunDetail";
import { api } from "../api/client";

const run = {
  id: "r1", name: "home scan", status: "completed", control_type: "tls", queued_at: "2026-11-19T17:46:00Z", duration_seconds: 42,
  initiated_by: "u", summary: null, reports: [], endpoints: [], findings: [], policy_versions: [], trust_stores: [], skipped_hosts: [],
};
vi.mock("../auth/AuthContext", () => ({ useAuth: () => ({ user: { id: "u", role: "USER" }, atLeast: (role: string) => role !== "OPERATOR" && role !== "ADMIN" }) }));
vi.mock("../api/client", async (original) => ({ ...(await original<object>()), api: vi.fn(async () => run) }));

function Where() {
  const location = useLocation();
  return <p data-testid="where">{location.pathname + location.search}</p>;
}

function openRun(entries: string[]) {
  return render(<I18nProvider initial="en"><MemoryRouter initialEntries={entries} initialIndex={entries.length - 1}><Routes>
    <Route path="/scans" element={<Where />} />
    <Route path="/scans/:id" element={<RunDetail />} />
  </Routes></MemoryRouter></I18nProvider>);
}

afterEach(cleanup);

describe("scan detail back button (LST-32)", () => {
  it("returns to the page the scan was opened from, with its tab and filters", async () => {
    openRun(["/scans?tab=reports&format=csv", "/scans/r1"]);
    fireEvent.click(await screen.findByRole("button", { name: "Back" }));
    expect(await screen.findByTestId("where")).toHaveTextContent("/scans?tab=reports&format=csv");
  });

  it("goes to the scan history when the scan was opened directly", async () => {
    openRun(["/scans/r1"]);
    fireEvent.click(await screen.findByRole("button", { name: "Back" }));
    expect(await screen.findByTestId("where")).toHaveTextContent("/scans?tab=history");
  });

  it("shows clear empty states when a multi-control scan has no IKE or SSH response", async () => {
    vi.mocked(api).mockResolvedValueOnce({
      ...run,
      control_type: "multi",
      ipsec_observations: [{ target: "192.0.2.10", port: 500, status: "timeout", ike_version: "", exchange: "", proposal: {}, verdict: "indeterminate", evidence: {} }],
      ssh_observations: [],
    } as never);
    openRun(["/scans/r1"]);

    expect(await screen.findByText(/No IKE response was received during discovery/i)).toBeInTheDocument();
    expect(screen.getByText(/1 silent or indeterminate probe results are retained/i)).toBeInTheDocument();
    expect(screen.getByText(/No SSH handshake observation was recorded/i)).toBeInTheDocument();
    expect(screen.queryByText("192.0.2.10")).not.toBeInTheDocument();
  });

  it("shows a real SSH response and hides silent or no-service probe rows", async () => {
    vi.mocked(api).mockResolvedValueOnce({
      ...run,
      control_type: "multi",
      config_snapshot: { enabled_controls: ["ssh"] },
      ssh_observations: [
        { target: "192.168.1.8", port: 22, status: "observed", verdict: "indeterminate", banner: "SSH-2.0-OpenSSH_test", algorithms: { protocol_versions: ["SSH-2.0"], key_exchange: ["curve25519-sha256"], encryption: ["chacha20-poly1305@openssh.com"], mac: ["hmac-sha2-256"], host_key: ["ssh-ed25519"] }, host_keys: ["ssh-ed25519"], fingerprints: {}, evidence: {} },
        { target: "192.0.2.10", port: 22, status: "timeout", verdict: "indeterminate", banner: "", algorithms: {}, host_keys: [], fingerprints: {}, evidence: { engine: "ssh-audit", timeout_seconds: 2 } },
        { target: "192.0.2.11", port: 22, status: "no_service", verdict: "indeterminate", banner: "", algorithms: {}, host_keys: [], fingerprints: {}, evidence: { engine: "ssh-audit" } },
      ],
    } as never);
    openRun(["/scans/r1"]);

    expect(await screen.findByText("192.168.1.8")).toBeInTheDocument();
    expect(screen.getByText("SSH-2.0-OpenSSH_test")).toBeInTheDocument();
    expect(screen.queryByText("192.0.2.10")).not.toBeInTheDocument();
    expect(screen.queryByText("192.0.2.11")).not.toBeInTheDocument();
  });

  it("opens endpoint TLS, PKI and observed port services from the endpoint link", async () => {
    vi.mocked(api).mockResolvedValueOnce({
      ...run,
      endpoints: [{
        endpoint_id: "192.168.1.8:443/tcp", hostname: "orion.test", ip_address: "192.168.1.8", port: "443",
        grade: "T", crypto_grade: "A", pki_status: "PRIVATE_TRUSTED", pki_issues: [],
        compliance_status: "compliant", highest_severity: "", tls_versions: ["TLS 1.3"],
        certificate: { subject: "CN=orion.test", trust_classification: "PRIVATE_TRUSTED" },
        errors: [], untested_checks: [], tls_checks: [],
      }],
      service_observations: [{ target: "192.168.1.8", address: "192.168.1.8", port: 22, transport: "tcp", port_state: "open", service: "ssh", product: "OpenSSH", version: "test", confidence: 1, status: "observed", source: "scan" }],
      udp_observations: [{ target: "192.168.1.8", address: "192.168.1.8", port: 53, transport: "udp", service: "domain", state: "open", response_kind: "response", method: "version", confidence: 1, status: "observed", source: "scan", probe_location: "sandbox", observed_at: "2026-12-04T10:00:00Z", scope: "target", zones: [], limitation: "" }],
      ssh_observations: [], ipsec_observations: [], quic_observations: [], findings: [],
    } as never);
    openRun(["/scans/r1"]);
    fireEvent.click(await screen.findByRole("button", { name: "orion.test:443" }));
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("TLS 1.3");
    expect(dialog).toHaveTextContent("CN=orion.test");
    expect(dialog).toHaveTextContent("PRIVATE_TRUSTED");
    expect(dialog).toHaveTextContent("OpenSSH");
    expect(dialog).toHaveTextContent("22");
    expect(dialog).toHaveTextContent("open");
    expect(dialog).toHaveTextContent("53");
  });

  it("offers direct links to each enabled control and the DNS discovery page", async () => {
    vi.mocked(api).mockResolvedValueOnce({
      ...run,
      control_type: "multi",
      config_snapshot: { enabled_controls: ["tls", "ipsec", "ssh"], mail_security: { enabled: true } },
      mail_security: { domains: ["example.test"], checks: [] },
      mail_security_results: [],
      ipsec_observations: [],
      ssh_observations: [],
    } as never);
    openRun(["/scans/r1"]);

    const tls = await screen.findByRole("link", { name: "TLS / PKI" });
    expect(tls).toHaveAttribute("href", "#run-tls");
    expect(screen.getByRole("link", { name: "SSH" })).toHaveAttribute("href", "#run-ssh");
    expect(screen.getByRole("link", { name: "IPsec / IKE" })).toHaveAttribute("href", "#run-ipsec");
    expect(screen.getByRole("link", { name: "Mail security" })).toHaveAttribute("href", "#run-mail");
    expect(screen.getByRole("link", { name: "DNS discovery" })).toHaveAttribute("href", "/targets?tab=dns");
    expect(screen.getByText("No mail security results were recorded for this scan.")).toBeInTheDocument();
  });
});
