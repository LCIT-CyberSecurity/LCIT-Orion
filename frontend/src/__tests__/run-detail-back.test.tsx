// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, within } from "../test-utils";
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

  it("hides empty IKE and SSH sections and their navigation when probes are silent", async () => {
    vi.mocked(api).mockResolvedValueOnce({
      ...run,
      control_type: "multi",
      ipsec_observations: [
        { target: "192.0.2.10", port: 500, status: "timeout", ike_version: "", exchange: "", proposal: {}, verdict: "indeterminate", evidence: {} },
        { target: "192.0.2.12", port: 500, status: "error", ike_version: "", exchange: "", proposal: {}, verdict: "indeterminate", evidence: { error: "probe failure" } },
      ],
      ssh_observations: [{ target: "192.0.2.11", port: 22, status: "error", verdict: "indeterminate", banner: "", algorithms: {}, host_keys: [], fingerprints: {}, evidence: { error: "probe failure" } }],
    } as never);
    openRun(["/scans/r1"]);

    expect(await screen.findByText("home scan")).toBeInTheDocument();
    expect(screen.queryByText(/No IKE response was received during discovery/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/No SSH handshake observation was recorded/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "IPsec / IKE" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "SSH" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Endpoints" })).not.toBeInTheDocument();
    expect(screen.queryByText("192.0.2.10")).not.toBeInTheDocument();
    expect(screen.queryByText("192.0.2.11")).not.toBeInTheDocument();
    expect(screen.queryByText("192.0.2.12")).not.toBeInTheDocument();
  });

  it("hides planned coverage rows without any persisted observation", async () => {
    vi.mocked(api).mockResolvedValueOnce({
      ...run,
      ssh_observations: [{ target: "192.168.1.8", port: 22, status: "observed", verdict: "indeterminate", banner: "SSH-2.0-test", algorithms: {}, host_keys: [], fingerprints: {}, evidence: {} }],
      coverage_summary: {
        available: true, as_of: null, run_status: "completed", planned_controls: ["ipsec", "ssh"], disabled_controls: [], items_truncated: false, limitation: "",
        totals: { planned: 4, observed: 1, indeterminate: 0, not_observed: 0, pending: 3 },
        items: [
          { target: "192.168.1.99", control: "ipsec", state: "planned", observation_count: 0, reason: "The run has not persisted an observation for this target/control yet." },
          { target: "192.168.1.0", control: "ssh", state: "planned", observation_count: 0, reason: "The run has not persisted an observation for this target/control yet." },
          { target: "192.168.1.1", control: "ssh", state: "planned", observation_count: 0, reason: "The run has not persisted an observation for this target/control yet." },
          { target: "192.168.1.8", control: "ssh", state: "observed", observation_count: 1, reason: "Observed SSH handshake." },
        ],
      },
    } as never);
    openRun(["/scans/r1"]);

    const heading = await screen.findByRole("heading", { name: "Observed scan coverage" });
    const coverageCard = heading.closest(".card") as HTMLElement | null;
    expect(coverageCard).not.toBeNull();
    expect(within(coverageCard!).getByText("192.168.1.8")).toBeInTheDocument();
    expect(within(coverageCard!).queryByText("192.168.1.99")).not.toBeInTheDocument();
    expect(within(coverageCard!).queryByText("192.168.1.0")).not.toBeInTheDocument();
    expect(within(coverageCard!).queryByText("192.168.1.1")).not.toBeInTheDocument();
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
    expect(screen.getByRole("link", { name: "SSH" })).toHaveAttribute("href", "#run-ssh");
    expect(screen.queryByText("192.0.2.10")).not.toBeInTheDocument();
    expect(screen.queryByText("192.0.2.11")).not.toBeInTheDocument();
    expect(screen.getByText(/3 probe attempts: 1 observed, 1 timeouts, 1 no service response, 0 errors/i)).toBeInTheDocument();
  });

  it("shows an enabled SSH audit summary when every probe is inconclusive, without endpoint rows", async () => {
    vi.mocked(api).mockResolvedValueOnce({
      ...run,
      control_type: "multi",
      config_snapshot: { enabled_controls: ["tls", "ipsec", "ssh"] },
      ssh_observations: [
        { target: "192.0.2.10", port: 22, status: "timeout", verdict: "indeterminate", banner: "", algorithms: {}, host_keys: [], fingerprints: {}, evidence: {} },
        { target: "192.0.2.11", port: 22, status: "no_service", verdict: "indeterminate", banner: "", algorithms: {}, host_keys: [], fingerprints: {}, evidence: {} },
      ],
    } as never);
    openRun(["/scans/r1"]);

    expect(await screen.findByRole("heading", { name: "SSH audit" })).toBeInTheDocument();
    expect(screen.getByText(/2 probe attempts: 0 observed, 1 timeouts, 1 no service response, 0 errors/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "SSH" })).toHaveAttribute("href", "#run-ssh");
    expect(screen.getByText(/No SSH handshake observation was recorded/i)).toBeInTheDocument();
    expect(screen.queryByText("192.0.2.10")).not.toBeInTheDocument();
    expect(screen.queryByText("192.0.2.11")).not.toBeInTheDocument();
  });

  it("opens a full endpoint page with TLS, PKI and observed port services", async () => {
    vi.mocked(api).mockResolvedValueOnce({
      ...run,
      endpoints: [{
        endpoint_id: "192.168.1.8:443/tcp", hostname: "orion.test", ip_address: "192.168.1.8", port: "443",
        grade: "T", crypto_grade: "A", pki_status: "PRIVATE_TRUSTED", pki_issues: [],
        compliance_status: "compliant", highest_severity: "", tls_versions: ["TLS 1.3"],
        certificate: { subject: "CN=orion.test", trust_classification: "PRIVATE_TRUSTED" },
        errors: [], untested_checks: [], tls_checks: [],
      }],
      service_observations: [
        { target: "192.168.1.8", address: "192.168.1.8", port: 22, transport: "tcp", port_state: "open", service: "ssh", product: "OpenSSH", version: "test", confidence: 1, status: "observed", source: "scan" },
        { target: "192.168.1.8", address: "192.168.1.8", port: 8080, transport: "tcp", port_state: "open", service: "http-proxy", product: "Example", version: "1", confidence: 0.4, status: "indeterminate", source: "nmap" },
      ],
      udp_observations: [{ target: "192.168.1.8", address: "192.168.1.8", port: 53, transport: "udp", service: "domain", state: "open", response_kind: "response", method: "version", confidence: 1, status: "observed", source: "scan", probe_location: "sandbox", observed_at: "2026-12-04T10:00:00Z", scope: "target", zones: [], limitation: "" }],
      ssh_observations: [], ipsec_observations: [], quic_observations: [], findings: [],
    } as never);
    openRun(["/scans/r1"]);
    expect(await screen.findByRole("link", { name: "Endpoints" })).toHaveAttribute("href", "#run-tls");
    fireEvent.click(await screen.findByRole("button", { name: "By host" }));
    fireEvent.click(await screen.findByRole("button", { name: "Show the endpoints of this host" }));
    fireEvent.click(await screen.findByRole("button", { name: "orion.test:443" }));
    expect(await screen.findByRole("heading", { name: "orion.test:443" })).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(document.body).toHaveTextContent("TLS 1.3");
    expect(document.body).toHaveTextContent("CN=orion.test");
    expect(document.body).toHaveTextContent("PRIVATE_TRUSTED");
    expect(document.body).toHaveTextContent("OpenSSH");
    expect(document.body).toHaveTextContent("22");
    expect(document.body).toHaveTextContent("open");
    expect(document.body).toHaveTextContent("53");
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(await screen.findByText("home scan")).toBeInTheDocument();
  });

  it("lists observed SSH/service ports as access points even without TLS endpoints", async () => {
    vi.mocked(api).mockResolvedValueOnce({
      ...run,
      control_type: "multi",
      config_snapshot: { enabled_controls: ["ssh"] },
      service_observations: [
        { target: "192.168.1.8", address: "192.168.1.8", port: 22, transport: "tcp", port_state: "open", service: "ssh", product: "OpenSSH", version: "test", confidence: 1, status: "observed", source: "scan" },
        { target: "192.168.1.8", address: "192.168.1.8", port: 8080, transport: "tcp", port_state: "open", service: "http-proxy", product: "Example", version: "1", confidence: 0.4, status: "indeterminate", source: "nmap" },
      ],
      ssh_observations: [{ target: "192.168.1.8", port: 22, status: "observed", verdict: "indeterminate", banner: "SSH-2.0-OpenSSH_test", algorithms: {}, host_keys: [], fingerprints: {}, evidence: {} }],
    } as never);
    openRun(["/scans/r1"]);

    fireEvent.click(await screen.findByRole("button", { name: "192.168.1.8:22" }));
    expect(await screen.findByRole("heading", { name: "192.168.1.8:22" })).toBeInTheDocument();
    expect(document.body).toHaveTextContent("SSH-2.0-OpenSSH_test");
    expect(document.body).toHaveTextContent("OpenSSH");
    expect(document.body).toHaveTextContent("8080");
  });

  it("shows enabled SSH and mail sections even when there are no observations", async () => {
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

    expect(await screen.findByRole("link", { name: "Mail security" })).toHaveAttribute("href", "#run-mail");
    expect(screen.queryByRole("link", { name: "Endpoints" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "SSH" })).toHaveAttribute("href", "#run-ssh");
    expect(screen.queryByRole("link", { name: "IPsec / IKE" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "DNS discovery" })).toHaveAttribute("href", "/targets?tab=dns");
    expect(screen.getByText("No mail security results were recorded for this scan.")).toBeInTheDocument();
    expect(screen.getByText(/0 probe attempts: 0 observed, 0 timeouts, 0 no service response, 0 errors/i)).toBeInTheDocument();
  });
});
