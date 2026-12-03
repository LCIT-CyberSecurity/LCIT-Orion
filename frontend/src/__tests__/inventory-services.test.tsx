// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "../test-utils";
import { MemoryRouter } from "react-router-dom";
import { I18nProvider } from "../i18n";
import { InventoryServices } from "../components/InventoryServices";

const calls: { params?: Record<string, string | boolean | undefined> }[] = [];
vi.mock("../api/client", async (original) => ({
  ...(await original<typeof import("../api/client")>()),
  api: vi.fn(async (path: string, options: { params?: Record<string, string | boolean | undefined> } = {}) => {
    if (path === "/information-systems") return [{ id: "si-1", name: "Production", description: "", parent_id: null }];
    if (path === "/map/zones") return [{ id: "zone-1", name: "DMZ", kind: "dmz", parent_id: null }];
    calls.push(options);
    const offset = Number(options.params?.offset ?? 0);
    return {
      items: [{ asset_id: "target-1", asset_kind: "target", asset_name: "web.example.org", aliases: ["web.example.org"],
        run_id: offset ? null : "run-1", conflicts: offset ? {} : { version: [
          { value: "1.27", observations: [{ source: "scan A", method: "Nmap", run_id: null, observed_at: "2026-12-03T10:00:00Z", confidence: 0.8 }] },
          { value: "1.28", observations: [{ source: "scan B", method: "Nmap", run_id: null, observed_at: "2026-12-02T10:00:00Z", confidence: null }] },
        ] }, conflicts_truncated: false,
        protocol: offset ? "udp" : "tcp", port: offset ? 8443 : 443,
        value: offset ? { service: "unknown" } : { service: "https", product: "nginx", version: "1.27" },
        status: offset ? "filtered" : "observed", source: "scan", origin: "central", probe_ids: [], observed_at: "2026-12-03T10:00:00Z",
        confidence: 0.8, method: "Nmap", identity_ambiguous: false, coverage: offset ? "No response" : "" }],
      pagination: { total: 51, limit: 50, offset, catalog_truncated: true },
    };
  }),
}));

afterEach(() => { cleanup(); calls.length = 0; });

describe("observed service catalog", () => {
  it("shows source evidence, partial coverage and pages the existing observations", async () => {
    render(<MemoryRouter><I18nProvider initial="en"><InventoryServices /></I18nProvider></MemoryRouter>);
    await screen.findByText(/nginx/);
    expect(screen.getByText(/TCP\/443 · nginx 1\.27/)).toBeInTheDocument();
    expect(screen.getByText("80%")).toBeInTheDocument();
    expect(screen.getByText("Conflicting properties (1)")).toBeInTheDocument();
    expect(screen.getByText(/result set is partial/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "CSV" })).toHaveAttribute("href", "/api/inventory/services/export?q=&protocol=&os=&technology=&status=&si_id=&zone_id=&format=csv");
    expect(screen.getByRole("link", { name: "web.example.org" })).toHaveAttribute("href", "/targets?target=target-1");
    expect(screen.getByRole("link", { name: "Open scan" })).toHaveAttribute("href", "/scans/run-1");
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await screen.findByText(/UDP\/8443/);
    expect(screen.getByText(/No response/)).toBeInTheDocument();
    expect(calls.at(-1)?.params?.offset).toBe("50");
  });

  it("debounces literal service search and protocol filter", async () => {
    render(<MemoryRouter><I18nProvider initial="en"><InventoryServices /></I18nProvider></MemoryRouter>);
    await screen.findByText(/nginx/);
    fireEvent.change(screen.getByRole("textbox", { name: "Search asset or service" }), { target: { value: "https" } });
    fireEvent.change(screen.getByRole("combobox", { name: "Protocol" }), { target: { value: "tcp" } });
    await waitFor(() => expect(calls.at(-1)?.params?.q).toBe("https"), { timeout: 1500 });
    expect(calls.at(-1)?.params?.protocol).toBe("tcp");
  });

  it("combines the observed OS, technology, status and information-system filters", async () => {
    render(<MemoryRouter><I18nProvider initial="en"><InventoryServices /></I18nProvider></MemoryRouter>);
    await screen.findByText(/nginx/);
    fireEvent.change(screen.getByRole("textbox", { name: "OS" }), { target: { value: "Debian" } });
    fireEvent.change(screen.getByRole("textbox", { name: "Technology" }), { target: { value: "nginx" } });
    fireEvent.change(screen.getByRole("combobox", { name: "Observation status" }), { target: { value: "observed" } });
    fireEvent.change(screen.getByRole("combobox", { name: "Information system" }), { target: { value: "si-1" } });
    await waitFor(() => expect(calls.at(-1)?.params?.os).toBe("Debian"));
    expect(calls.at(-1)?.params?.technology).toBe("nginx");
    expect(calls.at(-1)?.params?.status).toBe("observed");
    expect(calls.at(-1)?.params?.si_id).toBe("si-1");
    fireEvent.change(screen.getByRole("combobox", { name: "Network zone" }), { target: { value: "zone-1" } });
    await waitFor(() => expect(calls.at(-1)?.params?.zone_id).toBe("zone-1"));
  });
});
