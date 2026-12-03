// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "../test-utils";
import { MemoryRouter } from "react-router-dom";
import { I18nProvider } from "../i18n";
import CertificateExpiry from "../pages/CertificateExpiry";

const calls: { params?: Record<string, string | boolean | undefined> }[] = [];
vi.mock("../api/client", async (original) => ({
  ...(await original<typeof import("../api/client")>()),
  api: vi.fn(async (_path: string, options: { params?: Record<string, string | boolean | undefined> } = {}) => {
    calls.push(options);
    return { total: 1, limit: 50, offset: Number(options.params?.offset ?? 0), source_truncated: false,
      items: [{ fingerprint: "AA:BB", subject: "CN=web.example", issuer: "CN=Test CA", valid_until: "2030-01-01T00:00:00Z",
        remaining_days: 20, trust_classification: "PUBLIC_TRUSTED", chain_validation_status: "validated", trust_anchor: "CN=Test Root",
        trust_store_results: [{ store_name: "private-lab", status: "trusted", trust_anchor_subject: "CN=Test Root" }],
        status: "Valid", latest_observed_at: "2026-12-03T10:00:00Z",
        observations: [{ run_id: "run-1", run_name: "Weekly scan", run_status: "completed", observed_at: "2026-12-03T10:00:00Z",
          endpoint_id: "web.example:443/tcp", hostname: "web.example", ip_address: "192.0.2.10", port: "443" }] }],
    };
  }),
}));

afterEach(() => { cleanup(); calls.length = 0; });

describe("certificate expiry queue", () => {
  it("loads the 30 day queue and links each observation to its source scan", async () => {
    render(<MemoryRouter><I18nProvider initial="en"><CertificateExpiry /></I18nProvider></MemoryRouter>);
    expect(await screen.findAllByText("CN=web.example")).toHaveLength(2);
    expect(screen.getByText("20 days")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "web.example" })).toHaveAttribute("href", "/scans/run-1");
    expect(calls[0]?.params?.validity).toBe("30");
    fireEvent.click(screen.getByText("Show PKI evidence"));
    expect(await screen.findAllByText("CN=Test Root", { exact: false })).toHaveLength(2);
    expect(screen.getByText(/Intermediates are shown only/)).toBeInTheDocument();
  });

  it("searches the observed subject and lets the user include all observed certificates", async () => {
    render(<MemoryRouter><I18nProvider initial="en"><CertificateExpiry /></I18nProvider></MemoryRouter>);
    await screen.findAllByText("CN=web.example");
    fireEvent.change(screen.getByRole("textbox", { name: "Subject, issuer or fingerprint" }), { target: { value: "web.example" } });
    fireEvent.change(screen.getByRole("combobox", { name: "Expiry window" }), { target: { value: "" } });
    await waitFor(() => expect(calls.at(-1)?.params).toMatchObject({ q: "web.example", validity: "" }));
  });
});
