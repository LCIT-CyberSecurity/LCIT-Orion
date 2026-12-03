// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "../test-utils";
import { MemoryRouter } from "react-router-dom";
import { I18nProvider } from "../i18n";
import { CryptoPosture } from "../components/CryptoPosture";

const calls: { params?: Record<string, string | boolean | undefined> }[] = [];
vi.mock("../api/client", async (original) => ({
  ...(await original<typeof import("../api/client")>()),
  api: vi.fn(async (_path: string, options: { params?: Record<string, string | boolean | undefined> } = {}) => {
    calls.push(options);
    return { total: 1, limit: 50, offset: Number(options.params?.offset ?? 0), observations_truncated: false,
      items: [{ run_id: "run-1", run_name: "Weekly scan", run_status: "partial", observed_at: "2026-12-03T10:00:00Z",
        protocols: {
          tls: { enabled: true, state: "observed", count: 1, truncated: false, observations: [{ target: "web.example", port: "443", status: "observed", crypto_grade: "A", configuration_state: "observed",
            configuration: { supported_tls_versions: ["TLS1.3"], cipher_suites: ["TLS_AES_128_GCM_SHA256"], certificate_key: { signature_algorithm: "ecdsa-with-SHA256" } } }] },
          ssh: { enabled: true, state: "no_observation_recorded", count: 0, truncated: false, observations: [] },
          ipsec: { enabled: false, state: "not_tested", count: 0, truncated: false, observations: [] },
        } }],
    };
  }),
}));

afterEach(() => { cleanup(); calls.length = 0; });

describe("crypto posture", () => {
  it("keeps TLS, SSH and IPsec states separate and links to the source run", async () => {
    render(<MemoryRouter><I18nProvider initial="en"><CryptoPosture /></I18nProvider></MemoryRouter>);
    await screen.findByText("web.example:443");
    expect(screen.getByText("A")).toBeInTheDocument();
    expect(screen.getByText("no_observation_recorded")).toBeInTheDocument();
    expect(screen.getByText("not_tested")).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Weekly scan" })[0]).toHaveAttribute("href", "/scans/run-1");
    fireEvent.click(screen.getAllByText("Show recorded crypto configuration")[0]);
    expect(screen.getByText(/TLS_AES_128_GCM_SHA256/)).toBeInTheDocument();
    expect(screen.getByText(/not proof of negotiation/)).toBeInTheDocument();
  });

  it("passes a protocol filter without merging result semantics", async () => {
    render(<MemoryRouter><I18nProvider initial="en"><CryptoPosture /></I18nProvider></MemoryRouter>);
    await screen.findByText("web.example:443");
    fireEvent.change(screen.getByRole("combobox", { name: "Protocol" }), { target: { value: "ssh" } });
    await waitFor(() => expect(calls.at(-1)?.params?.protocol).toBe("ssh"));
  });

  it("filters by the protocol's own observed result", async () => {
    render(<MemoryRouter><I18nProvider initial="en"><CryptoPosture /></I18nProvider></MemoryRouter>);
    await screen.findByText("web.example:443");
    fireEvent.change(screen.getByRole("combobox", { name: "Observed result" }), { target: { value: "indeterminate" } });
    await waitFor(() => expect(calls.at(-1)?.params?.result).toBe("indeterminate"));
  });
});
