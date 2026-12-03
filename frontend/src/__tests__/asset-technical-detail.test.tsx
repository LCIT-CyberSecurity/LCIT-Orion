// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "../test-utils";
import { MemoryRouter } from "react-router-dom";
import { I18nProvider } from "../i18n";
import { AssetTechnicalDetail } from "../components/AssetTechnicalDetail";

vi.mock("../api/client", async (original) => ({
  ...(await original<typeof import("../api/client")>()),
  api: vi.fn(async () => ({ asset: {
    id: "asset-1", kind: "target", name: "web.example.org", aliases: ["web.example.org", "192.0.2.15"],
    properties: { target_kind: "fqdn", ports: "443" }, tags: ["production"], si_ids: ["si-1"],
    groups: [{ id: "g1", name: "Web" }], zones: [{ id: "z1", name: "DMZ" }],
    observations: [{ protocol: "tcp", port: 443, value: { service: "https", product: "nginx", version: "1.27" },
      status: "observed", source: "scan", origin: "central", probe_ids: [], observed_at: "2026-12-03T10:00:00Z",
      confidence: 0.8, method: "Nmap", identity_ambiguous: false, coverage: "" }],
  } })),
}));

afterEach(cleanup);

describe("technical asset detail", () => {
  it("shows sanitized asset facts and observation provenance without inferring absence", async () => {
    render(<MemoryRouter><I18nProvider initial="en"><AssetTechnicalDetail targetId="asset-1" onClose={() => undefined} /></I18nProvider></MemoryRouter>);
    expect(await screen.findByRole("heading", { name: "Technical asset details — web.example.org" })).toBeInTheDocument();
    expect(screen.getByText(/web\.example\.org, 192\.0\.2\.15/)).toBeInTheDocument();
    expect(screen.getByText("Web")).toBeInTheDocument();
    expect(screen.getByText("DMZ")).toBeInTheDocument();
    expect(screen.getByText(/nginx/)).toBeInTheDocument();
    expect(screen.getByText(/80%/)).toBeInTheDocument();
    expect(screen.getByText(/No observation does not prove absence/)).toBeInTheDocument();
  });
});
