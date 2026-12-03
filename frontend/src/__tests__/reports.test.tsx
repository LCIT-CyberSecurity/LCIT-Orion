// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "../test-utils";
import { MemoryRouter } from "react-router-dom";
import { I18nProvider } from "../i18n";
import type { Run } from "../api/types";
import Reports from "../pages/Reports";
vi.mock("../auth/AuthContext", () => ({ useAuth: () => ({ atLeast: () => true }) }));

const { apiMock } = vi.hoisted(() => ({ apiMock: vi.fn() }));
vi.mock("../api/client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../api/client")>()),
  api: apiMock,
}));

afterEach(() => { cleanup(); apiMock.mockReset(); });

const run: Run = {
  id: "run-1", name: "Home Scan", definition_id: "def-1", schedule_id: null, initiated_by: "admin",
  status: "completed", phase: "completed", queued_at: "2026-11-17T10:00:00Z", started_at: null,
  finished_at: "2026-11-17T10:01:00Z", duration_seconds: 60, cancel_requested: false, error: "",
  progress: null, summary: { non_compliant_endpoints: 0 }, policy_versions: [], reports: [
    { format: "html", size: 1000 }, { format: "csv", size: 200 }, { format: "findings_csv", size: 150 }, { format: "service_csv", size: 180 },
  ],
};

describe("Reports page", () => {
  it("opens HTML reports inline in a new tab while keeping other formats as downloads", async () => {
    apiMock.mockImplementation(async (path: string) => path === "/scan-runs/search" ? { items: [run], total: 1, limit: 100, offset: 0 } : []);
    render(<MemoryRouter><I18nProvider><Reports /></I18nProvider></MemoryRouter>);

    const html = await screen.findByRole("link", { name: "HTML" });
    expect(html).toHaveAttribute("href", "/api/scan-runs/run-1/reports/html?inline=true");
    expect(html).toHaveAttribute("target", "_blank");

    const csv = screen.getByRole("link", { name: "CSV" });
    expect(csv).toHaveAttribute("href", "/api/scan-runs/run-1/reports/csv");
    expect(csv).not.toHaveAttribute("target");
    expect(screen.getByRole("link", { name: "FINDINGS CSV" })).toHaveAttribute("href", "/api/scan-runs/run-1/reports/findings_csv");
    expect(screen.getByRole("link", { name: "SERVICES CSV" })).toHaveAttribute("href", "/api/scan-runs/run-1/reports/service_csv");
  });

  it("filters reports by format and preserves legacy single-report links", async () => {
    apiMock.mockImplementation(async (path: string) => path === "/scan-runs/search" ? { items: [run], total: 1, limit: 100, offset: 0 } : []);
    render(<MemoryRouter initialEntries={["/scans?tab=reports&run_id=run-1&format=html"]}><I18nProvider initial="en"><Reports embedded /></I18nProvider></MemoryRouter>);
    expect(await screen.findByRole("link", { name: "HTML" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "CSV" })).toBeNull();
  });

  it("sends shareable history filters to the paginated search endpoint", async () => {
    apiMock.mockImplementation(async (path: string) => path === "/scan-runs/search" ? { items: [run], total: 1, limit: 100, offset: 0 } : []);
    render(<MemoryRouter initialEntries={["/scans?tab=reports&q=Home&status=completed&from=2026-11-17&to=2026-11-17&definition_id=def-1&tag=prod&si=si-1&mine=true&run_id=run-1&offset=0"]}><I18nProvider initial="en"><Reports embedded /></I18nProvider></MemoryRouter>);
    await screen.findByRole("link", { name: "HTML" });
    expect(apiMock).toHaveBeenCalledWith("/scan-runs/search", { params: expect.objectContaining({
      q: "Home", status: "completed", date_from: "2026-11-17", date_to: "2026-11-17", definition_id: "def-1",
      tag: "prod", si: "si-1", mine: true, run_id: "run-1", with_reports: true, limit: "100", offset: "0",
    }) });
  });
});
