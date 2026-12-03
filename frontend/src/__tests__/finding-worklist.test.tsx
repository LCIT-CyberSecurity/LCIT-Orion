// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "../test-utils";
import { MemoryRouter } from "react-router-dom";
import { I18nProvider } from "../i18n";
import FindingWorklist from "../pages/FindingWorklist";

const calls: { params?: Record<string, string | boolean | undefined> }[] = [];
vi.mock("../api/client", async (original) => ({
  ...(await original<typeof import("../api/client")>()),
  api: vi.fn(async (_path: string, options: { params?: Record<string, string | boolean | undefined> } = {}) => {
    calls.push(options);
    return { total: 1, limit: 50, offset: Number(options.params?.offset ?? 0), source_truncated: false, resolution_inferred: false,
      items: [{ finding_id: "TLS_WEAK_CIPHER", category: "TLS", endpoint_id: "host.example:443/tcp", title: "Weak cipher <script>", severity: "high",
        latest_status: "active", latest_seen_at: "2026-12-03T10:00:00Z", occurrence_count: 2, run_count: 2, sources_truncated: false,
        sources: [{ run_id: "run-1", run_name: "Weekly scan", run_status: "partial", finding_status: "active", observed_at: "2026-12-03T10:00:00Z",
          evidence: "Observed cipher", remediation: "Use an approved cipher" }] }],
    };
  }),
}));

afterEach(() => { cleanup(); calls.length = 0; });

it("keeps recorded status and evidence linked to the source run without treating missing data as fixed", async () => {
  render(<MemoryRouter><I18nProvider initial="en"><FindingWorklist /></I18nProvider></MemoryRouter>);
  expect(await screen.findByText("Weak cipher <script>")).toBeInTheDocument();
  expect(screen.getByText("2 runs / 2 occurrences")).toBeInTheDocument();
  expect(screen.getByText(/not treated as fixed/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Weekly scan" })).toHaveAttribute("href", "/scans/run-1");
  fireEvent.click(screen.getByText("Show recorded evidence and recommendation"));
  expect(screen.getByText("Observed cipher")).toBeInTheDocument();
  expect(screen.queryByRole("script")).not.toBeInTheDocument();
  fireEvent.change(screen.getByRole("textbox", { name: "Finding, category or endpoint" }), { target: { value: "host.example" } });
  fireEvent.change(screen.getByRole("combobox", { name: "Aggregate severity" }), { target: { value: "high" } });
  fireEvent.change(screen.getByRole("combobox", { name: "Recorded status" }), { target: { value: "active" } });
  await waitFor(() => expect(calls.at(-1)?.params).toMatchObject({ q: "host.example", severity: "high", status: "active" }));
});
