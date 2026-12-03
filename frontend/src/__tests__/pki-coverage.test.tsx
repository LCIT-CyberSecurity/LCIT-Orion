// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { expect, it } from "vitest";
import { render, screen } from "../test-utils";
import { MemoryRouter } from "react-router-dom";
import { I18nProvider } from "../i18n";
import { PkiCoverage } from "../components/dashboard/PkiCoverage";
import type { Posture } from "../api/types";

const coverage: Posture["pki_coverage"] = {
  basis_run_count: 2, partial_basis_run_count: 1, endpoint_total: 6, certificate_observed: 5, certificate_not_observed: 1,
  trust: { public_trusted: 1, private_trusted: 1, untrusted: 1, not_tested: 1, error: 1, unclassified: 0 },
  freshness_window_days: 30, stale_basis_run_count: 1, latest_observed_at: "2026-12-03T10:00:00Z", oldest_observed_at: "2026-10-01T10:00:00Z",
  examples: [{ endpoint_id: "host.example:443/tcp", run_id: "run-1", run_status: "partial", observed_at: "2026-12-03T10:00:00Z", trust_state: "UNTRUSTED" }],
};

it("shows explicit denominators, stale/partial basis and links the recorded trust evidence", () => {
  render(<MemoryRouter><I18nProvider initial="en"><PkiCoverage data={coverage} /></I18nProvider></MemoryRouter>);
  expect(screen.getByText("5 / 6")).toBeInTheDocument();
  expect(screen.getByText("1 partial / 1 stale")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "host.example:443/tcp" })).toHaveAttribute("href", "/scans/run-1");
  expect(screen.getByRole("link", { name: "Open certificate inventory" })).toHaveAttribute("href", "/certificates");
});
