// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { render, screen, within } from "../test-utils";
import { describe, expect, it } from "vitest";
import type { RemoteProbeRunTask } from "../api/types";
import { I18nProvider } from "../i18n";
import { RemoteExposureMatrix } from "../components/RemoteExposureMatrix";

describe("remote exposure matrix view", () => {
  it("shows each probe and keeps an unknown observation inconclusive", async () => {
    const tasks: RemoteProbeRunTask[] = [
      {
        task_id: "task-1",
        probe_id: "probe-1",
        probe_name: "Probe west",
        zone_id: "zone-1",
        zone_name: "West",
        kind: "tls",
        status: "completed",
        error: "",
        targets: ["app.example"],
        ports: [443],
        observations: [],
      },
    ];
    render(
      <I18nProvider initial="en">
        <RemoteExposureMatrix tasks={tasks} />
      </I18nProvider>,
    );

    expect(await screen.findByText("Exposure observations by zone")).toBeInTheDocument();
    const header = screen.getByRole("columnheader", { name: "Measured state" });
    const table = header.closest("table");
    expect(table).not.toBeNull();
    expect(within(table!).getByText("unknown")).toBeInTheDocument();
    expect(within(table!).getByText("West")).toBeInTheDocument();
    expect(within(table!).getByText("Probe west")).toBeInTheDocument();
  });
});
