import { describe, expect, it } from "vitest";
import type { RemoteProbeRunTask } from "../api/types";
import { buildRemoteExposureRows } from "../lib/remoteExposureMatrix";

const task = (
  overrides: Partial<RemoteProbeRunTask> = {},
): RemoteProbeRunTask => ({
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
  ...overrides,
});

describe("remote exposure matrix", () => {
  it("keeps observations from separate zones and probes distinct", () => {
    const rows = buildRemoteExposureRows([
      task({
        observations: [
          {
            received_at: "2026-12-02T10:00:00Z",
            payload: {
              result: {
                observations: [
                  {
                    target: "app.example",
                    port: 443,
                    status: "observed",
                    observed_at: "2026-12-02T09:59:00Z",
                  },
                ],
              },
            },
          },
        ],
      }),
      task({
        task_id: "task-2",
        probe_id: "probe-2",
        probe_name: "Probe east",
        zone_id: "zone-2",
        zone_name: "East",
        observations: [
          {
            received_at: "2026-12-02T10:01:00Z",
            payload: {
              result: {
                observations: [
                  {
                    target: "app.example",
                    port: 443,
                    status: "indeterminate",
                  },
                ],
              },
            },
          },
        ],
      }),
    ]);

    expect(rows).toHaveLength(2);
    expect(rows.map((row) => [row.zone, row.probe, row.state])).toEqual([
      ["East", "Probe east", "indeterminate"],
      ["West", "Probe west", "observed"],
    ]);
    expect(rows[0].observedAt).toBe("2026-12-02T10:01:00Z");
  });

  it("does not infer a closed service when a completed task has no observation", () => {
    const [row] = buildRemoteExposureRows([task()]);

    expect(row.state).toBe("unknown");
    expect(row.limitation).toContain("absence is not inferred");
  });

  it("keeps distinct protocol observations without transport ports", () => {
    const rows = buildRemoteExposureRows([
      task({
        kind: "host_discovery",
        ports: [],
        observations: [
          {
            received_at: "2026-12-02T10:00:00Z",
            payload: {
              result: {
                observations: [
                  { target: "app.example", protocol: "icmpv4", status: "response" },
                  { target: "app.example", protocol: "arp", status: "not_tested" },
                ],
              },
            },
          },
        ],
      }),
    ]);

    expect(rows.map((row) => [row.protocol, row.state])).toEqual([
      ["arp", "not_tested"],
      ["icmpv4", "response"],
    ]);
  });

  it("drops result rows that escape the requested target and port", () => {
    const rows = buildRemoteExposureRows([
      task({
        observations: [
          {
            received_at: "2026-12-02T10:00:00Z",
            payload: {
              result: {
                observations: [
                  { target: "outside.example", port: 443, status: "observed" },
                  { target: "app.example", port: 22, status: "observed" },
                ],
              },
            },
          },
        ],
      }),
    ]);

    expect(rows).toHaveLength(1);
    expect(rows[0].state).toBe("unknown");
  });
});
