import type { RemoteProbeRunTask } from "../api/types";

export interface RemoteExposureRow {
  id: string;
  target: string;
  engine: string;
  protocol: string;
  port: number | null;
  probe: string;
  zone: string;
  state: string;
  observedAt: string | null;
  limitation: string;
}

const record = (value: unknown): Record<string, unknown> | null =>
  value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;

function taskFallbackStatus(status: string): string {
  if (["failed", "interrupted"].includes(status)) return "error";
  if (["queued", "running", "cancelled"].includes(status)) return "not_tested";
  return "unknown";
}

/** Preserve every probe/zone observation without treating a silent task as a closed service. */
export function buildRemoteExposureRows(
  tasks: RemoteProbeRunTask[],
): RemoteExposureRow[] {
  const rows: RemoteExposureRow[] = [];

  for (const task of tasks) {
    const observations = task.observations.flatMap((event) => {
      const payload = record(event.payload);
      const result = record(payload?.result);
      return Array.isArray(result?.observations)
        ? result.observations.map((observation) => ({
            observation,
            receivedAt: event.received_at,
          }))
        : [];
    });
    const seen = new Set<string>();

    for (const value of observations) {
      const observation = record(value.observation);
      if (!observation) continue;
      const target = observation.target;
      const port = observation.port;
      if (
        typeof target !== "string" ||
        !task.targets.includes(target) ||
        (port !== undefined && port !== null &&
          (typeof port !== "number" || !Number.isInteger(port) || !task.ports.includes(port)))
      ) {
        continue;
      }
      const normalizedPort = typeof port === "number" ? port : null;
      const protocol =
        typeof observation.protocol === "string" ? observation.protocol : task.kind;
      const key = `${task.task_id}:${task.probe_id}:${target}:${protocol}:${normalizedPort ?? "-"}`;
      if (seen.has(key)) continue;
      seen.add(key);
      rows.push({
        id: key,
        target,
        engine: task.kind.toUpperCase(),
        protocol,
        port: normalizedPort,
        probe: task.probe_name,
        zone: task.zone_name,
        state: typeof observation.status === "string" ? observation.status : "unknown",
        observedAt:
          typeof observation.observed_at === "string"
            ? observation.observed_at
            : value.receivedAt,
        limitation:
          typeof observation.limitation === "string" ? observation.limitation : "",
      });
    }

    for (const target of task.targets) {
      const targetPrefix = `${task.task_id}:${task.probe_id}:${target}:`;
      if (!task.ports.length && [...seen].some((key) => key.startsWith(targetPrefix))) {
        continue;
      }
      const ports: Array<number | null> = task.ports.length ? task.ports : [null];
      for (const port of ports) {
        const protocol = task.kind;
        const key = `${task.task_id}:${task.probe_id}:${target}:${protocol}:${port ?? "-"}`;
        if (seen.has(key)) continue;
        seen.add(key);
        rows.push({
          id: key,
          target,
          engine: task.kind.toUpperCase(),
          protocol,
          port,
          probe: task.probe_name,
          zone: task.zone_name,
          state: taskFallbackStatus(task.status),
          observedAt: task.observations[0]?.received_at ?? null,
          limitation:
            task.error ||
            (task.status === "completed"
              ? "No per-target observation was recorded; service absence is not inferred."
              : "No observation was collected for this task."),
        });
      }
    }
  }

  return rows.sort((a, b) =>
    [a.target, a.engine, a.protocol, a.port ?? 0, a.zone, a.probe].join("\u0000").localeCompare(
      [b.target, b.engine, b.protocol, b.port ?? 0, b.zone, b.probe].join("\u0000"),
    ),
  );
}
