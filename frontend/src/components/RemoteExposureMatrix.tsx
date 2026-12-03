import type { RemoteProbeRunTask } from "../api/types";
import { Badge } from "./ui/badge";
import { Card, CardHeader, CardTitle } from "./ui/card";
import { DataTable } from "./DataTable";
import { useI18n } from "../i18n";
import { formatDate } from "../lib/utils";
import { buildRemoteExposureRows } from "../lib/remoteExposureMatrix";

export function RemoteExposureMatrix({ tasks }: { tasks: RemoteProbeRunTask[] }) {
  const { t, locale } = useI18n();
  const rows = buildRemoteExposureRows(tasks);
  if (!rows.length) return null;

  return (
    <Card id="run-exposure-matrix" className="mb-6">
      <CardHeader>
        <CardTitle>{t("probe.matrix.title" as never)}</CardTitle>
      </CardHeader>
      <p className="px-5 pb-3 text-xs text-muted">{t("probe.matrix.hint" as never)}</p>
      <DataTable
        rows={rows}
        rowKey={(row) => row.id}
        columns={[
          { key: "target", header: t("probe.matrix.target" as never), values: (row) => [row.target], render: (row) => row.target },
          { key: "service", header: t("probe.matrix.service" as never), values: (row) => [row.engine, row.protocol, String(row.port ?? "")], render: (row) => [row.engine, row.protocol !== row.engine.toLowerCase() ? row.protocol : "", row.port === null ? "" : String(row.port)].filter(Boolean).join(" · ") },
          { key: "point", header: t("probe.matrix.point" as never), values: (row) => [row.zone, row.probe], render: (row) => <span>{row.zone}<small className="block text-muted">{row.probe}</small></span> },
          { key: "state", header: t("probe.matrix.state" as never), values: (row) => [row.state], render: (row) => <Badge tone={row.state === "error" ? "danger" : row.state === "observed" || row.state === "response" ? "success" : "warning"}>{row.state}</Badge> },
          { key: "time", header: t("probe.matrix.observed" as never), values: (row) => [row.observedAt ?? ""], render: (row) => row.observedAt ? <span title={row.limitation}>{formatDate(row.observedAt, locale)}</span> : <span title={row.limitation}>{t("probe.matrix.noTimestamp" as never)}</span> },
        ]}
      />
    </Card>
  );
}
