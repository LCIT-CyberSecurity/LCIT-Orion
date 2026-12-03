import { Download } from "lucide-react";
import { useMemo } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, downloadUrl } from "../api/client";
import type { Run, RunPage } from "../api/types";
import { Empty, ErrorNote, PageHeader, StatusBadge, useLoad } from "../components/common";
import { RunSearchFilters } from "../components/RunSearchFilters";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { DataTable, type Column } from "../components/DataTable";
import { useI18n } from "../i18n";
import { formatDate } from "../lib/utils";
import { useAuth } from "../auth/AuthContext";

export default function Reports({ embedded = false }: { embedded?: boolean }) {
  const { t, locale } = useI18n();
  const { atLeast } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const canSeeDefinitions = atLeast("USER");
  const tag = searchParams.get("tag") ?? "";
  const si = searchParams.get("si") ?? "";
  const definition = searchParams.get("definition_id") ?? "";
  const status = searchParams.get("status") ?? "";
  const format = searchParams.get("format") ?? "";
  const runId = searchParams.get("run_id") ?? "";
  const from = searchParams.get("from") ?? "";
  const to = searchParams.get("to") ?? "";
  const mine = searchParams.get("mine") === "true";
  const requestedOffset = Number(searchParams.get("offset") ?? "0");
  const offset = Number.isFinite(requestedOffset) ? Math.min(1_000_000, Math.max(0, Math.floor(requestedOffset / 100) * 100)) : 0;
  const query = searchParams.get("q") ?? "";
  const { data, error } = useLoad(() => api<RunPage>("/scan-runs/search", { params: {
    q: query, status, date_from: from, date_to: to, definition_id: definition, tag, si, mine, run_id: runId, with_reports: true,
    limit: "100", offset: String(offset),
  } }), [query, status, from, to, definition, tag, si, mine, runId, offset]);
  const { data: definitions } = useLoad(() => canSeeDefinitions ? api<{ id: string; name: string }[]>("/scan-definitions") : Promise.resolve([]), [canSeeDefinitions]);
  const definitionNames = useMemo(() => new Map((definitions ?? []).map((d) => [d.id, d.name])), [definitions]);
  const rows = (data?.items ?? []).filter((r) => {
    if (!r.reports.length) return false;
    if (runId && r.id !== runId) return false;
    if (definition && r.definition_id !== definition) return false;
    if (status && r.status !== status) return false;
    if (format && !r.reports.some((report) => report.format === format)) return false;
    const date = r.finished_at?.slice(0, 10) ?? r.queued_at.slice(0, 10);
    return (!from || date >= from) && (!to || date <= to);
  });
  const columns: Column<Run>[] = [
    { key: "name", header: t("col.name"), values: (r) => [r.name], sort: (r) => r.name, render: (r) => <Link to={`/scans/${r.id}`} className="row-link">{r.name}</Link> },
    ...(canSeeDefinitions ? [{ key: "definition", header: t("scans.definitions"), values: (r: Run) => [definitionNames.get(r.definition_id ?? "") ?? ""], render: (r: Run) => r.definition_id && definitionNames.has(r.definition_id) ? <Link className="ref-link" to={`/scans?tab=scans&definition=${r.definition_id}`}>{definitionNames.get(r.definition_id)}</Link> : "—" } as Column<Run>] : []),
    { key: "date", header: t("col.date"), sort: (r) => r.finished_at ?? "", values: (r) => (r.finished_at ? [new Date(r.finished_at).toLocaleDateString(locale)] : []), render: (r) => formatDate(r.finished_at, locale) },
    { key: "status", header: t("col.status"), values: (r) => [r.status], render: (r) => <StatusBadge status={r.status} /> },
    { key: "nc", header: t("col.nonCompliant"), sort: (r) => r.summary?.non_compliant_endpoints ?? -1, values: (r) => [String(r.summary?.non_compliant_endpoints ?? "—")], render: (r) => r.summary?.non_compliant_endpoints ?? "—" },
    { key: "pol", header: t("pol.policies"), values: (r) => r.policy_versions.map((p) => `${p.name} v${p.version}`), render: (r) => <span className="text-xs">{r.policy_versions.map((p) => `${p.name} v${p.version}`).join(", ")}</span> },
    { key: "reports", header: t("nav.reports"), render: (r) => <div className="flex flex-wrap gap-1">{r.reports.filter((x) => format ? x.format === format : ["html", "md", "csv", "cbom", "findings_csv", "contextual_risk_csv", "mail_security_csv", "service_csv", "http_fingerprinting_csv"].includes(x.format)).map((x) => {
      const html = x.format === "html";
      const label = x.format === "service_csv" ? "SERVICES CSV" : x.format === "http_fingerprinting_csv" ? "HTTP FINGERPRINTING CSV" : x.format === "mail_security_csv" ? "MAIL CSV" : x.format === "findings_csv" ? "FINDINGS CSV" : x.format === "contextual_risk_csv" ? "CONTEXTUAL RISK CSV" : x.format.toUpperCase();
      return <Button key={x.format} size="sm" variant="outline" asChild><a href={downloadUrl(r.id, x.format, html)} target={html ? "_blank" : undefined} rel={html ? "noreferrer" : undefined}><Download />{label}</a></Button>;
    })}</div> },
  ];
  const pageCount = Math.max(1, Math.ceil((data?.total ?? 0) / 100));
  return (
    <>
      {!embedded && <PageHeader title={t("nav.reports")} />}
      <RunSearchFilters showFormat />
      <ErrorNote error={error} />
      <div className="mb-3 flex items-center justify-between text-sm" aria-live="polite">
        <span>{t("scans.search.count", { total: data?.total ?? 0 })}</span>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="outline" disabled={!data || offset === 0} onClick={() => setSearchParams((previous) => { const next = new URLSearchParams(previous); const value = Math.max(0, offset - 100); if (value) next.set("offset", String(value)); else next.delete("offset"); return next; })}>{t("target.page.previous")}</Button>
          <span>{t("scans.search.page", { page: Math.floor(offset / 100) + 1, pages: pageCount })}</span>
          <Button size="sm" variant="outline" disabled={!data || offset + 100 >= data.total || offset >= 1_000_000} onClick={() => setSearchParams((previous) => { const next = new URLSearchParams(previous); next.set("offset", String(offset + 100)); return next; })}>{t("target.page.next")}</Button>
        </div>
      </div>
      <Card>{rows.length ? <DataTable rows={rows} rowKey={(r) => r.id} columns={columns} /> : <Empty>{t("reports.none")}</Empty>}</Card>
    </>
  );
}
