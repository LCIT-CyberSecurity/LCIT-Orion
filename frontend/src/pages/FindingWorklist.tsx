import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { FindingWorklistPage } from "../api/types";
import { Empty, ErrorNote, PageHeader, useLoad } from "../components/common";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { Input, Select } from "../components/ui/input";
import { Table, Td, Th } from "../components/ui/table";
import { useI18n } from "../i18n";
import { formatDate } from "../lib/utils";

const PAGE_SIZE = 50;
const SEVERITIES = ["", "critical", "high", "medium", "low", "informational"] as const;
const STATUSES = ["", "active", "fixed", "unresolved", "not_retested"] as const;

export default function FindingWorklist() {
  const { t, locale } = useI18n();
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [offset, setOffset] = useState(0);
  const { data, error, loading } = useLoad(() => api<FindingWorklistPage>("/finding-worklist", { params: {
    q: query.trim(), severity, status, limit: String(PAGE_SIZE), offset: String(offset),
  } }), [query, severity, status, offset]);
  const pages = Math.max(1, Math.ceil((data?.total ?? 0) / PAGE_SIZE));

  return <>
    <PageHeader title={t("findings.title" as never)} subtitle={t("findings.subtitle" as never)} />
    <div className="mb-3 flex flex-wrap items-end gap-3">
      <label className="field"><span className="field-label">{t("findings.search" as never)}</span><Input value={query} maxLength={200} onChange={(event) => { setQuery(event.target.value); setOffset(0); }} /></label>
      <label className="field"><span className="field-label">{t("findings.severity" as never)}</span><Select value={severity} onChange={(event) => { setSeverity(event.target.value); setOffset(0); }}>
        {SEVERITIES.map((value) => <option key={value} value={value}>{t((value ? `findings.severity.${value}` : "findings.all") as never)}</option>)}
      </Select></label>
      <label className="field"><span className="field-label">{t("findings.observedStatus" as never)}</span><Select value={status} onChange={(event) => { setStatus(event.target.value); setOffset(0); }}>
        {STATUSES.map((value) => <option key={value} value={value}>{t((value ? `findings.status.${value}` : "findings.all") as never)}</option>)}
      </Select></label>
      <span className="ml-auto text-sm" aria-live="polite">{t("findings.count" as never, { total: data?.total ?? 0 })}</span>
    </div>
    <ErrorNote error={error} />
    {data?.source_truncated && <p role="status" className="mb-3 text-sm text-warning">{t("findings.truncated" as never)}</p>}
    <Card>{data?.items.length ? <Table><thead><tr>
      <Th>{t("findings.finding" as never)}</Th><Th>{t("findings.endpoint" as never)}</Th><Th>{t("findings.observedStatus" as never)}</Th>
      <Th>{t("findings.occurrences" as never)}</Th><Th>{t("findings.latest" as never)}</Th><Th>{t("findings.sources" as never)}</Th>
    </tr></thead><tbody>{data.items.map((item) => <tr key={`${item.finding_id}:${item.category}:${item.endpoint_id ?? "unscoped"}`}>
      <Td><strong>{item.title}</strong><small className="block text-muted">{item.finding_id} · {item.category} · {t(`findings.severity.${item.severity}` as never)}</small></Td>
      <Td>{item.endpoint_id || t("findings.endpointUnknown" as never)}</Td>
      <Td>{t(`findings.status.${item.latest_status}` as never)}</Td>
      <Td>{t("findings.countRunsOccurrences" as never, { runs: item.run_count, occurrences: item.occurrence_count })}</Td>
      <Td>{item.latest_seen_at ? formatDate(item.latest_seen_at, locale) : t("findings.unknown" as never)}</Td>
      <Td><ul className="space-y-2">{item.sources.map((source, index) => <li key={`${source.run_id}:${index}`}>
        <Link className="row-link" to={`/scans/${encodeURIComponent(source.run_id)}`}>{source.run_name}</Link>
        <small className="block text-muted">{t(`findings.status.${source.finding_status}` as never)} · {source.observed_at ? formatDate(source.observed_at, locale) : t("findings.unknown" as never)}</small>
        <details className="mt-1"><summary className="cursor-pointer text-xs">{t("findings.showEvidence" as never)}</summary>
          <div className="mt-1 max-w-prose whitespace-pre-wrap break-words text-xs"><strong>{t("findings.evidence" as never)}:</strong> {source.evidence || "—"}</div>
          <div className="mt-1 max-w-prose whitespace-pre-wrap break-words text-xs"><strong>{t("findings.remediation" as never)}:</strong> {source.remediation || "—"}</div>
        </details>
      </li>)}</ul>{item.sources_truncated && <small className="text-muted">{t("findings.sourcesTruncated" as never)}</small>}</Td>
    </tr>)}</tbody></Table> : !loading && <Empty>{t("findings.empty" as never)}</Empty>}</Card>
    <p className="mt-3 text-sm text-muted">{t("findings.noResolutionInference" as never)}</p>
    {loading && <p className="mt-3 text-sm text-muted" role="status">{t("state.loading" as never)}</p>}
    <div className="mt-3 flex items-center justify-end gap-3 text-sm">
      <Button size="sm" variant="outline" disabled={!data || offset === 0 || loading} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>{t("target.page.previous")}</Button>
      <span>{t("scans.search.page", { page: Math.floor(offset / PAGE_SIZE) + 1, pages })}</span>
      <Button size="sm" variant="outline" disabled={!data || offset + PAGE_SIZE >= data.total || loading} onClick={() => setOffset(offset + PAGE_SIZE)}>{t("target.page.next")}</Button>
    </div>
  </>;
}
