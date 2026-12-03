import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { CertificateInventoryPage } from "../api/types";
import { Empty, ErrorNote, PageHeader, useLoad } from "../components/common";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { Input, Select } from "../components/ui/input";
import { Table, Td, Th } from "../components/ui/table";
import { useI18n } from "../i18n";
import { formatDate } from "../lib/utils";

const PAGE_SIZE = 50;
type ExpiryFilter = "expired" | "7" | "30" | "90" | "";

export default function CertificateExpiry() {
  const { t, locale } = useI18n();
  const [query, setQuery] = useState("");
  const [validity, setValidity] = useState<ExpiryFilter>("30");
  const [offset, setOffset] = useState(0);
  const { data, error, loading } = useLoad(() => api<CertificateInventoryPage>("/certificate-inventory", { params: {
    q: query.trim(), validity, limit: String(PAGE_SIZE), offset: String(offset),
  } }), [query, validity, offset]);
  const pageCount = Math.max(1, Math.ceil((data?.total ?? 0) / PAGE_SIZE));

  return <>
    <PageHeader title={t("certificates.title" as never)} subtitle={t("certificates.subtitle" as never)} />
    <div className="mb-3 flex flex-wrap items-end gap-3">
      <label className="field"><span className="field-label">{t("certificates.search" as never)}</span><Input value={query} maxLength={200} onChange={(event) => { setQuery(event.target.value); setOffset(0); }} /></label>
      <label className="field"><span className="field-label">{t("certificates.expiry" as never)}</span><Select value={validity} onChange={(event) => { setValidity(event.target.value as ExpiryFilter); setOffset(0); }}>
        <option value="expired">{t("certificates.expired" as never)}</option><option value="7">{t("certificates.days", { days: 7 })}</option>
        <option value="30">{t("certificates.days", { days: 30 })}</option><option value="90">{t("certificates.days", { days: 90 })}</option>
        <option value="">{t("certificates.any" as never)}</option>
      </Select></label>
      <span className="ml-auto text-sm" aria-live="polite">{t("certificates.count", { total: data?.total ?? 0 })}</span>
    </div>
    <ErrorNote error={error} />
    {data?.source_truncated && <p role="status" className="mb-3 text-sm text-warning">{t("certificates.truncated" as never)}</p>}
    <Card>{data?.items.length ? <Table><thead><tr>
      <Th>{t("certificates.subject" as never)}</Th><Th>{t("certificates.issuer" as never)}</Th><Th>{t("certificates.fingerprint" as never)}</Th>
      <Th>{t("certificates.validUntil" as never)}</Th><Th>{t("certificates.remaining" as never)}</Th><Th>{t("certificates.sources" as never)}</Th>
      <Th>{t("certificates.pkiPath" as never)}</Th>
    </tr></thead><tbody>{data.items.map((certificate, index) => <tr key={`${certificate.fingerprint ?? "unknown"}:${index}`}>
      <Td>{certificate.subject || t("certificates.unknown" as never)}<small className="block text-muted">{certificate.trust_classification || t("certificates.notEvaluated" as never)}</small></Td>
      <Td>{certificate.issuer || "—"}</Td><Td className="font-mono text-xs">{certificate.fingerprint || t("certificates.unknownFingerprint" as never)}</Td>
      <Td>{certificate.valid_until ? formatDate(certificate.valid_until, locale) : "—"}</Td>
      <Td>{typeof certificate.remaining_days === "number" ? t("certificates.remainingDays", { days: certificate.remaining_days }) : t("certificates.unknown" as never)}</Td>
      <Td><ul className="space-y-1">{certificate.observations.slice(0, 5).map((source) => <li key={`${source.run_id}:${source.endpoint_id}`}>
        <Link className="row-link" to={`/scans/${encodeURIComponent(source.run_id)}`}>{source.hostname || source.ip_address || source.endpoint_id}</Link>
        <small className="block text-muted">{source.run_name} · {source.port} · {source.observed_at ? formatDate(source.observed_at, locale) : t("certificates.unknown" as never)}</small>
      </li>)}</ul>{certificate.observations.length > 5 && <small className="text-muted">{t("certificates.moreSources", { count: certificate.observations.length - 5 })}</small>}</Td>
      <Td><details><summary className="cursor-pointer text-sm">{t("certificates.showPkiEvidence" as never)}</summary>
        <div className="mt-2 space-y-1 text-xs">
          <div><strong>{t("certificates.leafSubject" as never)}:</strong> {certificate.subject || t("certificates.unknown" as never)}</div>
          <div><strong>{t("certificates.issuer" as never)}:</strong> {certificate.issuer || t("certificates.unknown" as never)}</div>
          <div><strong>{t("certificates.anchor" as never)}:</strong> {certificate.trust_anchor || t("certificates.unknown" as never)}</div>
          <div><strong>{t("certificates.chainStatus" as never)}:</strong> {certificate.chain_validation_status || certificate.trust_classification || t("certificates.notEvaluated" as never)}</div>
          <ul>{(certificate.trust_store_results ?? []).map((store, storeIndex) => <li key={`${store.store_name ?? "store"}:${storeIndex}`}>
            {store.store_name || t("certificates.unknown" as never)}: {store.status || t("certificates.notEvaluated" as never)}{store.trust_anchor_subject ? ` · ${t("certificates.anchor" as never)}: ${store.trust_anchor_subject}` : ""}
          </li>)}</ul>
          <p className="text-muted">{t("certificates.chainLimitation" as never)}</p>
        </div>
      </details></Td>
    </tr>)}</tbody></Table> : !loading && <Empty>{t("certificates.empty" as never)}</Empty>}</Card>
    {loading && <p className="mt-3 text-sm text-muted" role="status">{t("state.loading" as never)}</p>}
    <div className="mt-3 flex items-center justify-end gap-3 text-sm">
      <Button size="sm" variant="outline" disabled={!data || offset === 0 || loading} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>{t("target.page.previous")}</Button>
      <span>{t("scans.search.page", { page: Math.floor(offset / PAGE_SIZE) + 1, pages: pageCount })}</span>
      <Button size="sm" variant="outline" disabled={!data || offset + PAGE_SIZE >= data.total || loading} onClick={() => setOffset(offset + PAGE_SIZE)}>{t("target.page.next")}</Button>
    </div>
  </>;
}
