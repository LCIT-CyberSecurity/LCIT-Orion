import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { InventoryServicesPage } from "../api/types";
import { formatDate } from "../lib/utils";
import { useLoad } from "./common";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card } from "./ui/card";
import { Input, Select } from "./ui/input";
import { Table, Td, Th } from "./ui/table";
import { useI18n } from "../i18n";

const PAGE = 50;

export function InventoryServices() {
  const { t, locale } = useI18n();
  const [query, setQuery] = useState("");
  const [search, setSearch] = useState("");
  const [protocol, setProtocol] = useState("");
  const [port, setPort] = useState("");
  const [offset, setOffset] = useState(0);
  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(query.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [query]);
  useEffect(() => { setOffset(0); }, [search, protocol, port]);
  const result = useLoad(() => api<InventoryServicesPage>("/inventory/services", { params: {
    q: search, protocol, port: port || undefined, limit: String(PAGE), offset: String(offset),
  } }), [search, protocol, port, offset]);
  const data = result.data;
  const pages = Math.max(1, Math.ceil((data?.pagination.total ?? 0) / PAGE));
  return <section aria-label={t("inventory.services.title" as never)}>
    <div className="mb-3 flex flex-wrap items-end gap-3">
      <label className="field"><span className="field-label">{t("inventory.services.search" as never)}</span><Input value={query} maxLength={120} onChange={(event) => setQuery(event.target.value)} /></label>
      <label className="field"><span className="field-label">{t("inventory.services.protocol" as never)}</span><Select value={protocol} onChange={(event) => setProtocol(event.target.value)}><option value="">{t("inventory.services.all" as never)}</option><option value="tcp">TCP</option><option value="udp">UDP</option></Select></label>
      <label className="field"><span className="field-label">{t("inventory.services.port" as never)}</span><Input type="number" min="1" max="65535" value={port} onChange={(event) => setPort(event.target.value)} /></label>
      <span className="ml-auto text-sm" aria-live="polite">{t("inventory.services.count", { total: data?.pagination.total ?? 0 })}</span>
    </div>
    {data?.pagination.catalog_truncated && <p className="mb-3 text-sm text-warning" role="status">{t("inventory.services.truncated" as never)}</p>}
    {result.error && <p role="alert" className="mb-3 text-sm text-danger">{String(result.error)}</p>}
    {result.loading && <p role="status" className="mb-3 text-sm text-muted">{t("state.loading" as never)}</p>}
    <Card>{data?.items.length ? <Table><thead><tr>
      <Th>{t("inventory.services.asset" as never)}</Th><Th>{t("inventory.services.service" as never)}</Th><Th>{t("inventory.services.state" as never)}</Th><Th>{t("inventory.services.source" as never)}</Th><Th>{t("inventory.services.confidence" as never)}</Th><Th>{t("inventory.services.time" as never)}</Th>
    </tr></thead><tbody>{data.items.map((row, index) => <tr key={`${row.asset_id}:${row.protocol}:${row.port}:${row.observed_at}:${index}`}>
      <Td><strong>{row.asset_name}</strong><small className="block text-muted">{row.aliases.join(", ")}</small>{row.identity_ambiguous && <Badge tone="warning">{t("inventory.services.ambiguous" as never)}</Badge>}</Td>
      <Td><strong>{row.value.service || row.value.technology || t("inventory.services.unknown" as never)}</strong><small className="block text-muted">{row.protocol.toUpperCase()}/{row.port ?? "—"}{row.value.product ? ` · ${row.value.product}` : ""}{row.value.version ? ` ${row.value.version}` : ""}</small>
        {Object.keys(row.conflicts ?? {}).length > 0 && <details className="mt-1 text-xs"><summary className="cursor-pointer text-warning">{t("inventory.services.conflicts", { count: Object.keys(row.conflicts).length })}</summary><ul className="mt-1 list-disc pl-4">{Object.entries(row.conflicts).map(([property, values]) => <li key={property}><strong>{property}:</strong> {values.map((entry) => <span className="mr-2 inline-block" key={entry.value}>{entry.value} ({entry.observations.map((observation) => `${observation.source} · ${observation.method}${observation.observed_at ? ` · ${formatDate(observation.observed_at, locale)}` : ""}${observation.confidence == null ? "" : ` · ${Math.round(observation.confidence * 100)}%`}`).join("; ")})</span>)}</li>)}</ul>{row.conflicts_truncated && <small className="text-muted">{t("inventory.services.conflictsTruncated" as never)}</small>}</details>}
      </Td>
      <Td><Badge tone={row.status === "observed" ? "success" : "warning"}>{row.status}</Badge><small className="block text-muted">{row.coverage || row.method}</small></Td>
      <Td>{row.source}<small className="block text-muted">{row.origin}</small></Td>
      <Td>{row.confidence == null ? t("inventory.services.confidenceUnknown" as never) : `${Math.round(row.confidence * 100)}%`}</Td>
      <Td>{row.observed_at ? formatDate(row.observed_at, locale) : "—"}</Td>
    </tr>)}</tbody></Table> : <p className="p-5 text-sm text-muted">{t("inventory.services.empty" as never)}</p>}</Card>
    <div className="mt-3 flex items-center justify-end gap-3 text-sm">
      <Button size="sm" variant="outline" disabled={!data || offset === 0 || result.loading} onClick={() => setOffset(Math.max(0, offset - PAGE))}>{t("target.page.previous")}</Button>
      <span>{t("target.page.position", { page: Math.floor(offset / PAGE) + 1, pages })}</span>
      <Button size="sm" variant="outline" disabled={!data || offset + PAGE >= data.pagination.total || result.loading} onClick={() => setOffset(offset + PAGE)}>{t("target.page.next")}</Button>
    </div>
    <p className="mt-3 text-xs text-muted">{t("inventory.services.note" as never)}</p>
  </section>;
}
