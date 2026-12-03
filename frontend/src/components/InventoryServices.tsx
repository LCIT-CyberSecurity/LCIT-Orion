import { useEffect, useState } from "react";
import { Download } from "lucide-react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { InventoryServicesPage, MapZone, SI } from "../api/types";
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
  const [os, setOs] = useState("");
  const [technology, setTechnology] = useState("");
  const [status, setStatus] = useState("");
  const [siId, setSiId] = useState("");
  const [zoneId, setZoneId] = useState("");
  const [offset, setOffset] = useState(0);
  const systems = useLoad(() => api<SI[]>("/information-systems"), []);
  const zones = useLoad(() => api<MapZone[]>("/map/zones"), []);
  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(query.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [query]);
  useEffect(() => { setOffset(0); }, [search, protocol, port, os, technology, status, siId, zoneId]);
  const result = useLoad(() => api<InventoryServicesPage>("/inventory/services", { params: {
    q: search, protocol, port: port || undefined, os, technology, status, si_id: siId, zone_id: zoneId,
    limit: String(PAGE), offset: String(offset),
  } }), [search, protocol, port, os, technology, status, siId, zoneId, offset]);
  const data = result.data;
  const pages = Math.max(1, Math.ceil((data?.pagination.total ?? 0) / PAGE));
  const exportParams = new URLSearchParams({ q: search, protocol, ...(port ? { port } : {}), os, technology,
    status, si_id: siId, zone_id: zoneId });
  return <section aria-label={t("inventory.services.title" as never)}>
    <div className="mb-3 flex flex-wrap items-end gap-3">
      <label className="field"><span className="field-label">{t("inventory.services.search" as never)}</span><Input value={query} maxLength={120} onChange={(event) => setQuery(event.target.value)} /></label>
      <label className="field"><span className="field-label">{t("inventory.services.protocol" as never)}</span><Select value={protocol} onChange={(event) => setProtocol(event.target.value)}><option value="">{t("inventory.services.all" as never)}</option><option value="tcp">TCP</option><option value="udp">UDP</option></Select></label>
      <label className="field"><span className="field-label">{t("inventory.services.port" as never)}</span><Input type="number" min="1" max="65535" value={port} onChange={(event) => setPort(event.target.value)} /></label>
      <label className="field"><span className="field-label">{t("inventory.search.os" as never)}</span><Input maxLength={80} value={os} onChange={(event) => setOs(event.target.value)} /></label>
      <label className="field"><span className="field-label">{t("inventory.search.technology" as never)}</span><Input maxLength={80} value={technology} onChange={(event) => setTechnology(event.target.value)} /></label>
      <label className="field"><span className="field-label">{t("inventory.search.status" as never)}</span><Select value={status} onChange={(event) => setStatus(event.target.value)}><option value="">{t("inventory.services.all" as never)}</option><option value="observed">observed</option><option value="filtered">filtered</option><option value="unknown">unknown</option></Select></label>
      <label className="field"><span className="field-label">{t("inventory.search.system" as never)}</span><Select value={siId} onChange={(event) => setSiId(event.target.value)}><option value="">{t("inventory.services.all" as never)}</option>{systems.data?.map((system) => <option value={system.id} key={system.id}>{system.name}</option>)}</Select></label>
      <label className="field"><span className="field-label">{t("inventory.search.zone" as never)}</span><Select value={zoneId} onChange={(event) => setZoneId(event.target.value)}><option value="">{t("inventory.services.all" as never)}</option>{zones.data?.map((zone) => <option value={zone.id} key={zone.id}>{zone.name}</option>)}</Select></label>
      <span className="ml-auto text-sm" aria-live="polite">{t("inventory.services.count", { total: data?.pagination.total ?? 0 })}</span>
      <Button asChild size="sm" variant="outline"><a href={`/api/inventory/services/export?${exportParams}&format=csv`}><Download size={15} />CSV</a></Button>
      <Button asChild size="sm" variant="outline"><a href={`/api/inventory/services/export?${exportParams}&format=json`}><Download size={15} />JSON</a></Button>
    </div>
    {data?.pagination.catalog_truncated && <p className="mb-3 text-sm text-warning" role="status">{t("inventory.services.truncated" as never)}</p>}
    {result.error && <p role="alert" className="mb-3 text-sm text-danger">{String(result.error)}</p>}
    {result.loading && <p role="status" className="mb-3 text-sm text-muted">{t("state.loading" as never)}</p>}
    <Card>{data?.items.length ? <Table><thead><tr>
      <Th>{t("inventory.services.asset" as never)}</Th><Th>{t("inventory.services.service" as never)}</Th><Th>{t("inventory.services.state" as never)}</Th><Th>{t("inventory.services.source" as never)}</Th><Th>{t("inventory.services.confidence" as never)}</Th><Th>{t("inventory.services.time" as never)}</Th>
    </tr></thead><tbody>{data.items.map((row, index) => <tr key={`${row.asset_id}:${row.protocol}:${row.port}:${row.observed_at}:${index}`}>
      <Td>{row.asset_kind === "target" ? <Link className="row-link" to={`/targets?target=${encodeURIComponent(row.asset_id)}`} target="_blank" rel="noreferrer">{row.asset_name}</Link> : <strong>{row.asset_name}</strong>}<small className="block text-muted">{row.aliases.join(", ")}</small>{row.identity_ambiguous && <Badge tone="warning">{t("inventory.services.ambiguous" as never)}</Badge>}</Td>
      <Td><strong>{row.value.service || row.value.technology || t("inventory.services.unknown" as never)}</strong><small className="block text-muted">{row.protocol.toUpperCase()}/{row.port ?? "—"}{row.value.product ? ` · ${row.value.product}` : ""}{row.value.version ? ` ${row.value.version}` : ""}</small>
        {Object.keys(row.conflicts ?? {}).length > 0 && <details className="mt-1 text-xs"><summary className="cursor-pointer text-warning">{t("inventory.services.conflicts", { count: Object.keys(row.conflicts).length })}</summary><ul className="mt-1 list-disc pl-4">{Object.entries(row.conflicts).map(([property, values]) => <li key={property}><strong>{property}:</strong> {values.map((entry) => <span className="mr-2 inline-block" key={entry.value}>{entry.value} ({entry.observations.map((observation) => `${observation.source} · ${observation.method}${observation.observed_at ? ` · ${formatDate(observation.observed_at, locale)}` : ""}${observation.confidence == null ? "" : ` · ${Math.round(observation.confidence * 100)}%`}`).join("; ")})</span>)}</li>)}</ul>{row.conflicts_truncated && <small className="text-muted">{t("inventory.services.conflictsTruncated" as never)}</small>}</details>}
      </Td>
      <Td><Badge tone={row.status === "observed" ? "success" : "warning"}>{row.status}</Badge><small className="block text-muted">{row.coverage || row.method}</small></Td>
      <Td>{row.source}<small className="block text-muted">{row.origin}</small></Td>
      <Td>{row.confidence == null ? t("inventory.services.confidenceUnknown" as never) : `${Math.round(row.confidence * 100)}%`}</Td>
      <Td>{row.source}<small className="block text-muted">{row.origin}</small>{row.run_id && <Link className="ref-link" to={`/scans/${encodeURIComponent(row.run_id)}`} target="_blank" rel="noreferrer">{t("inventory.services.openRun" as never)}</Link>}</Td>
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
