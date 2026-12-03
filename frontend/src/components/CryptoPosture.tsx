import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { CryptoPostureObservation, CryptoPosturePage, CryptoProtocol } from "../api/types";
import { formatDate } from "../lib/utils";
import { useLoad } from "./common";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card } from "./ui/card";
import { Input, Select } from "./ui/input";
import { Table, Td, Th } from "./ui/table";
import { useI18n } from "../i18n";

const PAGE = 50;
const PROTOCOLS: CryptoProtocol[] = ["tls", "ssh", "ipsec"];

export function CryptoPosture() {
  const { t, locale } = useI18n();
  const [query, setQuery] = useState("");
  const [search, setSearch] = useState("");
  const [protocol, setProtocol] = useState("");
  const [resultFilter, setResultFilter] = useState("");
  const [offset, setOffset] = useState(0);
  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(query.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [query]);
  useEffect(() => { setOffset(0); }, [search, protocol, resultFilter]);
  const result = useLoad(() => api<CryptoPosturePage>("/crypto-posture", { params: {
    q: search, protocol, result: resultFilter, limit: String(PAGE), offset: String(offset),
  } }), [search, protocol, resultFilter, offset]);
  const data = result.data;
  const pages = Math.max(1, Math.ceil((data?.total ?? 0) / PAGE));
  const rows = data?.items.flatMap((run) => PROTOCOLS.filter((name) => !protocol || protocol === name).flatMap((name) => {
    const summary = run.protocols[name];
    if (!summary) return [];
    const observations: CryptoPostureObservation[] = summary.observations.length ? summary.observations : [{ target: "—", port: "—", status: summary.state }];
    return observations.map((observation, index) => ({ run, name, summary, observation, key: `${run.run_id}:${name}:${index}` }));
  })) ?? [];
  return <section aria-label={t("cryptoPosture.title" as never)}>
    <div className="mb-3 flex flex-wrap items-end gap-3">
      <label className="field"><span className="field-label">{t("cryptoPosture.search" as never)}</span><Input value={query} maxLength={200} onChange={(event) => setQuery(event.target.value)} /></label>
      <label className="field"><span className="field-label">{t("cryptoPosture.protocol" as never)}</span><Select value={protocol} onChange={(event) => setProtocol(event.target.value)}><option value="">{t("cryptoPosture.all" as never)}</option>{PROTOCOLS.map((item) => <option value={item} key={item}>{item.toUpperCase()}</option>)}</Select></label>
      <label className="field"><span className="field-label">{t("cryptoPosture.resultFilter" as never)}</span><Select value={resultFilter} onChange={(event) => setResultFilter(event.target.value)}>
        <option value="">{t("cryptoPosture.allResults" as never)}</option><option value="compliant">{t("cryptoPosture.compliant" as never)}</option>
        <option value="non_compliant">{t("cryptoPosture.nonCompliant" as never)}</option><option value="indeterminate">{t("cryptoPosture.indeterminate" as never)}</option>
      </Select></label>
      <span className="ml-auto text-sm" aria-live="polite">{t("cryptoPosture.runs", { total: data?.total ?? 0 })}</span>
    </div>
    {data?.observations_truncated && <p role="status" className="mb-3 text-sm text-warning">{t("cryptoPosture.truncated" as never)}</p>}
    {result.error && <p role="alert" className="mb-3 text-sm text-danger">{String(result.error)}</p>}
    {result.loading && <p role="status" className="mb-3 text-sm text-muted">{t("state.loading" as never)}</p>}
    <Card>{rows.length ? <Table><thead><tr>
      <Th>{t("cryptoPosture.run" as never)}</Th><Th>{t("cryptoPosture.protocol" as never)}</Th><Th>{t("cryptoPosture.target" as never)}</Th><Th>{t("cryptoPosture.state" as never)}</Th><Th>{t("cryptoPosture.result" as never)}</Th><Th>{t("cryptoPosture.configuration" as never)}</Th><Th>{t("cryptoPosture.time" as never)}</Th>
    </tr></thead><tbody>{rows.map(({ run, name, summary, observation, key }) => {
      const verdict = observation.crypto_grade || observation.grade || observation.compliance_status || observation.verdict || "—";
      return <tr key={key}>
        <Td><Link className="row-link" to={`/scans/${encodeURIComponent(run.run_id)}`}>{run.run_name || run.run_id}</Link><small className="block text-muted">{run.run_status}</small></Td>
        <Td><Badge tone="info">{name.toUpperCase()}</Badge><small className="block text-muted">{summary.truncated ? t("cryptoPosture.protocolTruncated" as never) : summary.enabled ? "" : t("cryptoPosture.notConfigured" as never)}</small></Td>
        <Td>{observation.target}{observation.port !== "—" && `:${observation.port}`}</Td>
        <Td><Badge tone={observation.status === "observed" ? "success" : "warning"}>{observation.status}</Badge></Td>
        <Td>{verdict}</Td>
        <Td><details><summary className="cursor-pointer text-sm">{t("cryptoPosture.showConfiguration" as never)}</summary>
          {observation.configuration_state === "observed" && observation.configuration && Object.keys(observation.configuration).length > 0
            ? <pre className="mt-2 max-h-64 max-w-md overflow-auto whitespace-pre-wrap break-words rounded bg-surface-2 p-2 text-xs">{JSON.stringify(observation.configuration, null, 2)}</pre>
            : <p className="mt-2 text-xs text-muted">{t("cryptoPosture.noConfiguration" as never)}</p>}
        </details></Td>
        <Td>{run.observed_at ? formatDate(run.observed_at, locale) : "—"}</Td>
      </tr>;
    })}</tbody></Table> : !result.loading && <p className="p-5 text-sm text-muted">{t("cryptoPosture.empty" as never)}</p>}</Card>
    <div className="mt-3 flex items-center justify-end gap-3 text-sm">
      <Button size="sm" variant="outline" disabled={!data || offset === 0 || result.loading} onClick={() => setOffset(Math.max(0, offset - PAGE))}>{t("target.page.previous")}</Button>
      <span>{t("target.page.position", { page: Math.floor(offset / PAGE) + 1, pages })}</span>
      <Button size="sm" variant="outline" disabled={!data || offset + PAGE >= data.total || result.loading} onClick={() => setOffset(offset + PAGE)}>{t("target.page.next")}</Button>
    </div>
    <p className="mt-3 text-xs text-muted">{t("cryptoPosture.note" as never)}</p>
    <p className="mt-1 text-xs text-muted">{t("cryptoPosture.configNotNegotiated" as never)}</p>
  </section>;
}
