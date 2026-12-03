import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import type { Definition, SI, Tag } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { Button } from "./ui/button";
import { Input, Select } from "./ui/input";
import { useLoad } from "./common";
import { useI18n } from "../i18n";

const STATUSES = ["queued", "running", "completed", "partial", "failed", "cancelled", "expired"] as const;
const REPORT_FORMATS = ["html", "md", "csv", "cbom", "findings_csv", "contextual_risk_csv", "mail_security_csv", "service_csv",
  "http_fingerprinting_csv", "quic_csv", "ipsec_html", "ipsec_md", "ipsec_csv", "ssh_html", "ssh_md", "ssh_csv",
  "remote_exposure_html", "remote_exposure_md", "remote_exposure_csv", "metadata"];

export function RunSearchFilters({ showFormat = false }: { showFormat?: boolean }) {
  const { t } = useI18n();
  const { atLeast } = useAuth();
  const [params, setParams] = useSearchParams();
  const committedQuery = params.get("q") ?? "";
  const [query, setQuery] = useState(committedQuery);
  const { data: tags } = useLoad(() => api<Tag[]>("/tags"));
  const { data: systems } = useLoad(() => api<SI[]>("/information-systems"));
  const canSeeDefinitions = atLeast("USER");
  const { data: definitions } = useLoad(() => canSeeDefinitions ? api<Definition[]>("/scan-definitions") : Promise.resolve([]), [canSeeDefinitions]);
  const writeFilter = (key: string, value: string) => setParams((previous) => {
    const next = new URLSearchParams(previous);
    if (value) next.set(key, value); else next.delete(key);
    next.delete("offset");
    return next;
  });
  useEffect(() => { setQuery(committedQuery); }, [committedQuery]);
  useEffect(() => {
    if (query === committedQuery) return;
    const timer = window.setTimeout(() => writeFilter("q", query), 300);
    return () => window.clearTimeout(timer);
  }, [query, committedQuery]); // eslint-disable-line react-hooks/exhaustive-deps
  const active = ["q", "status", "from", "to", "definition_id", "tag", "si", "run_id", ...(showFormat ? ["format"] : [])]
    .some((key) => params.get(key)) || params.get("mine") === "true";
  function clear() {
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      for (const key of ["q", "status", "from", "to", "definition_id", "tag", "si", "mine", "run_id", "format", "offset"]) next.delete(key);
      return next;
    });
  }
  return (
    <div className="mb-3 flex flex-wrap items-center gap-3">
      <Input aria-label={t("scans.search")} placeholder={t("scans.search")} className="w-56" value={query} onChange={(event) => setQuery(event.target.value)} />
      <Select aria-label={t("col.status")} className="w-44" value={params.get("status") ?? ""} onChange={(event) => writeFilter("status", event.target.value)}>
        <option value="">{t("filter.allStatuses")}</option>{STATUSES.map((status) => <option key={status} value={status}>{t(`status.${status}` as never)}</option>)}
      </Select>
      <label className="flex items-center gap-2 text-sm">{t("filter.from")}<input aria-label={t("filter.from")} type="date" className="input w-auto" value={params.get("from") ?? ""} onChange={(event) => writeFilter("from", event.target.value)} /></label>
      <label className="flex items-center gap-2 text-sm">{t("filter.to")}<input aria-label={t("filter.to")} type="date" className="input w-auto" value={params.get("to") ?? ""} onChange={(event) => writeFilter("to", event.target.value)} /></label>
      {canSeeDefinitions && <Select aria-label={t("scans.definitions")} className="w-52" value={params.get("definition_id") ?? ""} onChange={(event) => writeFilter("definition_id", event.target.value)}>
        <option value="">{t("filter.allDefinitions")}</option>{definitions?.map((definition) => <option key={definition.id} value={definition.id}>{definition.name}</option>)}
      </Select>}
      <Select aria-label="SI" className="w-52" value={params.get("si") ?? ""} onChange={(event) => writeFilter("si", event.target.value)}>
        <option value="">{t("filter.allSi")}</option>{systems?.map((system) => <option key={system.id} value={system.id}>{system.parent_id ? "↳ " : ""}{system.name}</option>)}
      </Select>
      <Select aria-label="Tag" className="w-40" value={params.get("tag") ?? ""} onChange={(event) => writeFilter("tag", event.target.value)}>
        <option value="">{t("filter.allTags")}</option>{tags?.map((tag) => <option key={tag.id} value={tag.name}>{tag.name}</option>)}
      </Select>
      {atLeast("OPERATOR") && <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={params.get("mine") === "true"} onChange={(event) => writeFilter("mine", event.target.checked ? "true" : "false")} />{t("scans.onlyMine")}</label>}
      {showFormat && <Select aria-label={t("filter.format")} className="w-40" value={params.get("format") ?? ""} onChange={(event) => writeFilter("format", event.target.value)}>
        <option value="">{t("filter.allFormats")}</option>{REPORT_FORMATS.map((format) => <option key={format} value={format}>{format.toUpperCase()}</option>)}
      </Select>}
      {active && <Button size="sm" variant="outline" onClick={clear}>{t("target.page.clear")}</Button>}
    </div>
  );
}
