import { ArrowLeft, Download, GitCompare, Search, Trash2, X, XCircle } from "lucide-react";
import { Fragment, useState } from "react";
import { useLocation, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, downloadUrl } from "../api/client";
import type { Comparison, Endpoint, Finding, FindingBrief, RemoteProbeRunTask, RunDetail as Detail, ServiceObservation, HttpObservation, UdpObservation, OsIdentificationObservation, QuicObservation, HostDiscoveryObservation, RunCoverageControl } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { ConfirmButton, Empty, ErrorNote, Loading, Metric, Note, PageHeader, SeverityBadge, StatusBadge, TagList, useLoad } from "../components/common";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "../components/ui/card";
import { DataTable, type Column } from "../components/DataTable";
import { GroupedEndpoints } from "../components/GroupedEndpoints";
import { GradeBadge } from "../components/GradeBadge";
import { IpsecObservations } from "../components/IpsecObservations";
import { PkiTrust } from "../components/PkiTrust";
import { RemoteExposureMatrix } from "../components/RemoteExposureMatrix";
import { ScanProgress } from "../components/ScanProgress";
import { useI18n } from "../i18n";
import type { TlsCheckResult } from "../lib/tlsChecks";
import { sshGrade } from "../lib/sshGrade";
import { formatDate, formatDuration } from "../lib/utils";

const SEVERITY_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const endpointLabel = (e: Endpoint) => `${e.hostname || e.ip_address}:${e.port}`;

function endpointColumns(t: (key: never) => string, onSelect: (endpoint: Endpoint) => void): Column<Endpoint>[] {
  const tr = t as unknown as (k: string) => string;
  return [
    { key: "endpoint", header: "Endpoint", values: (e) => [e.hostname || e.ip_address], sort: endpointLabel, render: (e) => <button type="button" className="row-link" onClick={() => onSelect(e)}>{endpointLabel(e)}</button> },
    { key: "tags", header: tr("col.tags"), values: (e) => e.tags ?? [], render: (e) => (e.tags?.length ? <TagList tags={e.tags} /> : "—") },
    { key: "crypto", header: tr("run.cryptoGrade"), values: (e) => [e.crypto_grade ?? "NOT_EVALUATED"], sort: (e) => gradeRank(e.crypto_grade), render: (e) => <GradeBadge grade={e.crypto_grade} title={tr("run.cryptoGrade")} /> },
    { key: "exposure", header: tr("exposure.state"), values: (e) => [e.exposure?.state ?? "unknown"], render: (e) => <span className="text-xs" title={[e.exposure?.source, e.exposure?.evidence_method, e.exposure?.justification].filter(Boolean).join(" · ")}>{tr(`exposure.${e.exposure?.state ?? "unknown"}`)}{e.exposure?.validated ? ` · ${tr("exposure.validated")}` : ""}</span> },
    { key: "status", header: tr("col.status"), values: (e) => [e.compliance_status], render: (e) => e.compliance_status },
    { key: "tls", header: "TLS", values: (e) => e.tls_versions, sort: (e) => e.tls_versions.join(", "), render: (e) => e.tls_versions.join(", ") },
    { key: "cert", header: tr("run.certificate"), values: (e) => [e.grade === "T" || e.grade === "M" ? e.grade : e.certificate.trust_classification ?? "NOT_TESTED", String(e.certificate.subject ?? "")], sort: (e) => String(e.certificate.valid_until ?? ""),
      render: (e) => <div className="space-y-1"><div className="flex items-center gap-2">{(e.grade === "T" || e.grade === "M") && <GradeBadge grade={e.grade} title={`${tr("run.pkiStatus")}: ${tr(`pki.${e.pki_status ?? "NOT_TESTED"}` as never)}${e.pki_issues?.length ? ` · ${e.pki_issues.join(", ")}` : ""}`} />}<span className="text-xs">{tr(`pki.${e.pki_status ?? e.certificate.trust_classification ?? "NOT_TESTED"}` as never)}</span></div><span className="text-xs">{String(e.certificate.subject ?? "—")}<br /><span className="text-muted">{String(e.certificate.valid_until ?? "")}</span></span></div> },
  ];
}

function endpointMatches(endpoint: Endpoint, target: string | null | undefined, address?: string | null) {
  const names = [endpoint.hostname, endpoint.ip_address].filter(Boolean).map((value) => value.toLocaleLowerCase());
  return [target, address].some((value) => !!value && names.includes(value.toLocaleLowerCase()));
}

function hasServiceObservation(observation: ServiceObservation) {
  return observation.status === "observed" || observation.status === "probable"
    || (!!observation.port_state && observation.port_state !== "not_tested")
    || !!observation.script_id || !!observation.output || Object.keys(observation.data ?? {}).length > 0;
}

function observedAccessPoints(run: Detail, tlsEndpoints: Endpoint[]): Endpoint[] {
  const points = [...tlsEndpoints];
  const add = (target: string | null | undefined, address: string | null | undefined, port: number | null | undefined) => {
    if ((!target && !address) || port == null) return;
    const host = address || target || "";
    if (points.some((point) => point.port === String(port) && endpointMatches(point, target, address))) return;
    points.push({
      endpoint_id: `${host}:${port}/observed`, hostname: target && target !== host ? target : "", ip_address: host,
      port: String(port), grade: "NOT_EVALUATED", crypto_grade: "NOT_EVALUATED", pki_status: "NOT_TESTED",
      compliance_status: "NOT_TESTED", highest_severity: "", tls_versions: [],
      certificate: { trust_classification: "NOT_TESTED" }, errors: [], untested_checks: [],
    });
  };
  for (const row of run.service_observations ?? []) if (hasServiceObservation(row)) add(row.target, row.address, row.port);
  for (const row of run.ssh_observations ?? []) if (row.status === "observed") add(row.target, null, row.port);
  for (const row of run.ipsec_observations ?? []) if (row.status === "observed") add(row.target, null, row.port);
  for (const row of run.udp_observations ?? []) if (row.status === "observed") add(row.target, row.address, row.port);
  for (const row of run.quic_observations ?? []) if (row.status === "observed") add(row.target, null, row.port);
  for (const row of run.http_observations ?? []) if (row.status === "observed") add(row.target, row.address, row.port);
  return points;
}

function hasSshObservation(observation: Detail["ssh_observations"][number]) {
  return observation.status === "observed";
}

function hasIpsecObservation(observation: Detail["ipsec_observations"][number]) {
  return observation.status === "observed";
}

function EndpointDetails({ run, endpoint, onClose }: { run: Detail; endpoint: Endpoint; onClose: () => void }) {
  const { t } = useI18n();
  const services = (run.service_observations ?? []).filter((row) => endpointMatches(endpoint, row.target, row.address) || (row.scope_targets ?? []).some((target) => endpointMatches(endpoint, target)));
  const udp = (run.udp_observations ?? []).filter((row) => endpointMatches(endpoint, row.target, row.address));
  const http = (run.http_observations ?? []).filter((row) => endpointMatches(endpoint, row.target, row.address));
  const os = (run.os_identification_observations ?? []).filter((row) => endpointMatches(endpoint, row.target, row.address));
  const ssh = (run.ssh_observations ?? []).filter((row) => endpointMatches(endpoint, row.target) && hasSshObservation(row));
  const ipsec = (run.ipsec_observations ?? []).filter((row) => endpointMatches(endpoint, row.target) && hasIpsecObservation(row));
  const quic = (run.quic_observations ?? []).filter((row) => endpointMatches(endpoint, row.target));
  const findings = run.findings.filter((finding) => finding.affected_endpoint_ids.includes(endpoint.endpoint_id));
  return <main className="space-y-5">
    <PageHeader title={endpointLabel(endpoint)} subtitle={endpoint.hostname && endpoint.ip_address ? endpoint.ip_address : undefined} actions={<Button variant="outline" onClick={onClose}><ArrowLeft />{t("action.back")}</Button>} />
    <div className="space-y-5">
      <section><h3 className="mb-2 text-sm font-semibold">TLS / {t("run.certificate")}</h3>
        <dl className="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-2">
          <dt className="text-muted">{t("run.cryptoGrade")}</dt><dd><GradeBadge grade={endpoint.crypto_grade} title={t("run.cryptoGrade")} />{endpoint.grade === "T" || endpoint.grade === "M" ? ` · ${endpoint.grade}` : ""}</dd>
          <dt className="text-muted">{t("col.status")}</dt><dd>{endpoint.compliance_status || "—"}</dd>
          <dt className="text-muted">TLS</dt><dd>{endpoint.tls_versions.join(", ") || "—"}</dd>
          {Object.entries(endpoint.certificate).map(([key, value]) => <Fragment key={key}><dt className="break-words text-muted">{key.replaceAll("_", " ")}</dt><dd className="break-words">{Array.isArray(value) ? value.map((item) => typeof item === "object" ? JSON.stringify(item) : String(item)).join(", ") : value && typeof value === "object" ? JSON.stringify(value) : String(value ?? "—")}</dd></Fragment>)}
          {!!endpoint.pki_status && <><dt className="text-muted">{t("run.pkiStatus")}</dt><dd>{t(`pki.${endpoint.pki_status}` as never)}</dd></>}
          {!!endpoint.pki_issues?.length && <><dt className="text-muted">{t("run.pkiStatus")}</dt><dd>{endpoint.pki_issues.join(" · ")}</dd></>}
        </dl>
        {!!endpoint.tls_checks?.length && <div className="mt-3"><h4 className="mb-2 text-xs font-semibold">{t("run.tlsChecks")}</h4><DataTable rows={endpoint.tls_checks} rowKey={(check) => check.check_id} columns={[
          { key: "check", header: t("run.tlsCheck"), values: (check) => [check.check_id], render: (check) => t(`tls.check.${check.check_id}` as never) },
          { key: "status", header: t("col.status"), values: (check) => [check.status], render: (check) => <Badge tone={TLS_STATUS_TONE[check.status] ?? "neutral"}>{check.status}</Badge> },
          { key: "message", header: t("run.tlsResult"), values: (check) => [check.message], render: (check) => <span className="text-xs">{check.message || "—"}</span> },
        ]} /></div>}
      </section>
      {run.control_type !== "ipsec" && endpoint.crypto_grade !== "NOT_EVALUATED" && <PkiTrust endpoints={[endpoint]} stores={run.trust_stores ?? []} />}
      {findings.length > 0 && <section><h3 className="mb-2 text-sm font-semibold">{t("run.findings")}</h3><ul className="space-y-2 text-sm">{findings.map((finding) => <li key={finding.finding_id}><strong>{finding.severity} · {finding.title}</strong><p className="text-xs text-muted">{finding.evidence}</p></li>)}</ul></section>}
      {services.length > 0 && <section><h3 className="mb-2 text-sm font-semibold">Ports / services</h3>
        <DataTable rows={services} rowKey={(row) => `${row.target}:${row.port ?? "none"}`} columns={[
          { key: "port", header: "TCP port / state", values: (row) => [String(row.port ?? ""), row.port_state ?? ""], render: (row) => <>{row.port ?? "—"} · {row.port_state ?? row.status}</> },
          { key: "service", header: t("service.name" as never), values: (row) => [row.service, row.product, row.version, row.script_id ?? ""], render: (row) => <span>{[row.service, row.product, row.version].filter(Boolean).join(" · ") || "—"}{row.script_id && <small className="block text-muted">{row.script_id}</small>}{row.output && <small className="block whitespace-pre-wrap text-muted">{row.output}</small>}</span> },
          { key: "status", header: t("col.status"), values: (row) => [row.status], render: (row) => row.status },
          { key: "confidence", header: t("service.confidence" as never), values: (row) => [String(row.confidence)], render: (row) => `${Math.round(row.confidence * 100)}%` },
        ]} />
      </section>}
      {udp.length > 0 && <section><h3 className="mb-2 text-sm font-semibold">UDP ports</h3><DataTable rows={udp} rowKey={(row) => `${row.target}:${row.port ?? "none"}`} columns={[
        { key: "port", header: "UDP port", values: (row) => [String(row.port ?? "")], render: (row) => row.port ?? "—" },
        { key: "service", header: t("service.name" as never), values: (row) => [row.service ?? ""], render: (row) => row.service ?? "—" },
        { key: "state", header: t("col.status"), values: (row) => [row.state, row.status], render: (row) => `${row.state} · ${row.status}` },
        { key: "method", header: "Method", values: (row) => [row.method], render: (row) => row.method },
      ]} /></section>}
      {http.length > 0 && <section><h3 className="mb-2 text-sm font-semibold">HTTP observations</h3><div className="space-y-2 text-xs">{http.map((row) => <p key={`${row.target}:${row.port}:${row.scheme}`}>{row.scheme ?? "HTTP"} {row.port ?? "—"} · {row.status} · {row.status_code ?? "—"} · {row.technology_hints.map((hint) => hint.name).join(", ") || "—"}</p>)}</div></section>}
      {os.length > 0 && <section><h3 className="mb-2 text-sm font-semibold">OS identification</h3><div className="space-y-2 text-xs">{os.map((row) => <p key={`${row.target}:${row.technique}`}>{[row.family, row.product, row.version].filter(Boolean).join(" ") || "—"} · {row.status} · {row.technique ?? "—"}</p>)}</div></section>}
      {ssh.length > 0 && <section><h3 className="mb-2 text-sm font-semibold">SSH</h3><div className="space-y-2 text-xs">{ssh.map((row) => <p key={`${row.target}:${row.port}`}>TCP {row.port} · {row.status} · {row.banner || (typeof row.evidence?.error === "string" ? row.evidence.error : "—")}<br />{Object.entries(row.algorithms).flatMap(([kind, values]) => values.map((value) => `${kind}: ${value}`)).join(" · ") || "—"}<br />{Object.entries(row.fingerprints).map(([key, value]) => `${key}: ${String(value)}`).join(" · ") || "—"}</p>)}</div></section>}
      {ipsec.length > 0 && <section><h3 className="mb-2 text-sm font-semibold">IPsec / IKE</h3><div className="space-y-2 text-xs">{ipsec.map((row) => <p key={`${row.target}:${row.port}:${row.ike_version}`}>UDP {row.port} · {row.status} · {row.ike_version || "—"} · {row.verdict} · {Object.entries(row.proposal).map(([key, value]) => `${key}: ${value}`).join(" · ") || "—"}</p>)}</div></section>}
      {quic.length > 0 && <section><h3 className="mb-2 text-sm font-semibold">QUIC</h3><div className="space-y-2 text-xs">{quic.map((row) => <p key={`${row.target}:${row.port}`}>UDP {row.port ?? "—"} · {row.status} · {row.quic_version ?? "—"} · {row.tls_version ?? "—"}</p>)}</div></section>}
    </div>
  </main>;
}

const GRADE_ORDER = ["A+", "A", "B", "C", "D", "E", "F"];
const gradeRank = (grade?: string) => { const index = GRADE_ORDER.indexOf(grade ?? ""); return index < 0 ? GRADE_ORDER.length : index; };
const sshGradeRank = (grade: string | null) => { const index = ["A", "B", "C", "D", "F"].indexOf(grade ?? ""); return index < 0 ? 5 : index; };

type TlsCheckRow = { endpoint: string; check: TlsCheckResult };
const TLS_STATUS_TONE: Record<string, "success" | "danger" | "warning" | "neutral"> = { PASS: "success", FAIL: "danger", ERROR: "danger", INCONCLUSIVE: "warning", NOT_TESTED: "warning", NOT_APPLICABLE: "neutral" };

function tlsCheckColumns(t: (key: never) => string): Column<TlsCheckRow>[] {
  const tr = t as unknown as (k: string) => string;
  return [
    { key: "endpoint", header: "Endpoint", values: (r) => [r.endpoint], sort: (r) => r.endpoint, render: (r) => r.endpoint },
    { key: "check", header: tr("run.tlsCheck"), values: (r) => [tr(`tls.check.${r.check.check_id}`)], sort: (r) => r.check.check_id, render: (r) => tr(`tls.check.${r.check.check_id}`) },
    { key: "status", header: tr("col.status"), values: (r) => [r.check.status], sort: (r) => r.check.status, render: (r) => <Badge tone={TLS_STATUS_TONE[r.check.status] ?? "neutral"}>{r.check.status}</Badge> },
    { key: "result", header: tr("run.tlsResult"), values: (r) => [r.check.message], render: (r) => <span className="text-xs">{r.check.message}</span> },
  ];
}

function findingColumns(t: (key: never) => string, endpoints: Endpoint[]): Column<Finding>[] {
  const tr = t as unknown as (k: string) => string;
  const byId = new Map(endpoints.map((e) => [e.endpoint_id, e]));
  return [
    { key: "severity", header: tr("run.severity"), values: (f) => [f.severity], sort: (f) => SEVERITY_RANK[f.severity.toLowerCase()] ?? 0, render: (f) => <SeverityBadge severity={f.severity} /> },
    { key: "finding", header: tr("run.finding"), sort: (f) => f.title, values: (f) => [f.title],
      render: (f) => <><div className="font-medium">{f.title}</div><div className="text-xs text-muted">{f.evidence}</div><ul className="mt-2 space-y-1 text-xs">{f.affected_endpoint_ids.map((id) => { const risk = f.contextual_risk_by_endpoint?.[id]; const endpoint = byId.get(id); return <li key={id} title={[risk?.reason, risk?.source, risk?.evidence_method, risk?.justification].filter(Boolean).join(" · ")}>{endpoint ? endpointLabel(endpoint) : id} · {tr("exposure.contextualRisk")}: {risk?.contextual_severity ?? tr("exposure.notEvaluated")}</li>; })}</ul></> },
    { key: "recommendation", header: tr("run.recommendation"), values: (f) => [f.remediation?.trim() || tr("run.noRecommendation")], sort: (f) => f.remediation?.trim() || tr("run.noRecommendation"),
      render: (f) => <span className="break-words text-sm">{f.remediation?.trim() || tr("run.noRecommendation")}</span> },
    { key: "category", header: "Category", values: (f) => [f.category], render: (f) => f.category || "—" },
    { key: "affected", header: tr("run.affected"), values: (f) => f.affected_endpoint_ids.map((id) => { const e = byId.get(id); return e ? endpointLabel(e) : id; }), sort: (f) => f.affected_endpoint_ids.map((id) => { const e = byId.get(id); return e ? endpointLabel(e) : id; }).join(", "), render: (f) => (
      <span className="text-xs">
        {f.affected_endpoint_ids.map((id, i) => {
          const e = byId.get(id);
          // the name when known, the id otherwise; the tooltip gives both the FQDN and the IP
          return <span key={id}>{i > 0 && ", "}<span title={e ? `${e.hostname && e.hostname !== e.ip_address ? `${e.hostname}\n` : ""}${e.ip_address}:${e.port}` : id}>{e ? endpointLabel(e) : id}</span></span>;
        })}
      </span>
    ) },
  ];
}

function FindingList({ title, items, tone }: { title: string; items: FindingBrief[]; tone: "danger" | "success" | "warning" | "neutral" }) {
  return (
    <Card><CardHeader><CardTitle>{title} <Badge tone={tone}>{items.length}</Badge></CardTitle></CardHeader>
      {items.length ? <ul className="divide-y divide-hairline">{items.map((f) => <li key={f.finding_id} className="flex items-center justify-between gap-3 px-5 py-2.5 text-sm"><span>{f.title}<span className="block text-xs text-muted">{f.affected.join(", ")}</span></span><SeverityBadge severity={f.severity} /></li>)}</ul> : <p className="px-5 py-4 text-sm text-muted">—</p>}
    </Card>
  );
}

function ComparisonView({ runId, withRun }: { runId: string; withRun?: string }) {
  const { t } = useI18n();
  const { data, error } = useLoad(() => api<Comparison>(`/scan-runs/${runId}/compare`, { params: withRun ? { with_run: withRun } : undefined }), [runId, withRun]);
  if (error) return <ErrorNote error={error} />;
  if (!data) return null;
  return (
    <div className="space-y-4">
      {data.warnings.length > 0 && <Note tone="warning">{data.warnings.map((w) => t(`cmp.warn.${w}` as never)).join(" · ")}</Note>}
      <div className="grid gap-4 lg:grid-cols-2">
        <FindingList title={t("cmp.new")} items={data.new} tone="danger" />
        <FindingList title={t("cmp.fixed")} items={data.fixed} tone="success" />
        <FindingList title={t("cmp.persistent")} items={data.persistent} tone="warning" />
        <FindingList title={t("cmp.notRetested")} items={data.not_retested} tone="neutral" />
      </div>
      {data.endpoint_changes.length > 0 && <Card><CardHeader><CardTitle>{t("cmp.changes")}</CardTitle></CardHeader><CardContent><pre className="overflow-x-auto text-xs">{JSON.stringify(data.endpoint_changes, null, 2)}</pre></CardContent></Card>}
    </div>
  );
}

export default function RunDetail() {
  const { id = "" } = useParams();
  const { t, locale } = useI18n();
  const { user, atLeast } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  // Back to where the user came from (History, Reports with its filters, dashboard, map...); a page opened directly
  // (link, new tab) has no previous entry in the application, so it goes to the scan history instead of leaving it.
  const goBack = () => (location.key === "default" ? navigate("/scans?tab=history") : navigate(-1));
  const [byHost, setByHost] = useState(false);
  const [selectedEndpoint, setSelectedEndpoint] = useState<Endpoint | null>(null);
  const [resultSearch, setResultSearch] = useState("");
  const [params] = useSearchParams();
  const withRun = params.get("compare") ?? undefined;   // set by the dashboard evolution card: compare with that scan instead of the previous one
  const [cmp, setCmp] = useState(!!withRun);
  const [error, setError] = useState<unknown>();
  const { data: run, error: loadError, reload } = useLoad(() => api<Detail>(`/scan-runs/${id}`), [id], 3000);
  if (loadError) return <ErrorNote error={loadError} />;
  if (!run) return <Loading />;
  const active = run.status === "queued" || run.status === "running";
  const s = run.summary;
  const searchTerm = resultSearch.trim().toLocaleLowerCase();
  const matchingRows = <T,>(rows: T[] | undefined): T[] => {
    const values = rows ?? [];
    if (!searchTerm) return values;
    return values.filter((row) => JSON.stringify(row).toLocaleLowerCase().includes(searchTerm));
  };
  // Keep each matching row intact so its full evidence and provenance remain visible.
  const endpoints = matchingRows(run.endpoints);
  const tlsCheckRows = matchingRows(run.endpoints.flatMap((e) => (e.tls_checks ?? []).map((check) => ({ endpoint: endpointLabel(e), check }))));
  const findings = matchingRows(run.findings);
  const ipsecObservations = matchingRows(run.ipsec_observations).filter(hasIpsecObservation);
  const sshObservations = matchingRows(run.ssh_observations).filter(hasSshObservation);
  const serviceObservations = matchingRows(run.service_observations?.filter(hasServiceObservation));
  const httpObservations = matchingRows(run.http_observations);
  const osObservations = matchingRows(run.os_identification_observations);
  const quicObservations = matchingRows(run.quic_observations);
  const udpObservations = matchingRows(run.udp_observations);
  const accessPoints = observedAccessPoints({
    ...run,
    ipsec_observations: ipsecObservations,
    ssh_observations: sshObservations,
    service_observations: serviceObservations,
    http_observations: httpObservations,
    quic_observations: quicObservations,
    udp_observations: udpObservations,
  }, endpoints);
  // Host-discovery rows have their own existing view; leave probe observations untouched by this search.
  const hostDiscoveryObservations = run.host_discovery_observations ?? [];
  const mailResults = (run.mail_security_results ?? []).flatMap((domain) => {
    if (!searchTerm || JSON.stringify(domain).toLocaleLowerCase().includes(searchTerm)) return [domain];
    const checks = matchingRows(domain.checks);
    return checks.length ? [{ ...domain, checks }] : [];
  });
  const resultCount = endpoints.length + tlsCheckRows.length + findings.length + ipsecObservations.length + sshObservations.length
    + serviceObservations.length + httpObservations.length + osObservations.length + quicObservations.length
    + udpObservations.length + mailResults.reduce((total, domain) => total + domain.checks.length, 0);
  const originalResultCount = run.endpoints.length + run.endpoints.reduce((total, endpoint) => total + (endpoint.tls_checks?.length ?? 0), 0)
    + run.findings.length + (run.ipsec_observations ?? []).filter(hasIpsecObservation).length + (run.ssh_observations ?? []).filter(hasSshObservation).length
    + (run.service_observations?.filter(hasServiceObservation).length ?? 0) + (run.http_observations?.length ?? 0) + (run.os_identification_observations?.length ?? 0)
    + (run.quic_observations?.length ?? 0) + (run.udp_observations?.length ?? 0)
    + (run.mail_security_results ?? []).reduce((total, domain) => total + domain.checks.length, 0);
  const snapshot = run.config_snapshot ?? {};
  const coverage = run.coverage_summary;
  const coverageItems = coverage?.items.filter((item) => {
    const target = item.target.trim().toLocaleLowerCase();
    if (item.control === "ssh") return (run.ssh_observations ?? []).some((row) => row.target.trim().toLocaleLowerCase() === target && hasSshObservation(row));
    if (item.control === "ipsec") return (run.ipsec_observations ?? []).some((row) => row.target.trim().toLocaleLowerCase() === target && hasIpsecObservation(row));
    return item.state === "observed";
  }) ?? [];
  const coverageControls = new Set(coverage?.planned_controls ?? []);
  const coveragePlanned = (control: RunCoverageControl) => coverageControls.has(control);
  const sshEnabled = run.control_type === "ssh" || coveragePlanned("ssh")
    || ((snapshot.enabled_controls as string[] | undefined)?.includes("ssh") ?? false);
  const sshAttempts = run.ssh_observations ?? [];
  const sshAttemptCounts = {
    observed: sshAttempts.filter((row) => row.status === "observed").length,
    timeout: sshAttempts.filter((row) => row.status === "timeout").length,
    noService: sshAttempts.filter((row) => row.status === "no_service").length,
    error: sshAttempts.filter((row) => row.status === "error").length,
  };
  const mailConfig = snapshot.mail_security as { enabled?: boolean } | undefined;
  const mailEnabled = Boolean(run.mail_security || mailConfig?.enabled || coveragePlanned("dns_mail"));
  const coverageAnchors: Record<string, string> = {
    tls: "run-tls", ipsec: "run-ipsec", ssh: "run-ssh", dns_mail: "run-mail",
    service_identification: "run-services", http_fingerprinting: "run-http-observations",
    udp_discovery: "run-udp-discovery", os_identification: "run-os-identification",
    host_discovery: "run-host-discovery", quic: "run-quic",
  };
  if (selectedEndpoint) return <EndpointDetails run={run} endpoint={selectedEndpoint} onClose={() => setSelectedEndpoint(null)} />;
  return (
    <>
      <PageHeader title={run.name} subtitle={`${formatDate(run.queued_at, locale)} · ${formatDuration(run.duration_seconds)}`} actions={
        <>
          <Button variant="outline" onClick={goBack}><ArrowLeft />{t("action.back")}</Button>
          <StatusBadge status={run.status} />
          {active && (run.initiated_by === user?.id || atLeast("OPERATOR")) && <ConfirmButton label={<><XCircle className="size-4" />{t("action.cancelScan")}</>} confirm={t("confirm.cancelScan")} onConfirm={async () => { try { await api(`/scan-runs/${id}/cancel`, { method: "POST" }); void reload(); } catch (e) { setError(e); } }} />}
          {atLeast("USER") && !active && run.control_type !== "ipsec" && <Button variant="outline" onClick={() => setCmp(!cmp)}><GitCompare />{t("cmp.title")}</Button>}
          {atLeast("OPERATOR") && !active && <ConfirmButton label={<><Trash2 className="size-4" />{t("action.delete")}</>} confirm={t("confirm.deleteScan")} onConfirm={async () => { try { await api(`/scan-runs/${id}`, { method: "DELETE" }); navigate("/scans"); } catch (e) { setError(e); } }} />}
        </>
      } />
      <ErrorNote error={error} />
      <div className="mb-6 flex flex-wrap items-center gap-3">
        <label className="flex min-w-64 flex-1 items-center gap-2 rounded-md border border-hairline px-3 py-2">
          <Search className="size-4 text-muted" aria-hidden="true" />
          <span className="sr-only">{t("run.resultsSearch" as never)}</span>
          <input type="search" className="min-w-0 flex-1 border-0 bg-transparent outline-none" value={resultSearch}
            onChange={(event) => setResultSearch(event.target.value)} placeholder={t("run.resultsSearch" as never)} />
          {resultSearch && <button type="button" className="rounded p-1" aria-label={t("run.clearResultsSearch" as never)} onClick={() => setResultSearch("")}><X className="size-4" /></button>}
        </label>
        <span className="text-sm text-muted" role="status" aria-live="polite">{t("run.resultsSearchCount" as never, { shown: resultCount, total: originalResultCount })}</span>
      </div>
      {searchTerm && resultCount === 0 && <p role="status" className="mb-6 rounded-lg border border-dashed p-4 text-sm">{t("run.resultsSearchEmpty" as never)}</p>}
      {active && <ScanProgress run={run} />}
      {run.exclusions && run.exclusions.entries.length > 0 && (
        <details className="mb-4 rounded-sm border border-hairline p-3 text-sm"><summary className="cursor-pointer">{t("excl.run", { n: run.exclusions.entries.length })}{run.exclusions.removed_targets.length ? ` — ${t("excl.removed", { list: run.exclusions.removed_targets.join(", ") })}` : ""}</summary>
          <ul className="mt-2 space-y-1 text-xs">{run.exclusions.entries.map((e) => <li key={e.value}><code>{e.value}</code> <Badge>{t(`excl.scope.${e.scope}` as never)}</Badge></li>)}</ul>
          {run.exclusions.partial_targets.length > 0 && <p className="mt-2 text-xs text-muted">{t("excl.partial", { list: run.exclusions.partial_targets.join(", ") })}</p>}</details>
      )}
      {run.error && <ErrorNote error={new Error(run.error)} />}
      {run.observation_mode === "limited_probe_observations" && <Note tone="info" className="mb-4">{t("probe.limitedObservation" as never)}</Note>}
      {run.status === "completed" && run.control_type === "tls" && run.endpoints.length === 0 && <Note tone="info" className="mb-4">{t("run.noTls")}</Note>}
      {run.status === "partial" || run.skipped_hosts?.length ? <Note tone="warning" className="mb-4">{t("run.partial")} {run.skipped_hosts?.length ? `(${t("run.skipped")}: ${run.skipped_hosts.join(", ")})` : ""}</Note> : null}
      {s && run.control_type !== "ipsec" && (
        <div className="metrics">
          {([[t("run.endpoints"), s.total_endpoints, ""], [t("run.compliant"), s.compliant_endpoints, "green"], [t("run.nonCompliant"), s.non_compliant_endpoints, s.non_compliant_endpoints ? "red" : ""], [t("run.critical"), s.critical_findings, s.critical_findings ? "red" : ""], [t("run.grade"), s.overall_grade, ""], [t("run.errors"), s.endpoints_with_errors, s.endpoints_with_errors ? "amber" : ""], [t("run.notTested"), s.checks_not_tested, ""]] as [string, unknown, string][]).map(([l, v, tone]) => (
            <Metric key={l} label={l} value={String(v ?? "—")} tone={tone === "red" || tone === "green" || tone === "amber" ? tone : undefined} />
          ))}
        </div>
      )}
      {run.remote_probe_observations?.length ? <Card id="run-remote-probes" className="mb-6"><CardHeader><CardTitle>{t("probe.resultsTitle" as never)}</CardTitle></CardHeader>
        <p className="px-5 pb-3 text-xs text-muted">{t("probe.limitedObservation" as never)}</p>
        <DataTable rows={run.remote_probe_observations} rowKey={(row: RemoteProbeRunTask) => row.task_id} columns={[
          { key: "probe", header: t("probe.runFromZone" as never), values: (row) => [row.probe_name, row.zone_name], render: (row) => <span>{row.probe_name}<small className="block text-muted">{row.zone_name}</small></span> },
          { key: "kind", header: "Engine", values: (row) => [row.kind], render: (row) => row.kind.toUpperCase() },
          { key: "targets", header: "Targets / ports", values: (row) => [...row.targets, ...row.ports.map(String)], render: (row) => <span className="text-xs">{row.targets.join(", ")}<small className="block text-muted">{row.ports.join(", ")}</small></span> },
          { key: "status", header: t("col.status"), values: (row) => [row.status], render: (row) => <Badge tone={row.status === "completed" ? "success" : row.status === "failed" ? "danger" : "warning"}>{row.status}</Badge> },
          { key: "observations", header: t("probe.observations" as never), values: (row) => row.observations.map((item) => JSON.stringify(item.payload)), render: (row) => <code className="block max-w-2xl whitespace-pre-wrap break-all text-xs">{row.observations.map((item) => `${formatDate(item.received_at, locale)} · ${JSON.stringify(item.payload)}`).join("\n") || row.error || "Indeterminate"}</code> },
        ]} />
      </Card> : null}
      {run.remote_probe_observations?.length ? <RemoteExposureMatrix tasks={run.remote_probe_observations} /> : null}
      <Card className="mb-6"><CardHeader><CardTitle>{t("run.controlNavigation" as never)}</CardTitle></CardHeader><CardContent className="flex flex-wrap gap-2">
        {accessPoints.length > 0 && <Button asChild variant="outline" size="sm"><a href="#run-tls">{t("run.endpointsTitle")}</a></Button>}
        {(sshEnabled || sshObservations.length > 0) && <Button asChild variant="outline" size="sm"><a href="#run-ssh">SSH</a></Button>}
        {ipsecObservations.length > 0 && <Button asChild variant="outline" size="sm"><a href="#run-ipsec">IPsec / IKE</a></Button>}
        {mailEnabled && <Button asChild variant="outline" size="sm"><a href="#run-mail">{t("run.mailControl" as never)}</a></Button>}
        {(Boolean((snapshot.service_identification as { enabled?: boolean } | undefined)?.enabled) || coveragePlanned("service_identification")) && <Button asChild variant="outline" size="sm"><a href="#run-services">{t("run.serviceControl" as never)}</a></Button>}
        {(Boolean((snapshot.http_fingerprinting as { enabled?: boolean } | undefined)?.enabled) || coveragePlanned("http_fingerprinting")) && <Button asChild variant="outline" size="sm"><a href="#run-http-observations">{t("httpFingerprinting.title" as never)}</a></Button>}
        {(Boolean(snapshot.quic) || coveragePlanned("quic")) && <Button asChild variant="outline" size="sm"><a href="#run-quic">QUIC</a></Button>}
        <Button asChild variant="outline" size="sm"><a href="/targets?tab=dns">{t("run.dnsControl" as never)}</a></Button>
      </CardContent></Card>
      {coverage && <Card id="run-coverage" className="mb-6"><CardHeader><CardTitle>{t("coverage.title" as never)}</CardTitle></CardHeader><CardContent>
        {coverage.available ? <>
          <div className="mb-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-5" aria-label={t("coverage.title" as never)}>
            {([["coverage.planned", coverage.totals.planned], ["coverage.observed", coverage.totals.observed], ["coverage.indeterminate", coverage.totals.indeterminate], ["coverage.notObserved", coverage.totals.not_observed], ["coverage.pending", coverage.totals.pending]] as const).map(([label, value]) => <Metric key={label} label={t(label as never)} value={value} />)}
          </div>
          <p className="mb-2 text-xs text-muted">{coverage.as_of ? t("coverage.asOf", { date: formatDate(coverage.as_of, locale) }) : "—"}</p>
          {coverage.disabled_controls.length > 0 && <p className="mb-3 text-xs text-muted">{t("coverage.disabled" as never)}: {coverage.disabled_controls.map((control) => t(`coverage.control.${control}` as never)).join(", ")}</p>}
          {coverage.items_truncated && <p role="status" className="mb-3 text-xs text-muted">{t("coverage.truncated", { shown: coverageItems.length, total: coverage.totals.planned })}</p>}
          {coverageItems.length > 0 && <DataTable rows={coverageItems} rowKey={(row) => `${row.target}:${row.control}`} columns={[
            { key: "target", header: t("coverage.target" as never), values: (row) => [row.target], sort: (row) => row.target, render: (row) => <code className="text-xs">{row.target}</code> },
            { key: "control", header: t("coverage.control" as never), values: (row) => [row.control], render: (row) => <a className="ref-link" href={`#${coverageAnchors[row.control] ?? "run-coverage"}`}>{t(`coverage.control.${row.control}` as never)}</a> },
            { key: "state", header: t("coverage.state" as never), values: (row) => [row.state], render: (row) => <Badge tone={row.state === "observed" ? "success" : row.state === "planned" ? "neutral" : "warning"}>{t(`coverage.state.${row.state}` as never)}</Badge> },
            { key: "count", header: t("coverage.observations" as never), values: (row) => [String(row.observation_count)], render: (row) => row.observation_count },
            { key: "reason", header: t("coverage.reason" as never), values: (row) => [row.reason], render: (row) => <span className="text-xs">{row.reason || (row.observation_count ? `${row.observation_count} persisted record(s).` : "—")}</span> },
          ]} />}
        </> : <p role="status" className="rounded-lg border border-dashed p-4 text-sm">{t("coverage.unavailable" as never)}</p>}
        <p className="mt-3 text-xs text-muted">{coverage.limitation}</p>
      </CardContent></Card>}
      {cmp && run.control_type !== "ipsec" && <div className="mb-6"><ComparisonView runId={id} withRun={withRun} /></div>}
      {run.reports.length > 0 && (
        <Card className="mb-6"><CardHeader><CardTitle>{t("nav.reports")}</CardTitle></CardHeader><CardContent className="flex flex-wrap gap-2">
      {run.reports.filter((r) => ["html", "md", "csv", "cbom", "findings_csv", "contextual_risk_csv", "mail_security_csv", "service_csv", "ipsec_html", "ipsec_md", "ipsec_csv", "ssh_html", "ssh_md", "ssh_csv"].includes(r.format)).map((r) => <Button key={r.format} asChild variant="outline" size="sm"><a href={downloadUrl(id, r.format)}><Download />{r.format === "service_csv" ? "SERVICES CSV" : r.format === "mail_security_csv" ? "MAIL CSV" : r.format === "contextual_risk_csv" ? "CONTEXTUAL RISK CSV" : r.format.replaceAll("_", " ").toUpperCase()}</a></Button>)}
          {run.reports.filter((r) => ["html", "ipsec_html", "ssh_html"].includes(r.format)).map((r) => <Button key={`${r.format}-open`} asChild size="sm"><a href={downloadUrl(id, r.format, true)} target="_blank" rel="noreferrer">{t("run.openHtml")} · {r.format.replace("_html", "").toUpperCase()}</a></Button>)}
        </CardContent></Card>
      )}
      {accessPoints.length > 0 && <Card id="run-tls" className="mb-6">
        <CardHeader><CardTitle>{t("run.endpointsTitle")}</CardTitle>
          <div className="segmented" role="group" aria-label={t("run.endpointsTitle")}>
            <button type="button" aria-pressed={byHost} className={byHost ? "active" : ""} onClick={() => setByHost(true)}>{t("run.byHost")}</button>
            <button type="button" aria-pressed={!byHost} className={!byHost ? "active" : ""} onClick={() => setByHost(false)}>{t("run.allEndpoints")}</button>
          </div>
        </CardHeader>
        {byHost ? <GroupedEndpoints rows={accessPoints} columns={endpointColumns(t as never, setSelectedEndpoint)} /> : <DataTable rows={accessPoints} rowKey={(e) => e.endpoint_id} columns={endpointColumns(t as never, setSelectedEndpoint)} />}
      </Card>}
      {run.control_type !== "ipsec" && <PkiTrust endpoints={endpoints} stores={run.trust_stores ?? []} />}
      {run.control_type !== "ipsec" && tlsCheckRows.length > 0 && (
        <Card className="mb-6"><CardHeader><CardTitle>{t("run.tlsChecks")}</CardTitle></CardHeader>
          <p className="px-5 pb-2 text-xs text-muted">{t("run.tlsChecksHint")}</p>
          <DataTable rows={tlsCheckRows} rowKey={(r) => `${r.endpoint}/${r.check.check_id}`} columns={tlsCheckColumns(t as never)} />
        </Card>
      )}
      {mailEnabled && <Card id="run-mail" className="mb-6">
        <CardHeader><CardTitle>{t("mail.results" as never)}</CardTitle></CardHeader>
        <CardContent><p className="mb-3 text-xs text-muted">{t("mail.limits" as never)}</p>
          {mailResults.length ? mailResults.map((domain) => <section key={domain.domain} className="mb-5 last:mb-0">
            <h3 className="mb-2 text-sm font-semibold">{domain.domain}</h3>
            {!!domain.smtp_starttls?.length && <p className="mb-2 text-xs text-muted">{t("mail.smtpStarttls" as never)}: {domain.smtp_starttls.map((item) => `${item.host}${item.port ? `:${item.port}` : ""} — ${t(`mail.smtpStatus.${item.status}` as never)}${item.tls_versions.length ? ` (${item.tls_versions.join(", ")})` : ""}`).join(" · ")}</p>}
            <DataTable rows={domain.checks} rowKey={(row) => `${row.check}-${row.details.selector ?? ""}`} columns={[
              { key: "check", header: t("mail.check" as never), values: (row) => [row.check], render: (row) => row.check.toUpperCase() },
              { key: "status", header: t("mail.verdict" as never), values: (row) => [row.status], render: (row) => <Badge tone={row.status === "compliant" ? "success" : row.status === "non_compliant" || row.status === "error" ? "danger" : row.status === "warning" ? "warning" : "neutral"}>{t(`mail.status.${row.status}` as never)}</Badge> },
              { key: "message", header: t("mail.observation" as never), values: (row) => [row.message], render: (row) => <span className="text-xs">{row.message}</span> },
              { key: "evidence", header: t("mail.evidence" as never), values: (row) => row.records, render: (row) => <code className="break-all text-xs">{row.records.join("; ") || "—"}</code> },
            ]} />
          </section>) : <p role="status" className="rounded-lg border border-dashed p-4 text-sm">{t("run.mailNoResults" as never)}</p>}
        </CardContent>
      </Card>}
      {ipsecObservations.length > 0 && <IpsecObservations id="run-ipsec" observations={ipsecObservations} />}
      {(Boolean((snapshot.service_identification as { enabled?: boolean } | undefined)?.enabled) || serviceObservations.length > 0 || coveragePlanned("service_identification")) && <Card id="run-services" className="mb-6"><CardHeader><CardTitle>{t("service.results" as never)}</CardTitle></CardHeader>
        <p className="px-5 pb-3 text-xs text-muted">{t("service.resultsHint" as never)}</p>
        {Boolean(snapshot.service_identification) && !(snapshot.service_identification as { nse?: { enabled?: boolean } }).nse?.enabled && <p className="px-5 pb-3 text-xs text-muted">{t("nse.notExecuted" as never)}</p>}
        {serviceObservations.length ? <DataTable rows={serviceObservations} rowKey={(r: ServiceObservation) => `${r.target}:${r.port ?? "none"}:${r.observation_type ?? "service"}:${r.script_id ?? ""}`} columns={[
          { key: "target", header: "Target", values: (r) => [r.target, ...(r.scope_targets ?? [])], render: (r) => <span>{r.target || "—"}{!!r.scope_targets?.length && r.scope_targets.some((name) => name !== r.target) && <small className="ml-1 block text-muted">{r.scope_targets.filter((name) => name !== r.target).join(", ")}</small>}</span> },
          { key: "port", header: "TCP", values: (r) => [String(r.port ?? "")], render: (r) => r.port ?? "—" },
          { key: "port_state", header: t("nse.portState" as never), values: (r) => [r.port_state ?? r.discovery_port_state ?? ""], render: (r) => r.port_state ?? r.discovery_port_state ?? "—" },
          { key: "service", header: t("service.name" as never), values: (r) => [r.service, r.product, r.version], render: (r) => <span>{r.service || "—"}{r.product && ` · ${r.product}`}{r.version && ` ${r.version}`}</span> },
          { key: "nse", header: t("nse.output" as never), values: (r) => [r.script_id ?? "", r.output ?? "", JSON.stringify(r.data ?? {})], render: (r) => r.script_id ? <details><summary><code>{r.script_id}</code> · {r.status}</summary><pre className="max-w-xl whitespace-pre-wrap break-words text-xs">{r.output || JSON.stringify(r.data ?? {}, null, 2) || "—"}</pre><small className="text-muted">{r.source} · {r.observed_at ?? "—"} · {r.limitation ?? ""}</small></details> : "—" },
          { key: "provenance", header: "Source / observed", values: (r) => [r.source, r.method ?? "", r.observed_at ?? ""], render: (r) => <span className="text-xs">{r.source}{r.method ? ` · ${r.method}` : ""}<small className="block text-muted">{r.observed_at ?? "—"}</small></span> },
          { key: "confidence", header: t("service.confidence" as never), values: (r) => [String(r.confidence)], render: (r) => `${Math.round(r.confidence * 100)}%` },
          { key: "status", header: t("col.status"), values: (r) => [r.status], render: (r) => <Badge tone={r.status === "observed" ? "success" : r.status === "probable" ? "warning" : "neutral"}>{r.status}</Badge> },
        ]} /> : <p role="status" className="mx-5 mb-5 rounded-lg border border-dashed p-4 text-sm">{t("run.serviceNoResults" as never)}</p>}
      </Card>}
      {(sshEnabled || sshObservations.length > 0) && <Card id="run-ssh" className="mb-6"><CardHeader><CardTitle>SSH audit</CardTitle></CardHeader>
        <p className="px-5 pb-3 text-xs text-muted">{t("ssh.gradeHint" as never)} {t("ssh.auditLimits" as never)}</p>
        <p className="px-5 pb-3 text-xs" role="status">{t("ssh.attemptSummary" as never, { total: sshAttempts.length, observed: sshAttemptCounts.observed, timeout: sshAttemptCounts.timeout, noService: sshAttemptCounts.noService, error: sshAttemptCounts.error })}</p>
        {sshObservations.length > 0 ? <DataTable rows={sshObservations} rowKey={(r) => `${r.target}:${r.port}`} columns={[
          { key: "target", header: "Target", values: (r) => [r.target], render: (r) => r.target },
          { key: "port", header: "TCP", values: (r) => [String(r.port)], render: (r) => r.port },
          { key: "status", header: "Probe", values: (r) => [r.status], render: (r) => r.status === "no_service" ? t("ssh.status.noService" as never) : r.status },
          { key: "grade", header: t("ssh.grade" as never), values: (r) => [sshGrade(r, run.findings) ?? "NOT_EVALUATED"], sort: (r) => sshGradeRank(sshGrade(r, run.findings)), render: (r) => <GradeBadge grade={sshGrade(r, run.findings)} title={t("ssh.gradeHint" as never)} /> },
          { key: "banner", header: "Banner", values: (r) => [r.banner], render: (r) => <code className="text-xs">{r.banner || "—"}</code> },
          { key: "fingerprints", header: "Host key fingerprints", values: (r) => Object.values(r.fingerprints).map(String), render: (r) => <code className="break-all text-xs">{Object.entries(r.fingerprints).map(([key, value]) => `${key}: ${String(value)}`).join(" · ") || "—"}</code> },
          { key: "algorithms", header: "Observed algorithms", values: (r) => Object.values(r.algorithms).flat(), render: (r) => <span className="text-xs">{Object.entries(r.algorithms).flatMap(([k, v]) => v.map((x) => `${k}: ${x}`)).join(" · ") || "Indeterminate"}</span> },
        ]} /> : <p role="status" className="mx-5 mb-5 rounded-lg border border-dashed p-4 text-sm">{t("ssh.noObservation" as never)}</p>}
      </Card>}
      {(Boolean((snapshot.http_fingerprinting as { enabled?: boolean } | undefined)?.enabled) || !!run.http_observations?.length || coveragePlanned("http_fingerprinting")) && <Card id="run-http-observations" className="mb-6"><CardHeader><CardTitle>{t("httpFingerprinting.title" as never)}</CardTitle></CardHeader><p className="px-5 pb-3 text-xs text-muted">{t("httpFingerprinting.limits" as never)}</p>
        {httpObservations.length ? <DataTable rows={httpObservations} rowKey={(r: HttpObservation) => `${r.target}:${r.port}:${r.scheme}`} columns={[
          { key: "target", header: "Target", render: (r: HttpObservation) => `${r.target}:${r.port}/${r.scheme}` },
          { key: "status", header: t("col.status"), render: (r: HttpObservation) => `${r.status_code ?? "—"} · ${r.status}` },
          { key: "http_version", header: "HTTP", render: (r: HttpObservation) => r.http_version ?? "—" },
          { key: "headers", header: t("httpFingerprinting.headers" as never), render: (r: HttpObservation) => <span className="text-xs">{Object.entries(r.headers).map(([key, value]) => `${key}: ${value}`).join(" · ") || "—"}</span> },
          { key: "hints", header: t("httpFingerprinting.technologies" as never), render: (r: HttpObservation) => <span className="text-xs">{r.technology_hints.map((hint) => `${hint.name} (${hint.confidence})`).join(" · ") || "—"}</span> },
          { key: "security", header: t("httpFingerprinting.securityHeaders" as never), render: (r: HttpObservation) => <span className="text-xs">{Object.entries(r.security_headers).filter(([, present]) => present).map(([key]) => key).join(" · ") || "—"}</span> },
          { key: "timestamp", header: t("httpFingerprinting.observedAt" as never), render: (r: HttpObservation) => new Date(r.observed_at).toLocaleString() },
          { key: "limitation", header: t("httpFingerprinting.limitations" as never), render: (r: HttpObservation) => r.limitation },
        ]} /> : <p role="status" className="mx-5 mb-5 rounded-lg border border-dashed p-4 text-sm">{t("httpFingerprinting.noResults" as never)}</p>}
      </Card>}
      {(osObservations.length || coveragePlanned("os_identification")) ? <Card id="run-os-identification" className="mb-6"><CardHeader><CardTitle>{t("osIdentification.results" as never)}</CardTitle></CardHeader><CardContent><p className="mb-3 text-sm text-muted">{t("osIdentification.limitation" as never)}</p>{osObservations.length ? <DataTable rows={osObservations} rowKey={(r: OsIdentificationObservation) => `${r.target}:${r.technique ?? "none"}:${r.product ?? r.status}`} columns={[
        { key: "target", header: t("service.target" as never), render: (r: OsIdentificationObservation) => r.target },
        { key: "family", header: t("osIdentification.family" as never), render: (r: OsIdentificationObservation) => r.family ?? "—" },
        { key: "product", header: t("osIdentification.product" as never), render: (r: OsIdentificationObservation) => r.product ?? "—" },
        { key: "version", header: t("osIdentification.version" as never), render: (r: OsIdentificationObservation) => r.version ?? "—" },
        { key: "status", header: t("col.status"), render: (r: OsIdentificationObservation) => r.status },
        { key: "confidence", header: t("osIdentification.confidence" as never), render: (r: OsIdentificationObservation) => `${Math.round(r.confidence * 100)}%` },
        { key: "evidence", header: t("osIdentification.evidence" as never), render: (r: OsIdentificationObservation) => r.evidence || r.technique || "—" },
      ]} /> : <p role="status" className="text-sm text-muted">{t("osIdentification.limitation" as never)}</p>}</CardContent></Card> : null}
      {(Boolean(snapshot.quic) || !!run.quic_observations?.length || coveragePlanned("quic")) && <Card id="run-quic" className="mb-6"><CardHeader><CardTitle>{t("quic.title" as never)}</CardTitle></CardHeader>
        <p className="px-5 pb-3 text-xs text-muted">{t("quic.resultsHint" as never)}</p>
        {quicObservations.length ? <DataTable rows={quicObservations} rowKey={(r: QuicObservation) => `${r.target}:${r.port ?? "none"}`} columns={[
          { key: "target", header: "Target", values: (r) => [r.target], render: (r) => r.target || "—" },
          { key: "port", header: "UDP", values: (r) => [String(r.port ?? "")], render: (r) => r.port ?? "—" },
          { key: "status", header: t("col.status"), values: (r) => [r.status], render: (r) => <Badge tone={r.status === "observed" ? "success" : "warning"}>{r.status}</Badge> },
          { key: "version", header: t("quic.version" as never), values: (r) => [r.quic_version ?? "", r.tls_version ?? ""], render: (r) => <span>{r.quic_version ?? "—"}{r.tls_version ? ` · ${r.tls_version}` : ""}</span> },
          { key: "alpn", header: "ALPN / HTTP/3", values: (r) => [r.alpn ?? "", r.http3_status ?? ""], render: (r) => <span>{r.alpn ?? "—"}{r.http3_status ? ` · ${r.http3_status}` : ""}</span> },
          { key: "cipher", header: t("quic.cipher" as never), values: (r) => [r.cipher_suite ?? ""], render: (r) => <code className="text-xs">{r.cipher_suite ?? "—"}</code> },
          { key: "policy", header: t("quic.policy" as never), values: (r) => (r.policy_evaluations ?? []).map((p) => p.policy), render: (r) => <span className="text-xs">{(r.policy_evaluations ?? []).map((p) => `${p.policy}: ${p.checks.map((c) => `${c.control}=${c.status}`).join(", ")}`).join(" · ") || "—"}</span> },
          { key: "observation", header: t("run.tlsCheck"), values: (r) => [r.reason ?? "", r.certificate?.sha256_fingerprint ?? ""], render: (r) => <span className="break-all text-xs">{r.reason ?? r.certificate?.sha256_fingerprint ?? "—"}</span> },
        ]} /> : <p role="status" className="mx-5 mb-5 rounded-lg border border-dashed p-4 text-sm">{t("run.quicNoResults" as never)}</p>}
      </Card>}
      {(Boolean((snapshot.udp_discovery as { enabled?: boolean } | undefined)?.enabled) || !!run.udp_observations?.length || coveragePlanned("udp_discovery")) && <Card id="run-udp-discovery" className="mb-6"><CardHeader><CardTitle>{t("udpDiscovery.title" as never)}</CardTitle></CardHeader><p className="px-5 pb-3 text-xs text-muted">{t("udpDiscovery.noResults" as never)}</p>
        {udpObservations.length ? <DataTable rows={udpObservations} rowKey={(r: UdpObservation) => `${r.target}:${r.port ?? "none"}`} columns={[
          { key: "target", header: "Target", render: (r: UdpObservation) => r.target || "—" },
          { key: "port", header: "UDP", render: (r: UdpObservation) => r.port ?? "—" },
          { key: "state", header: t("col.status"), render: (r: UdpObservation) => <Badge tone={r.status === "observed" ? "success" : "warning"}>{r.state} · {r.status}</Badge> },
          { key: "response", header: t("udpDiscovery.response" as never), render: (r: UdpObservation) => r.response_kind },
          { key: "source", header: t("service.source" as never), render: (r: UdpObservation) => `${r.source} · ${r.probe_location}${r.zones.length ? ` · ${r.zones.join(", ")}` : ""}` },
          { key: "observed_at", header: t("udpDiscovery.observedAt" as never), render: (r: UdpObservation) => new Date(r.observed_at).toLocaleString() },
          { key: "method", header: t("udpDiscovery.method" as never), render: (r: UdpObservation) => r.method },
          { key: "confidence", header: t("service.confidence" as never), render: (r: UdpObservation) => `${Math.round(r.confidence * 100)}%` },
          { key: "limitation", header: t("udpDiscovery.limitation" as never), render: (r: UdpObservation) => r.limitation },
        ]} /> : null}
      </Card>}
      {(Boolean((snapshot.host_discovery as { enabled?: boolean } | undefined)?.enabled) || !!run.host_discovery_observations?.length || coveragePlanned("host_discovery")) && <Card id="run-host-discovery" className="mb-6"><CardHeader><CardTitle>{t("hostDiscovery.title" as never)}</CardTitle></CardHeader>
        <p className="px-5 pb-3 text-xs text-muted">{t("hostDiscovery.hint" as never)}</p>
        {hostDiscoveryObservations.length ? <DataTable rows={hostDiscoveryObservations} rowKey={(r: HostDiscoveryObservation) => `${r.probe_id ?? "central"}:${r.target}:${r.address ?? "unknown"}:${r.protocol}`} columns={[
          { key: "target", header: "Target", values: (r) => [r.target, r.address ?? ""], render: (r) => <span>{r.target}{r.address && r.address !== r.target && <small className="ml-1 block text-muted">{r.address}</small>}</span> },
          { key: "method", header: t("hostDiscovery.method" as never), values: (r) => [r.method, r.protocol], render: (r) => <span>{r.method} · {r.protocol}</span> },
          { key: "status", header: t("col.status"), values: (r) => [r.status], render: (r) => <Badge tone={r.status === "response" ? "success" : r.status === "error" ? "danger" : "warning"}>{r.status}</Badge> },
          { key: "source", header: t("hostDiscovery.source" as never), values: (r) => [r.probe_name ?? r.source, r.zone_name ?? ""], render: (r) => <span>{r.probe_name ?? r.source}{r.zone_name && <small className="block text-muted">{r.zone_name}</small>}</span> },
          { key: "rtt", header: t("hostDiscovery.rtt" as never), values: (r) => [String(r.rtt_ms ?? "")], render: (r) => r.rtt_ms == null ? "—" : `${r.rtt_ms} ms` },
          { key: "mac", header: t("hostDiscovery.mac" as never), values: (r) => [r.mac_address ?? ""], render: (r) => r.mac_address ? <code className="text-xs">{r.mac_address}</code> : "—" },
          { key: "time", header: t("hostDiscovery.observed" as never), values: (r) => [r.observed_at], render: (r) => <span title={r.limitation}>{new Date(r.observed_at).toLocaleString()}</span> },
        ]} /> : <p role="status" className="mx-5 mb-5 rounded-lg border border-dashed p-4 text-sm">{t("hostDiscovery.none" as never)}</p>}
      </Card>}
      {run.control_type !== "ipsec" && <Card><CardHeader><CardTitle>{t("run.findings")}</CardTitle></CardHeader>
        {findings.length ? <DataTable rows={findings} rowKey={(f) => f.finding_id} columns={findingColumns(t as never, run.endpoints)} /> : <Empty>—</Empty>}
      </Card>}
    </>
  );
}
