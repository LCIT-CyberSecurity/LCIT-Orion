import { Link } from "react-router-dom";
import type { Posture } from "../../api/types";
import { Card, CardContent, CardHeader, CardTitle } from "../ui/card";
import { useI18n } from "../../i18n";
import { formatDate } from "../../lib/utils";

export function PkiCoverage({ data }: { data: Posture["pki_coverage"] | undefined }) {
  const { t, locale } = useI18n();
  if (!data) return null;
  return <Card>
    <CardHeader><CardTitle>{t("pkiCoverage.title" as never)}</CardTitle></CardHeader>
    <CardContent className="space-y-4">
      <p className="text-sm text-muted">{t("pkiCoverage.basis" as never, { runs: data.basis_run_count, days: data.freshness_window_days })}</p>
      <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div><dt className="text-xs text-muted">{t("pkiCoverage.endpoints" as never)}</dt><dd className="font-semibold">{data.endpoint_total}</dd></div>
        <div><dt className="text-xs text-muted">{t("pkiCoverage.certObserved" as never)}</dt><dd className="font-semibold">{data.certificate_observed} / {data.endpoint_total}</dd></div>
        <div><dt className="text-xs text-muted">{t("pkiCoverage.noCertObserved" as never)}</dt><dd className="font-semibold">{data.certificate_not_observed}</dd></div>
        <div><dt className="text-xs text-muted">{t("pkiCoverage.partialStale" as never)}</dt><dd className="font-semibold">{t("pkiCoverage.partialStaleCount" as never, { partial: data.partial_basis_run_count, stale: data.stale_basis_run_count })}</dd></div>
      </dl>
      <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {Object.entries(data.trust).map(([state, count]) => <div key={state}><dt className="text-xs text-muted">{t(`pkiCoverage.trust.${state}` as never)}</dt><dd className="font-semibold">{count}</dd></div>)}
      </dl>
      <p className="text-xs text-muted">{t("pkiCoverage.freshness" as never, {
        latest: data.latest_observed_at ? formatDate(data.latest_observed_at, locale) : t("pkiCoverage.unknown" as never),
        oldest: data.oldest_observed_at ? formatDate(data.oldest_observed_at, locale) : t("pkiCoverage.unknown" as never),
      })}</p>
      {data.examples.length > 0 && <div><h3 className="mb-1 text-sm font-medium">{t("pkiCoverage.examples" as never)}</h3><ul className="space-y-1 text-sm">
        {data.examples.map((item, index) => <li key={`${item.run_id}:${item.endpoint_id}:${index}`}>
          <Link className="row-link" to={`/scans/${encodeURIComponent(item.run_id)}`}>{item.endpoint_id}</Link>
          <span className="ml-2 text-muted">{t(`pkiCoverage.trust.${item.trust_state === "unclassified" ? "unclassified" : item.trust_state.toLowerCase()}` as never)} · {t(`status.${item.run_status}` as never)}</span>
        </li>)}
      </ul></div>}
      <Link className="row-link text-sm" to="/certificates">{t("pkiCoverage.openRegistry" as never)}</Link>
    </CardContent>
  </Card>;
}
