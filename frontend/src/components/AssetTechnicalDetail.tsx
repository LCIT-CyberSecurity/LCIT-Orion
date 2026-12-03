import { api } from "../api/client";
import type { TechnicalAsset, TechnicalObservation } from "../api/types";
import { formatDate } from "../lib/utils";
import { Link } from "react-router-dom";
import { Empty, ErrorNote, Loading, useLoad } from "./common";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card } from "./ui/card";
import { Dialog } from "./ui/dialog";
import { Table, Td, Th } from "./ui/table";
import { useI18n } from "../i18n";

export function AssetTechnicalDetail({ targetId, onClose }: { targetId: string; onClose: () => void }) {
  const { t, locale } = useI18n();
  const data = useLoad<{ asset: TechnicalAsset }>(() => api(`/targets/${targetId}/inventory`), [targetId]);
  const asset = data.data?.asset;
  return <Dialog open onOpenChange={(open) => !open && onClose()} title={`${t("inventory.asset.title" as never)}${asset ? ` — ${asset.name}` : ""}`}>
    <div className="space-y-4">
      <ErrorNote error={data.error} />
      {data.loading && <Loading />}
      {asset && <>
        <Card className="p-4"><dl className="grid gap-x-4 gap-y-2 sm:grid-cols-[150px_1fr]">
          <dt className="text-muted">{t("inventory.asset.identity" as never)}</dt><dd className="break-all">{asset.aliases.join(", ") || "—"}</dd>
          <dt className="text-muted">{t("inventory.asset.groups" as never)}</dt><dd>{asset.groups.map((item) => item.name).join(", ") || "—"}</dd>
          <dt className="text-muted">{t("inventory.asset.zones" as never)}</dt><dd>{asset.zones.map((item) => item.name).join(", ") || "—"}</dd>
          <dt className="text-muted">{t("inventory.asset.classification" as never)}</dt><dd>{[...asset.tags, ...asset.si_ids].join(", ") || "—"}</dd>
          <dt className="text-muted">{t("inventory.asset.properties" as never)}</dt><dd>{Object.entries(asset.properties).map(([key, value]) => `${key}: ${String(value)}`).join(" · ") || "—"}</dd>
        </dl></Card>
        <div className="flex justify-end"><Button asChild variant="outline"><Link to={`/scans?q=${encodeURIComponent(asset.aliases[0] || asset.name)}`}>{t("inventory.asset.scanHistory" as never)}</Link></Button></div>
        {asset.observations.length ? <Card><Table><thead><tr>
          <Th>{t("inventory.asset.observation" as never)}</Th><Th>{t("inventory.asset.state" as never)}</Th><Th>{t("inventory.asset.provenance" as never)}</Th>
        </tr></thead><tbody>{asset.observations.map((observation: TechnicalObservation, index) => <tr key={`${observation.protocol}:${observation.port}:${observation.observed_at}:${index}`}>
          <Td><strong>{observation.protocol.toUpperCase()}{observation.port ? `/${observation.port}` : ""}</strong>
            <small className="block text-muted">{Object.entries(observation.value).map(([key, value]) => `${key}: ${value}`).join(" · ") || t("inventory.asset.noValue" as never)}</small>
            {observation.identity_ambiguous && <Badge tone="warning">{t("inventory.services.ambiguous" as never)}</Badge>}
          </Td>
          <Td><Badge tone={observation.status === "observed" ? "success" : "warning"}>{observation.status}</Badge>
            <small className="block text-muted">{observation.coverage || "—"}</small></Td>
          <Td>{observation.source}<small className="block text-muted">{observation.method} · {observation.origin} · {observation.observed_at ? formatDate(observation.observed_at, locale) : "—"} · {observation.confidence == null ? t("inventory.asset.confidenceUnknown" as never) : `${Math.round(observation.confidence * 100)}%`}</small></Td>
        </tr>)}</tbody></Table></Card> : <Empty>{t("inventory.asset.noObservations" as never)}</Empty>}
        <p className="text-xs text-muted">{t("inventory.asset.limitation" as never)}</p>
      </>}
      <div className="flex justify-end"><Button variant="outline" onClick={onClose}>{t("action.close")}</Button></div>
    </div>
  </Dialog>;
}
