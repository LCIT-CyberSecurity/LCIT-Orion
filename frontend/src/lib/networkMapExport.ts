import type { MapGraph, MapLink, MapNode } from "../api/types";

export interface MapGraphExportFilters {
  si: string;
  zone: string;
  group: string;
  objectType: string;
  provenance: string;
  exposure: string;
  search: string;
}

export interface MapGraphExport {
  scope: MapGraph["scope"];
  mode: MapGraph["mode"];
  filters: MapGraphExportFilters;
  pagination: {
    truncated: boolean;
    next_offset: number | null;
    loaded_nodes: number;
    loaded_links: number;
  };
  nodes: MapNode[];
  links: MapLink[];
}

export function createMapGraphExport(graph: MapGraph, nodes: MapNode[], links: MapLink[], filters: MapGraphExportFilters): MapGraphExport {
  return {
    scope: graph.scope,
    mode: graph.mode,
    filters,
    pagination: {
      truncated: graph.truncated,
      next_offset: graph.next_offset ?? null,
      loaded_nodes: nodes.length,
      loaded_links: links.length,
    },
    nodes: [...nodes].sort((a, b) => a.id.localeCompare(b.id)),
    links: [...links].sort((a, b) => a.id.localeCompare(b.id)),
  };
}

function safeCell(value: unknown): string {
  const text = value == null ? "" : typeof value === "string" ? value : String(value);
  const guarded = /^[\t\r\n ]*[=+\-@]/.test(text) ? `'${text}` : text;
  return /[",\r\n]/.test(guarded) ? `"${guarded.replaceAll('"', '""')}"` : guarded;
}

function nodeStatus(node: MapNode): string {
  const exposure = node.exposure;
  return exposure && "status" in exposure ? String(exposure.status) : "";
}

export function mapGraphExportCsv(exportData: MapGraphExport): string {
  const header = ["record_type", "id", "kind", "name", "value", "device_type", "provenance", "source", "observed_at", "confidence", "status", "source_device_id", "target_device_id", "link_type", "details"];
  const metadata = [[
    "metadata", "", "", "", "", "", exportData.filters.provenance, "", "", "", exportData.pagination.truncated ? "truncated" : "complete", "", "", "",
    JSON.stringify({ scope: exportData.scope, mode: exportData.mode, filters: exportData.filters, pagination: exportData.pagination }),
  ]];
  const nodes = exportData.nodes.map((node) => [
    "node", node.id, node.kind, node.name, node.value ?? "", node.device_type ?? "", node.provenance ?? "",
    node.source ?? "", node.observed_at ?? "", node.confidence ?? "", nodeStatus(node), "", "", "", JSON.stringify(node),
  ]);
  const links = exportData.links.map((link) => [
    "link", link.id, "link", `${link.source_device_id} → ${link.target_device_id}`, "", "", link.provenance,
    link.source, link.observed_at ?? "", link.confidence ?? "", "", link.source_device_id, link.target_device_id, link.link_type, JSON.stringify(link),
  ]);
  return [header, ...metadata, ...nodes, ...links].map((row) => row.map(safeCell).join(",")).join("\r\n");
}
