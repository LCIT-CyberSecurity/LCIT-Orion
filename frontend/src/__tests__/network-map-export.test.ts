import { describe, expect, it } from "vitest";
import type { MapGraph, MapLink, MapNode } from "../api/types";
import { createMapGraphExport, mapGraphExportCsv } from "../lib/networkMapExport";

const graph: MapGraph = { scope: { si: { id: "si-1", name: "Production", description: "", parent_id: null } }, mode: "network", nodes: [], links: [], truncated: true, next_offset: 500 };

describe("network map exports", () => {
  it("exports only the supplied filtered records in deterministic order with pagination context", () => {
    const nodes: MapNode[] = [
      { id: "device:b", kind: "device", name: "Équipement cœur", provenance: "OBSERVED", source: "LLDP", observed_at: "2026-12-03T10:00:00Z", confidence: 0.9 },
      { id: "device:a", kind: "device", name: "Firewall", provenance: "DECLARED", source: "Operator" },
    ];
    const links: MapLink[] = [{ id: "link:1", source_device_id: "a", target_device_id: "b", link_type: "network", provenance: "OBSERVED", source: "LLDP", observed_at: "2026-12-03T10:00:00Z", confidence: 0.9, description: "neighbor" }];
    const result = createMapGraphExport(graph, nodes, links, { si: "Production", zone: "", group: "", objectType: "device", provenance: "OBSERVED", exposure: "all", search: "router" });

    expect(result.nodes.map((node) => node.id)).toEqual(["device:a", "device:b"]);
    expect(result.links).toEqual(links);
    expect(result.pagination).toEqual({ truncated: true, next_offset: 500, loaded_nodes: 2, loaded_links: 1 });
    expect(result.nodes[1]).toMatchObject({ source: "LLDP", observed_at: "2026-12-03T10:00:00Z", confidence: 0.9 });
  });

  it("quotes Unicode and CSV-special values and neutralizes spreadsheet formulas", () => {
    const node: MapNode = { id: "host:1", kind: "host", name: '=HYPERLINK("https://example.test")', value: "hôte, 東京" };
    const result = createMapGraphExport({ ...graph, truncated: false, next_offset: null }, [node], [], { si: "Production", zone: "", group: "", objectType: "host", provenance: "all", exposure: "all", search: "" });
    const csv = mapGraphExportCsv(result);

    expect(csv).toContain("\r\nmetadata,");
    expect(csv).toContain("'" + '=HYPERLINK(""https://example.test"")');
    expect(csv).toContain('"hôte, 東京"');
    expect(csv).toContain('""truncated"":false');
  });
});
