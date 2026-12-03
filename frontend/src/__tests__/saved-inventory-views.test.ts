// @vitest-environment jsdom
import { afterEach, expect, it } from "vitest";
import { loadSavedInventoryViews, parseSavedInventoryViews, removeInventoryView, saveInventoryView, type InventoryFilters, type SavedInventoryView } from "../lib/savedInventoryViews";

const filters: InventoryFilters = { tab: "targets", tag: "production", si: "si-1", mine: true, origin: "dns" };
afterEach(() => localStorage.clear());

it("keeps saved filter views namespaced by user and supports apply data and deletion", () => {
  const first = saveInventoryView("user-1", "DNS production", filters);
  expect(first).toHaveLength(1);
  expect(loadSavedInventoryViews("user-1")[0]).toMatchObject({ name: "DNS production", filters });
  expect(loadSavedInventoryViews("user-2")).toEqual([]);
  expect(removeInventoryView("user-1", first![0].id)).toEqual([]);
});

it("rejects blank and oversized names and safely ignores malformed or old stored data", () => {
  expect(saveInventoryView("user-1", "  ", filters)).toBeNull();
  expect(saveInventoryView("user-1", "x".repeat(81), filters)).toBeNull();
  expect(parseSavedInventoryViews("not-json")).toEqual([]);
  expect(parseSavedInventoryViews(JSON.stringify({ version: 99, views: [{ name: "stale" }] }))).toEqual([]);
  expect(parseSavedInventoryViews(JSON.stringify({ version: 1, views: [{ id: "x", name: "bad", filters: { ...filters, mine: "yes" } }] }))).toEqual([]);
});

it("enforces the local view count bound", () => {
  let views: SavedInventoryView[] = [];
  for (let i = 0; i < 20; i++) views = saveInventoryView("user-1", `view ${i}`, filters)!;
  expect(views).toHaveLength(20);
  expect(saveInventoryView("user-1", "view 21", filters)).toBeNull();
});
