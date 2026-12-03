export type InventoryTab = "targets" | "services" | "crypto-posture" | "groups" | "dns" | "si" | "tags";
export interface InventoryFilters { tab: InventoryTab; tag: string; si: string; mine: boolean; origin: "" | "dns" }
export interface SavedInventoryView { id: string; name: string; filters: InventoryFilters }

const VERSION = 1;
const MAX_VIEWS = 20;
const MAX_VALUE = 160;
const TABS = new Set<InventoryTab>(["targets", "services", "crypto-posture", "groups", "dns", "si", "tags"]);
const storageKey = (userId: string) => `orion.saved-inventory-views.v1.${encodeURIComponent(userId)}`;

function validFilters(value: unknown): value is InventoryFilters {
  if (!value || typeof value !== "object") return false;
  const filters = value as Record<string, unknown>;
  return TABS.has(filters.tab as InventoryTab) && typeof filters.tag === "string" && filters.tag.length <= MAX_VALUE
    && typeof filters.si === "string" && filters.si.length <= MAX_VALUE && typeof filters.mine === "boolean"
    && (filters.origin === "" || filters.origin === "dns");
}

export function parseSavedInventoryViews(raw: string | null): SavedInventoryView[] {
  if (!raw || raw.length > 100_000) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || (parsed as { version?: unknown }).version !== VERSION
      || !Array.isArray((parsed as { views?: unknown }).views)) return [];
    return (parsed as { views: unknown[] }).views.slice(0, MAX_VIEWS).flatMap((value): SavedInventoryView[] => {
      if (!value || typeof value !== "object") return [];
      const view = value as Record<string, unknown>;
      if (typeof view.id !== "string" || view.id.length > 80 || typeof view.name !== "string"
        || !view.name.trim() || view.name.length > 80 || !validFilters(view.filters)) return [];
      return [{ id: view.id, name: view.name.trim(), filters: view.filters }];
    });
  } catch { return []; }
}

export function loadSavedInventoryViews(userId: string): SavedInventoryView[] {
  if (!userId || userId.length > MAX_VALUE) return [];
  try { return parseSavedInventoryViews(window.localStorage.getItem(storageKey(userId))); } catch { return []; }
}

export function saveInventoryView(userId: string, name: string, filters: InventoryFilters): SavedInventoryView[] | null {
  const cleanName = name.trim();
  if (!userId || userId.length > MAX_VALUE || !cleanName || cleanName.length > 80 || !validFilters(filters)) return null;
  const current = loadSavedInventoryViews(userId);
  if (current.length >= MAX_VIEWS) return null;
  const id = typeof crypto !== "undefined" && "randomUUID" in crypto ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  const next = [...current, { id, name: cleanName, filters }];
  try { window.localStorage.setItem(storageKey(userId), JSON.stringify({ version: VERSION, views: next })); return next; }
  catch { return null; }
}

export function removeInventoryView(userId: string, id: string): SavedInventoryView[] | null {
  if (!userId || userId.length > MAX_VALUE) return null;
  const next = loadSavedInventoryViews(userId).filter((view) => view.id !== id);
  try { window.localStorage.setItem(storageKey(userId), JSON.stringify({ version: VERSION, views: next })); return next; }
  catch { return null; }
}
