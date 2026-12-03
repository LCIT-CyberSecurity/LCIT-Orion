// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "../test-utils";
import { afterEach, describe, expect, it, vi } from "vitest";
import Targets from "../pages/Targets";
import { I18nProvider } from "../i18n";
import { MemoryRouter } from "react-router-dom";

const calls: { params?: Record<string, string | boolean> }[] = [];
const all = Array.from({ length: 205 }, (_, i) => ({
  id: `target-${i}`, name: "", value: `host-${String(i).padStart(3, "0")}.example.org`, kind: "fqdn", ports: "", description: "",
  owner_id: "u1", tags: [], si_ids: [], dns: null,
}));
vi.mock("../auth/AuthContext", () => ({ useAuth: () => ({ user: { id: "u1" }, atLeast: () => true }) }));
vi.mock("../api/client", async (original) => ({
  ...(await original<typeof import("../api/client")>()),
  api: vi.fn(async (path: string, options: { params?: Record<string, string | boolean> } = {}) => {
    if (path === "/targets/page") {
      calls.push({ params: options.params });
      const q = String(options.params?.q ?? "").toLowerCase();
      const targetId = options.params?.target_id;
      const filtered = targetId ? all.filter((item) => item.id === targetId) : q ? all.filter((item) => item.value.includes(q)) : all;
      const offset = Number(options.params?.offset ?? 0);
      const limit = Number(options.params?.limit ?? 100);
      return { items: filtered.slice(offset, offset + limit), total: filtered.length, limit, offset };
    }
    if (path === "/target-groups" || path === "/information-systems" || path === "/tags") return [];
    return [];
  }),
}));

afterEach(() => { cleanup(); localStorage.clear(); calls.length = 0; });

describe("Targets: server-side pagination", () => {
  it("loads stable pages, debounces search and clears filters", async () => {
    render(<MemoryRouter><I18nProvider initial="en"><Targets /></I18nProvider></MemoryRouter>);
    await screen.findByText("host-000.example.org");
    expect(screen.getByText("205 targets")).toBeInTheDocument();
    expect(screen.getByText("Page 1 of 3")).toBeInTheDocument();
    expect(screen.queryByText("host-100.example.org")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await screen.findByText("host-100.example.org");
    expect(screen.queryByText("host-000.example.org")).not.toBeInTheDocument();
    expect(screen.getByText("Page 2 of 3")).toBeInTheDocument();

    fireEvent.change(screen.getByRole("textbox", { name: "Search" }), { target: { value: "host-200" } });
    await waitFor(() => expect(calls.at(-1)?.params?.q).toBe("host-200"), { timeout: 1500 });
    await screen.findByText("host-200.example.org");
    expect(screen.getByText("1 targets")).toBeInTheDocument();
    fireEvent.change(screen.getByRole("combobox", { name: "Export format" }), { target: { value: "csv" } });
    expect(screen.getByRole("link", { name: "Export" })).toHaveAttribute("href", "/api/targets-export?format=csv&q=host-200");
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    await waitFor(() => expect(calls.at(-1)?.params?.q).toBe(""));
    await screen.findByText("205 targets");
  }, 10000);

  it("saves only bounded account-local filters and restores them", async () => {
    render(<MemoryRouter><I18nProvider initial="en"><Targets /></I18nProvider></MemoryRouter>);
    await screen.findByText("host-000.example.org");
    fireEvent.change(screen.getByRole("textbox", { name: "Search" }), { target: { value: "host-200" } });
    fireEvent.click(screen.getByRole("checkbox", { name: "Only mine" }));
    fireEvent.change(screen.getByRole("textbox", { name: "View name" }), { target: { value: "My DNS assets" } });
    fireEvent.click(screen.getByRole("button", { name: "Save current" }));
    await waitFor(() => expect((screen.getByRole("combobox", { name: "Saved views" }) as HTMLSelectElement).value).not.toBe(""));
    const stored = localStorage.getItem("orion.saved-inventory-views.v1.u1");
    expect(stored).toContain("My DNS assets");
    expect(stored).not.toContain("host-200");
    fireEvent.click(screen.getByRole("checkbox", { name: "Only mine" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    await waitFor(() => expect(calls.at(-1)?.params?.mine).toBe(true));
  }, 10000);
});
