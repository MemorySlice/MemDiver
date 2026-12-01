import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

const download = vi.hoisted(() => ({ downloadJsonFile: vi.fn() }));
vi.mock("@/utils/download", async (orig) => ({ ...(await orig<typeof import("@/utils/download")>()), ...download }));

const { StructureList } = await import("@/components/structures/StructureList");

const ENTRY = {
  name: "my_struct", protocol: "tls", description: "", total_size: 8, field_count: 2, tags: [], user_defined: true,
};

type Route = { status: number; body: string };
let routes: Record<string, Route>;
const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
  const route = routes[`${init?.method ?? "GET"} ${url}`] ?? { status: 404, body: "{}" };
  return new Response(route.body, { status: route.status });
});

const ok = (body: unknown): Route => ({ status: 200, body: JSON.stringify(body) });

beforeEach(() => {
  routes = { "GET /api/structures/list": ok([ENTRY]) };
  fetchMock.mockClear();
  download.downloadJsonFile.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => vi.unstubAllGlobals());

describe("StructureList requests", () => {
  it("lists the structures the server returns", async () => {
    render(<StructureList />);
    expect(await screen.findByText("my_struct")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith("/api/structures/list", expect.anything());
  });

  it("shows the load-failed alert on a server error", async () => {
    routes["GET /api/structures/list"] = { status: 500, body: '{"detail":"boom"}' };
    render(<StructureList />);
    expect(await screen.findByText("Could not load the structure library.")).toBeInTheDocument();
    expect(screen.queryByText("boom")).not.toBeInTheDocument();
  });

  it("shows the load-failed alert on an empty list body", async () => {
    routes["GET /api/structures/list"] = { status: 200, body: "" };
    render(<StructureList />);
    expect(await screen.findByText("Could not load the structure library.")).toBeInTheDocument();
  });

  it("exports the parsed structure as JSON", async () => {
    routes["GET /api/structures/my_struct/export"] = ok({ name: "my_struct", fields: [] });
    render(<StructureList />);
    fireEvent.click(await screen.findByText("Export JSON"));
    await vi.waitFor(() => expect(download.downloadJsonFile).toHaveBeenCalledWith(
      { name: "my_struct", fields: [] }, "my_struct.json"));
  });

  it("shows the export-failed alert on a server error", async () => {
    routes["GET /api/structures/my_struct/export"] = { status: 500, body: "nope" };
    render(<StructureList />);
    fireEvent.click(await screen.findByText("Export JSON"));
    expect(await screen.findByText("Could not export the structure.")).toBeInTheDocument();
    expect(download.downloadJsonFile).not.toHaveBeenCalled();
  });

  it("deletes then reloads on success", async () => {
    routes["DELETE /api/structures/my_struct"] = ok({ deleted: "my_struct" });
    render(<StructureList />);
    fireEvent.click(await screen.findByText("Delete"));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Delete" }));
    await vi.waitFor(() => expect(fetchMock.mock.calls.filter(([u]) => u === "/api/structures/list")).toHaveLength(2));
    expect(screen.queryByText("Could not delete the structure.")).not.toBeInTheDocument();
  });

  it("shows the delete-failed alert on a server error", async () => {
    routes["DELETE /api/structures/my_struct"] = { status: 403, body: '{"detail":"Built-in"}' };
    render(<StructureList />);
    fireEvent.click(await screen.findByText("Delete"));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Delete" }));
    expect(await screen.findByText("Could not delete the structure.")).toBeInTheDocument();
  });
});
