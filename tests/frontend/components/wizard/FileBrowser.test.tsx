import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
import "@/i18n";
import { useState } from "react";
import { Modal } from "@/components/common/Modal";

import type { BrowseResult } from "@/api/types";
import type { FavouriteDir } from "@/api/settings";

/**
 * The browse dialog's favourites, end to end through the component.
 *
 * The feature was already built and already persisted when a user reported it
 * missing — because the only way to find it was a bare `☆` glyph, and the list
 * that would have explained it stayed hidden until you had already used it.
 * So the assertions here are mostly about DISCOVERABILITY: that the section is
 * on screen before there is anything in it, and that the toggle says what it
 * does.
 */

const api = vi.hoisted(() => ({
  getFavourites: vi.fn(),
  getLastDir: vi.fn(),
  addFavourite: vi.fn(),
  removeFavourite: vi.fn(),
  setLastDir: vi.fn(),
}));
vi.mock("@/api/settings", () => api);

const client = vi.hoisted(() => ({ browsePath: vi.fn() }));
// PARTIAL: the browse call is the only thing under test; `client.ts` also
// exports `request`/`ApiError`, which the modules below import for real.
vi.mock("@/api/client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/client")>()),
  browsePath: client.browsePath,
}));

const { FileBrowser } = await import("@/components/wizard/FileBrowser");
const { useBrowserStore } = await import("@/stores/browser-store");

const HOME = "/Users/analyst";
const DUMPS = "/data/dumps";

function listing(current: string, entries: BrowseResult["entries"] = []): BrowseResult {
  return { current, parent: "/", entries } as BrowseResult;
}

function fav(path: string, label = path.split("/").pop() ?? path): FavouriteDir {
  return { path, label, added_at: 1 };
}

function open(onSelect = vi.fn()) {
  render(<FileBrowser onSelect={onSelect} onClose={vi.fn()} />);
  return onSelect;
}

beforeEach(() => {
  useBrowserStore.setState({
    favourites: [],
    lastDir: null,
    loaded: false,
    loading: false,
    error: null,
  });
  api.getFavourites.mockResolvedValue([]);
  api.getLastDir.mockResolvedValue(null);
  api.addFavourite.mockResolvedValue([]);
  api.removeFavourite.mockResolvedValue([]);
  api.setLastDir.mockResolvedValue(null);
  client.browsePath.mockImplementation(async (path?: string) => listing(path ?? HOME));
  localStorage.clear();
});

afterEach(() => {
  vi.clearAllMocks();
});

describe("FileBrowser favourites discoverability", () => {
  it("shows the Favourites section before anything is saved", async () => {
    open();

    const empty = await screen.findByTestId("file-browser-favourites-empty");
    expect(empty).toHaveTextContent(/No favourites yet/i);
    expect(screen.getByTestId("file-browser-favourites")).toBeInTheDocument();
  });

  it("labels the toggle in words, not just a glyph", async () => {
    open();

    const toggle = await screen.findByTestId("file-browser-favourite-toggle");
    await waitFor(() => expect(toggle).toBeEnabled());
    expect(toggle).toHaveTextContent("Favourite");
    expect(toggle).toHaveAttribute("aria-pressed", "false");
  });

  it("reflects a folder that is already saved", async () => {
    api.getFavourites.mockResolvedValue([fav(HOME, "home")]);
    open();

    const toggle = await screen.findByTestId("file-browser-favourite-toggle");
    await waitFor(() => expect(toggle).toHaveAttribute("aria-pressed", "true"));
    expect(toggle).toHaveTextContent("Favourited");
  });
});

describe("FileBrowser favourites actions", () => {
  it("saves the folder it is standing in", async () => {
    api.addFavourite.mockResolvedValue([fav(HOME, "analyst")]);
    open();

    const toggle = await screen.findByTestId("file-browser-favourite-toggle");
    await waitFor(() => expect(toggle).toBeEnabled());
    fireEvent.click(toggle);

    await waitFor(() => expect(api.addFavourite).toHaveBeenCalledWith(HOME, undefined));
    expect(await screen.findByTestId("file-browser-favourite")).toHaveTextContent(
      "analyst",
    );
  });

  it("un-saves it on a second press", async () => {
    api.getFavourites.mockResolvedValue([fav(HOME, "analyst")]);
    open();

    const toggle = await screen.findByTestId("file-browser-favourite-toggle");
    await waitFor(() => expect(toggle).toHaveAttribute("aria-pressed", "true"));
    fireEvent.click(toggle);

    await waitFor(() => expect(api.removeFavourite).toHaveBeenCalledWith(HOME));
  });

  it("navigates to a saved folder when it is clicked", async () => {
    api.getFavourites.mockResolvedValue([fav(DUMPS, "corpus")]);
    open();

    const row = await screen.findByTestId("file-browser-favourite");
    fireEvent.click(screen.getByTestId("file-browser-favourite-open"));

    await waitFor(() => expect(client.browsePath).toHaveBeenCalledWith(DUMPS, false, false, expect.any(AbortSignal)));
    expect(row).toHaveTextContent(DUMPS);
  });

  it("removes a saved folder from the list", async () => {
    api.getFavourites.mockResolvedValue([fav(DUMPS, "corpus")]);
    open();

    await screen.findByTestId("file-browser-favourite");
    fireEvent.click(screen.getByTestId("file-browser-favourite-remove"));

    await waitFor(() => expect(api.removeFavourite).toHaveBeenCalledWith(DUMPS));
  });
});

describe("FileBrowser reopens where it was", () => {
  it("opens on the remembered directory instead of home", async () => {
    api.getLastDir.mockResolvedValue(DUMPS);
    open();

    await waitFor(() => expect(client.browsePath).toHaveBeenCalledWith(DUMPS, false, false, expect.any(AbortSignal)));
    // Not the server default: that is the whole point.
    expect(client.browsePath).not.toHaveBeenCalledWith(undefined, false, false, expect.any(AbortSignal));
  });

  /**
   * The remembered directory can have been deleted or unmounted since. Without
   * the fallback the dialog would open empty, showing an error and offering no
   * way onwards.
   */
  it("falls back to home when the remembered directory is gone", async () => {
    api.getLastDir.mockResolvedValue("/gone");
    client.browsePath.mockImplementation(async (path?: string) =>
      path === "/gone"
        ? ({ error: "Path does not exist", entries: [] } as unknown as BrowseResult)
        : listing(HOME),
    );
    open();

    await waitFor(() => expect(client.browsePath).toHaveBeenCalledWith(undefined, false, false, expect.any(AbortSignal)));
    await waitFor(() =>
      expect(screen.getByTestId("file-browser-path")).toHaveValue(HOME),
    );
  });

  it("remembers the directory that was selected", async () => {
    const onSelect = open();

    await waitFor(() => expect(client.browsePath).toHaveBeenCalled());
    fireEvent.click(await screen.findByRole("button", { name: "Select This Directory" }));

    expect(onSelect).toHaveBeenCalledWith(HOME);
    expect(api.setLastDir).toHaveBeenCalledWith(HOME);
  });

  /**
   * A backend that cannot answer must cost the favourites, never the dialog.
   */
  it("still browses when the favourites call fails", async () => {
    api.getFavourites.mockRejectedValue(new Error("backend down"));
    open();

    await waitFor(() => expect(client.browsePath).toHaveBeenCalled());
    expect(await screen.findByTestId("file-browser")).toBeInTheDocument();
  });
});

it("closes just the nested browser on Escape and restores its launch button focus", async () => {
  const onCloseParent = vi.fn();
  function Parent() {
    const [openBrowser, setOpenBrowser] = useState(false);
    return <>
      <Modal title="Storage" onClose={onCloseParent}>
        <button type="button" onClick={() => setOpenBrowser(true)}>Choose folder</button>
      </Modal>
      {openBrowser && <FileBrowser directoriesOnly onSelect={vi.fn()} onClose={() => setOpenBrowser(false)} />}
    </>;
  }
  render(<Parent />);
  const launch = screen.getByRole("button", { name: "Choose folder" });
  launch.focus();
  fireEvent.click(launch);
  const browser = screen.getByTestId("file-browser");
  await waitFor(() => expect(within(browser).getByRole("button", { name: "Select This Directory" })).toBeEnabled());
  const close = within(browser).getByRole("button", { name: "Close" });
  expect(close).toHaveFocus();
  fireEvent.keyDown(close, { key: "Escape" });
  expect(screen.queryByTestId("file-browser")).toBeNull();
  expect(screen.getByRole("dialog", { name: "Storage" })).toBeInTheDocument();
  expect(onCloseParent).not.toHaveBeenCalled();
  expect(launch).toHaveFocus();
});

/**
 * Out-of-order browse replies (Playwright, 00-first-use-upload-dir under load).
 *
 * The opening browse (home) and a user-started browse (a typed path) race. If
 * the OLDER home reply lands last it must not overwrite the folder on screen —
 * otherwise "Select This Directory" saves home.
 */
describe("FileBrowser superseded browse replies", () => {
  type Deferred = { resolve: (r: BrowseResult) => void; reject: (e: unknown) => void };

  /** Each browsePath call parks until the test settles it, keyed by path. */
  function deferBrowses(): Map<string, Deferred> {
    const pending = new Map<string, Deferred>();
    client.browsePath.mockImplementation(
      (path?: string) =>
        new Promise<BrowseResult>((resolve, reject) => {
          pending.set(path ?? HOME, { resolve, reject });
        }),
    );
    return pending;
  }

  async function navigateByTyping(path: string) {
    const bar = await screen.findByTestId("file-browser-path");
    fireEvent.focus(bar);
    fireEvent.change(bar, { target: { value: path } });
    fireEvent.keyDown(bar, { key: "Enter" });
  }

  async function startRace(): Promise<Map<string, Deferred>> {
    const pending = deferBrowses();
    open();
    await waitFor(() => expect(pending.has(HOME)).toBe(true));
    await navigateByTyping(DUMPS);
    await waitFor(() => expect(pending.has(DUMPS)).toBe(true));
    return pending;
  }

  it("keeps the targeted folder when the older home reply arrives last", async () => {
    const onSelect = vi.fn();
    const pending = deferBrowses();
    render(<FileBrowser onSelect={onSelect} onClose={vi.fn()} />);
    await waitFor(() => expect(pending.has(HOME)).toBe(true));
    await navigateByTyping(DUMPS);
    await waitFor(() => expect(pending.has(DUMPS)).toBe(true));

    pending.get(DUMPS)!.resolve(listing(DUMPS));
    await waitFor(() => expect(screen.getByTestId("file-browser-path")).toHaveValue(DUMPS));
    pending.get(HOME)!.resolve(listing(HOME));
    // Let the stale reply's continuation run before asserting it changed nothing.
    await new Promise((r) => setTimeout(r, 0));

    expect(screen.getByTestId("file-browser-path")).toHaveValue(DUMPS);
    fireEvent.click(screen.getByRole("button", { name: "Select This Directory" }));
    expect(onSelect).toHaveBeenCalledWith(DUMPS);
  });

  it("does not surface an error from a superseded request", async () => {
    const pending = await startRace();

    pending.get(DUMPS)!.resolve(listing(DUMPS));
    await waitFor(() => expect(screen.getByTestId("file-browser-path")).toHaveValue(DUMPS));
    pending.get(HOME)!.reject(new Error("network down"));
    await new Promise((r) => setTimeout(r, 0));

    expect(screen.queryByText(/could not|error/i)).not.toBeInTheDocument();
    expect(screen.getByTestId("file-browser-path")).toHaveValue(DUMPS);
  });

  it("ignores a superseded reply carrying a server error", async () => {
    const pending = await startRace();

    pending.get(DUMPS)!.resolve(listing(DUMPS));
    await waitFor(() => expect(screen.getByTestId("file-browser-path")).toHaveValue(DUMPS));
    pending.get(HOME)!.resolve({ ...listing(HOME), error: "stale-home-error" } as BrowseResult);
    await new Promise((r) => setTimeout(r, 0));

    expect(screen.queryByText("stale-home-error")).not.toBeInTheDocument();
  });

  it("keeps a path typed while the opening browse was in flight, so Enter still browses it", async () => {
    const pending = deferBrowses();
    open();
    await waitFor(() => expect(pending.has(HOME)).toBe(true));
    const bar = await screen.findByTestId("file-browser-path");
    fireEvent.focus(bar);
    fireEvent.change(bar, { target: { value: DUMPS } });

    pending.get(HOME)!.resolve(listing(HOME));
    // The home listing rendering proves the reply was applied before Enter.
    await waitFor(() => expect(screen.getByRole("button", { name: "Select This Directory" })).toBeEnabled());
    expect(bar).toHaveValue(DUMPS);

    fireEvent.keyDown(bar, { key: "Enter" });
    await waitFor(() => expect(pending.has(DUMPS)).toBe(true));
  });

  it("still applies the home reply when it is the newest request", async () => {
    const pending = deferBrowses();
    open();
    await waitFor(() => expect(pending.has(HOME)).toBe(true));
    pending.get(HOME)!.resolve(listing(HOME));

    await waitFor(() => expect(screen.getByTestId("file-browser-path")).toHaveValue(HOME));
  });

  it("drops a reply that lands after the dialog unmounted", async () => {
    const pending = deferBrowses();
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const { unmount } = render(<FileBrowser onSelect={vi.fn()} onClose={vi.fn()} />);
    await waitFor(() => expect(pending.has(HOME)).toBe(true));
    unmount();

    pending.get(HOME)!.resolve(listing(HOME));
    await new Promise((r) => setTimeout(r, 0));

    expect(errorSpy).not.toHaveBeenCalled();
    errorSpy.mockRestore();
  });
});

it("commits the sort only on success and retries a failed sort", async () => {
  open();
  const size = await screen.findByRole("button", { name: "Size" });
  client.browsePath.mockRejectedValueOnce(new Error("offline"));
  fireEvent.click(size);
  const retry = await screen.findByRole("button", { name: "Retry sort" });
  expect(size).toHaveAttribute("aria-pressed", "false");
  fireEvent.click(retry);
  await waitFor(() => expect(size).toHaveAttribute("aria-description", "descending"));
  expect(size).toHaveAttribute("aria-pressed", "true");
  expect(client.browsePath).toHaveBeenLastCalledWith(HOME, false, false, expect.any(AbortSignal), {
    by: "size", order: "desc",
  });
  fireEvent.click(size);
  await waitFor(() => expect(size).toHaveAttribute("aria-description", "ascending"));
  fireEvent.click(screen.getByRole("button", { name: /Parent directory/ }));
  await waitFor(() => expect(client.browsePath).toHaveBeenLastCalledWith("/", false, false,
    expect.any(AbortSignal), { by: "size", order: "asc" }));
});
