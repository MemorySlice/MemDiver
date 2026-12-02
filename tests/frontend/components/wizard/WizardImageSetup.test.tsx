import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { ImageProbe } from "@/api/image";

type Pending = { path: string; banners: boolean; resolve: (p: ImageProbe) => void; reject: (e: Error) => void };
const pending = vi.hoisted(() => [] as Pending[]);
const startOpen = vi.hoisted(() => vi.fn(async () => ({ task_id: "tv", status: "pending" })));
const validateIsf = vi.hoisted(() => vi.fn());
vi.mock("@/api/image", async (orig) => ({
  ...(await orig<typeof import("@/api/image")>()),
  startOpenViewJob: startOpen,
  validateImageIsf: validateIsf,
  startProfileJob: vi.fn(async () => ({ task_id: "tp", status: "pending" })),
  probeImage: vi.fn((path: string, banners: boolean) => new Promise<ImageProbe>((resolve, reject) => {
    pending.push({ path, banners, resolve, reject });
  })),
}));

type TaskCallbacks = Record<string, (...args: unknown[]) => void>;
const ws = vi.hoisted(() => ({ calls: [] as { taskId: string | null; cbs: TaskCallbacks }[] }));
vi.mock("@/hooks/useTaskProgress", () => ({
  useTaskProgress: (taskId: string | null, cbs: TaskCallbacks) => { ws.calls.push({ taskId, cbs }); },
}));

const { useImageStore } = await import("@/stores/image-store");
const { WizardImageSetup } = await import("@/components/wizard/WizardImageSetup");

const probe = (path: string, size: number, banner?: string): ImageProbe => ({
  image: path, size, image_sha256: null, profile: { status: "unknown" },
  physical_layer_chain: ["LiME"], versions: {}, ...(banner ? { banners: [banner] } : {}),
} as ImageProbe);

const settle = async (index: number, how: ImageProbe | Error) => {
  await act(async () => {
    if (how instanceof Error) pending[index].reject(how);
    else pending[index].resolve(how);
  });
};

beforeEach(() => {
  pending.length = 0;
  ws.calls.length = 0;
  validateIsf.mockReset();
  startOpen.mockClear();
  useImageStore.getState().reset();
});

const explicitProbe = (isf: string) => ({
  ...probe("/a.lime", 4096), profile: { status: "found", origin: "explicit", isf, os_family: "linux" },
}) satisfies ImageProbe;

const replaceIsf = (value: string) => {
  fireEvent.change(screen.getByLabelText(/ISF file/i), { target: { value } });
  fireEvent.click(screen.getByRole("button", { name: /apply/i }));
};

describe("WizardImageSetup probe card", () => {
  it("drops the previous image's card the moment the image changes, then shows the new one", async () => {
    const view = render(<WizardImageSetup path="/a.lime" step="Kernel profile" />);
    await settle(0, probe("/a.lime", 4096));
    expect(screen.getByTestId("probe-size")).toHaveTextContent("4");
    view.rerender(<WizardImageSetup path="/b.lime" step="Kernel profile" />);
    expect(screen.queryByTestId("image-probe-card")).not.toBeInTheDocument();
    expect(pending.at(-1)?.path).toBe("/b.lime");
    await settle(pending.length - 1, probe("/b.lime", 8192));
    expect(screen.getByTestId("probe-size")).toHaveTextContent("8");
  });

  it("clears a probe error when the image changes and ignores the stale image's late answer", async () => {
    const view = render(<WizardImageSetup path="/a.lime" step="Kernel profile" />);
    await settle(0, new Error("probe failed"));
    expect(screen.getByRole("alert")).toHaveTextContent("probe failed");
    view.rerender(<WizardImageSetup path="/b.lime" step="Kernel profile" />);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    const stale = pending.findIndex((p) => p.path === "/a.lime");
    await settle(stale, probe("/a.lime", 4096));
    expect(screen.queryByTestId("image-probe-card")).not.toBeInTheDocument();
  });

  it("waits for a fresh result when returning to an earlier image", async () => {
    const view = render(<WizardImageSetup path="/a.lime" step="Kernel profile" />);
    await settle(0, probe("/a.lime", 4096));
    expect(screen.getByTestId("probe-size")).toHaveTextContent("4");
    view.rerender(<WizardImageSetup path="/b.lime" step="Kernel profile" />);
    view.rerender(<WizardImageSetup path="/a.lime" step="Kernel profile" />);
    expect(screen.queryByTestId("image-probe-card")).not.toBeInTheDocument();

    await settle(1, probe("/b.lime", 8192));
    expect(screen.queryByTestId("image-probe-card")).not.toBeInTheDocument();
    await settle(2, probe("/a.lime", 16384));
    expect(screen.getByTestId("probe-size")).toHaveTextContent("16");
  });

  it("re-probes with banners on request and replaces the card with the banner answer", async () => {
    render(<WizardImageSetup path="/a.lime" step="Kernel profile" />);
    await settle(0, probe("/a.lime", 4096));
    fireEvent.click(screen.getByRole("button", { name: /banner/i }));
    expect(screen.queryByTestId("image-probe-card")).not.toBeInTheDocument();
    const withBanners = pending.findIndex((p) => p.banners);
    expect(withBanners).toBeGreaterThan(0);
    await settle(withBanners, probe("/a.lime", 4096, "Linux version 6.1"));
    expect(screen.getByTestId("probe-banner")).toHaveTextContent("Linux version 6.1");
  });
});

describe("WizardImageSetup profile result", () => {
  it("re-probes after a found profile so the card shows it, and stores the resolved profile path", async () => {
    render(<WizardImageSetup path="/a.lime" step="Kernel profile" />);
    await settle(0, probe("/a.lime", 4096));
    expect(screen.getByTestId("probe-profile")).toHaveTextContent("Not resolved yet");
    fireEvent.click(screen.getByRole("button", { name: /find or build/i }));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "tp")).toBe(true));
    const found = { status: "found", isf: "/cache/k.isf.json", origin: "pakunoda", image: "/a.lime", image_sha256: "abc123" };
    act(() => [...ws.calls].reverse().find((c) => c.taskId === "tp")!.cbs.onDone({ extra: found }));
    await waitFor(() => expect(pending.length).toBe(2));
    await settle(1, {
      ...probe("/a.lime", 4096, "Linux version 6.8"), image_sha256: "abc123",
      profile: { status: "found", origin: "pakunoda", isf: "/cache/k.isf.json" },
    } as ImageProbe);
    expect(screen.getByTestId("probe-profile")).toHaveTextContent("Found (pakunoda)");
    expect(screen.getByTestId("probe-sha")).toHaveTextContent("abc123");
    expect(screen.getByTestId("probe-banner")).toHaveTextContent("Linux version 6.8");
    expect(useImageStore.getState().probes["/a.lime"]?.profile.status).toBe("found");
  });

  it("validates a relative ISF and advances using the resolved path", async () => {
    const advance = vi.fn();
    const status = vi.fn();
    const name = "ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.isf.json";
    const typedPath = `symbols/linux/${name}`;
    const resolved = `/repo/${typedPath}`;
    validateIsf.mockResolvedValue(explicitProbe(resolved));
    const view = render(<WizardImageSetup path="/a.lime" step="Kernel profile" onAdvance={advance} onProfileChange={status} />);
    await settle(0, probe("/a.lime", 4096));
    replaceIsf(typedPath);
    expect(screen.getByText("Checking ISF…")).toBeInTheDocument();
    await waitFor(() => expect(advance).toHaveBeenCalledOnce());
    expect(validateIsf).toHaveBeenCalledWith("/a.lime", typedPath, expect.any(AbortSignal));
    expect(status).toHaveBeenLastCalledWith({ status: "applied", path: resolved, draft: false });
    view.rerender(<WizardImageSetup path="/a.lime" step="View" />);
    expect(screen.getByRole("radio", { name: /Kernel view/ })).toBeChecked();
    fireEvent.click(screen.getByRole("button", { name: "Open kernel view" }));
    await waitFor(() => expect(startOpen).toHaveBeenCalledWith(expect.objectContaining({ isf: resolved })));
  });

  it("keeps the previous verified ISF after a failed replacement and discards the edit", async () => {
    const advance = vi.fn();
    const status = vi.fn();
    const view = render(<WizardImageSetup path="/a.lime" step="Kernel profile" onAdvance={advance} onProfileChange={status} />);
    validateIsf.mockResolvedValueOnce(explicitProbe("/repo/original.json"))
      .mockRejectedValueOnce(new Error("ISF file not found: /invalid.json"));
    replaceIsf("original.json");
    await waitFor(() => expect(advance).toHaveBeenCalledOnce());
    replaceIsf("/invalid.json");
    expect(await screen.findByRole("alert")).toHaveTextContent("ISF file not found: /invalid.json");
    expect(screen.getByLabelText(/ISF file/i)).toHaveAttribute("aria-invalid", "true");
    expect(advance).toHaveBeenCalledOnce();
    expect(status).toHaveBeenLastCalledWith({ status: "failed", path: "/repo/original.json", draft: true });
    fireEvent.click(screen.getByRole("button", { name: "Discard path edit" }));
    expect(screen.getByLabelText(/ISF file/i)).toHaveValue("original.json");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(status).toHaveBeenLastCalledWith({ status: "applied", path: "/repo/original.json", draft: false });
    view.rerender(<WizardImageSetup path="/a.lime" step="Select Data" />);
    view.rerender(<WizardImageSetup path="/a.lime" step="Kernel profile" />);
    expect(screen.getByLabelText(/ISF file/i)).toHaveValue("original.json");
  });

  it("ignores a validation response after leaving the profile step", async () => {
    const advance = vi.fn();
    let finish!: (value: ImageProbe) => void;
    validateIsf.mockImplementation(() => new Promise<ImageProbe>((resolve) => { finish = resolve; }));
    const view = render(<WizardImageSetup path="/a.lime" step="Kernel profile" onAdvance={advance} />);
    replaceIsf("original.json");
    view.rerender(<WizardImageSetup path="/a.lime" step="Select Data" onAdvance={advance} />);
    expect(validateIsf.mock.calls[0][2].aborted).toBe(true);
    await act(async () => finish(explicitProbe("/repo/original.json")));
    expect(advance).not.toHaveBeenCalled();
    view.rerender(<WizardImageSetup path="/a.lime" step="Kernel profile" onAdvance={advance} />);
    expect(screen.getByLabelText(/ISF file/i)).toHaveValue("original.json");
    expect(screen.getByRole("button", { name: /apply/i })).toBeEnabled();
  });
});

describe("WizardImageSetup view step for a non-Linux profile", () => {
  const found = (os_family: string) => ({ ...probe("/w.raw", 4096), image_sha256: "ab",
    profile: { status: "found", isf: "/sym/k.json.xz", origin: "explicit", os_family } } as ImageProbe);

  it("offers only the image view and opens it with the Windows ISF", async () => {
    render(<WizardImageSetup path="/w.raw" step="View" />);
    await settle(0, found("windows"));
    expect(screen.queryByText("Kernel view")).not.toBeInTheDocument();
    expect(screen.getByTestId("wizard-image-only-note")).toBeInTheDocument();
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Open image for Volatility 3" })); });
    expect(startOpen).toHaveBeenLastCalledWith(expect.objectContaining({
      image_path: "/w.raw", view: "image", isf: "/sym/k.json.xz" }));
  });

  it("keeps the kernel view for a Linux profile", async () => {
    render(<WizardImageSetup path="/l.lime" step="View" />);
    await settle(0, found("linux"));
    expect(screen.queryByTestId("wizard-image-only-note")).not.toBeInTheDocument();
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Open kernel view" })); });
    expect(startOpen).toHaveBeenLastCalledWith(expect.objectContaining({ view: "kernel", isf: "/sym/k.json.xz" }));
  });
});
