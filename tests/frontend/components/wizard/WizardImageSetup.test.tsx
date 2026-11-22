import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { ImageProbe } from "@/api/image";

type Pending = { path: string; banners: boolean; resolve: (p: ImageProbe) => void; reject: (e: Error) => void };
const pending = vi.hoisted(() => [] as Pending[]);
vi.mock("@/api/image", async (orig) => ({
  ...(await orig<typeof import("@/api/image")>()),
  probeImage: vi.fn((path: string, banners: boolean) => new Promise<ImageProbe>((resolve, reject) => {
    pending.push({ path, banners, resolve, reject });
  })),
}));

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

beforeEach(() => { pending.length = 0; });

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
