import { act, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  borrowedKernelViewOf, imageSubViewOf, imageToolsViewOf, useWorkspaceMemoryContext,
} from "@/components/layout/workspace-context";
import { tabVisibilityOf } from "@/components/layout/workspace-tabs";
import { useImageStore } from "@/stores/image-store";

const active = vi.hoisted(() => ({ path: "/case/views/ordinary.mdview", format: "raw" }));
vi.mock("@/hooks/useActiveDump", () => ({
  useActiveDump: () => active.path ? { path: active.path, format: active.format, fileSize: 0 } : null,
}));
/** Facts per path: process views name the image, `*.kernel.mdview` is a profiled kernel view. */
vi.mock("@/hooks/useImageViewFacts", () => ({
  useImageViewFacts: (path: string) => ({
    path, status: !path ? "idle" : path.includes("loading") ? "loading" : "ready", preview: {},
  }),
  viewFactsOf: ({ path }: { path: string }) => {
    if (!path.endsWith(".mdview") || path.includes("loading")) return null;
    if (path.endsWith(".kernel.mdview")) {
      return { kind: "kernel", image_path: "/evidence/capture.lime", has_profile: !path.includes("noprofile"), pid: null };
    }
    if (path.endsWith(".physical.mdview")) return { kind: "physical", image_path: "/evidence/capture.lime", has_profile: false, pid: null };
    if (path.endsWith(".image.mdview")) return { kind: "image", image_path: "/evidence/win.raw", has_profile: true, pid: null };
    return { kind: "process", image_path: "/evidence/capture.lime", has_profile: true, pid: 42 };
  },
}));

const KERNEL = "/case/views/capture.kernel.mdview";

afterEach(() => {
  useImageStore.getState().reset();
  active.path = "/case/views/ordinary.mdview";
  active.format = "raw";
});

it("keeps the image session for the process view opened by RAM Map", () => {
  const mapTarget = "/case/ram-map/views/pid-42.mdview";
  const { result, rerender } = renderHook(useWorkspaceMemoryContext);
  expect(result.current.imageSession).toBe(false);

  act(() => useImageStore.getState().setRamMapProcessViewPath(mapTarget));
  expect(result.current.imageSession).toBe(false);

  active.path = mapTarget;
  rerender();
  expect(result.current.kind).toBe("process");
  expect(result.current.fullImage).toBe(false);
  expect(result.current.imageSession).toBe(true);
  expect(result.current.subView).toMatchObject({ pid: 42, origin: "ram-map" });

  act(() => useImageStore.getState().setRamMapProcessViewPath(""));
  expect(result.current.imageSession).toBe(false);
});

describe("process sub-view of an image", () => {
  it("a registered sub-view keeps the image layout and targets vol3 at its kernel view", () => {
    useImageStore.setState({ imagePath: "/evidence/capture.lime", kernelViewPath: KERNEL });
    useImageStore.getState().addImageSubView("/case/views/p9945.mdview",
      { pid: 9945, comm: "gocryptfs", sourceView: KERNEL, origin: "processes" });
    active.path = "/case/views/p9945.mdview";
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current.subView).toMatchObject({ pid: 9945, comm: "gocryptfs" });
    expect(result.current.imageSession).toBe(true);
    expect(result.current.kernelWithProfile).toBe(true);
    expect(result.current.vol3ViewPath).toBe(KERNEL);
    expect(tabVisibilityOf(result.current, "verification")).toMatchObject({ kind: "image", imageSubView: true });
  });

  it("a process view of the open image reopened from Sessions also counts (fallback)", () => {
    useImageStore.setState({ imagePath: "/evidence/capture.lime", kernelViewPath: KERNEL });
    active.path = "/case/views/reopened.mdview";
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current.subView).toEqual({ pid: 42, comm: "", sourceView: KERNEL, origin: "processes" });
    expect(result.current.imageSession).toBe(true);
  });

  it("a process view of ANOTHER image stays a stand-alone process workspace", () => {
    useImageStore.setState({ imagePath: "/evidence/other.lime" });
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current.subView).toBeNull();
    expect(result.current.imageSession).toBe(false);
    expect(result.current.vol3ViewPath).toBe("/case/views/ordinary.mdview");
  });
});

describe("sessions without an image behave as before (regression)", () => {
  it.each([
    ["raw dump", "/dumps/p813.dump", "raw"],
    ["msl capture", "/dumps/p813.msl", "msl"],
  ])("%s: process layout, no sub-view, no vol3 view target", (_label, path, format) => {
    active.path = path;
    active.format = format;
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current).toMatchObject({
      fullImage: false, imageSession: false, subView: null, kernelWithProfile: false, vol3ViewPath: "",
      msl: format === "msl",
    });
    expect(tabVisibilityOf(result.current, "verification")).toMatchObject({ kind: "process", imageSubView: false });
  });

  it("an open image with nothing active is a full-image session", () => {
    active.path = "";
    useImageStore.setState({ imagePath: "/evidence/capture.lime" });
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current).toMatchObject({ fullImage: true, imageSession: true, subView: null });
  });
});

describe("pure helpers", () => {
  it("imageSubViewOf ignores non-process views and an empty path", () => {
    const base = { registered: undefined, imagePath: "/i.lime", kernelViewPath: KERNEL, ramMapProcessViewPath: "" };
    expect(imageSubViewOf({ ...base, activePath: "", view: null })).toBeNull();
    expect(imageSubViewOf({ ...base, activePath: KERNEL,
      view: { kind: "kernel", image_path: "/i.lime" } as never })).toBeNull();
  });

  it("borrowedKernelViewOf: a sub-view's source (else the stored kernel view), or the kernel view for physical", () => {
    const sub = { pid: 1, comm: "", sourceView: "", origin: "processes" as const };
    expect(borrowedKernelViewOf("process", sub, KERNEL)).toBe(KERNEL);
    expect(borrowedKernelViewOf("process", { ...sub, sourceView: "/k2.mdview" }, KERNEL)).toBe("/k2.mdview");
    expect(borrowedKernelViewOf("physical", null, KERNEL)).toBe(KERNEL);
    expect(borrowedKernelViewOf("kernel", null, KERNEL)).toBe("");
  });

  it("imageToolsViewOf: physical borrows only a profiled kernel view; others read the active .mdview", () => {
    const sub = { pid: 1, comm: "", sourceView: KERNEL, origin: "processes" as const };
    const args = { activePath: "/p.mdview", subView: null, borrowed: "", borrowedHasProfile: false };
    expect(imageToolsViewOf({ ...args, subView: sub, borrowed: KERNEL })).toBe(KERNEL);
    expect(imageToolsViewOf({ ...args, activePath: "/x.physical.mdview", borrowed: KERNEL, borrowedHasProfile: true }))
      .toBe(KERNEL);
    expect(imageToolsViewOf({ ...args, activePath: "/x.physical.mdview", borrowed: KERNEL }))
      .toBe("/x.physical.mdview");
    expect(imageToolsViewOf({ ...args, activePath: "/k.mdview" })).toBe("/k.mdview");
    expect(imageToolsViewOf({ ...args, activePath: "/p.msl" })).toBe("");
  });
});

describe("physical view of an image", () => {
  const PHYSICAL = "/case/views/capture.physical.mdview";

  it("with a profiled kernel view keeps Processes / vol3 reading that kernel view", () => {
    useImageStore.setState({ imagePath: "/evidence/capture.lime", kernelViewPath: KERNEL });
    active.path = PHYSICAL;
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current).toMatchObject({ fullImage: true, subView: null, kind: "physical",
      kernelWithProfile: true, vol3ViewPath: KERNEL });
    expect(tabVisibilityOf(result.current, "verification")).toMatchObject({ kind: "image", kernelWithProfile: true });
  });

  it("with a profile-less kernel view keeps today's gating (the physical view is the tools view)", () => {
    useImageStore.setState({ imagePath: "/evidence/capture.lime", kernelViewPath: "/case/views/noprofile.kernel.mdview" });
    active.path = PHYSICAL;
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current).toMatchObject({ kernelWithProfile: false, vol3ViewPath: PHYSICAL });
  });

  it("without any kernel view keeps today's gating", () => {
    useImageStore.setState({ imagePath: "/evidence/capture.lime" });
    active.path = PHYSICAL;
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current).toMatchObject({ kernelWithProfile: false, vol3ViewPath: PHYSICAL });
  });
});

describe("review fixes: registry belongs to the image, names survive, no loading flicker", () => {
  it("a registered sub-view of ANOTHER image does not count", () => {
    useImageStore.setState({ imagePath: "/evidence/other.lime", kernelViewPath: KERNEL });
    useImageStore.getState().addImageSubView("/case/views/stale.mdview",
      { pid: 9, comm: "old", sourceView: KERNEL, origin: "processes", imagePath: "/evidence/capture.lime" });
    active.path = "/case/views/stale.mdview";
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current).toMatchObject({ subView: null, imageSession: false });
  });

  it("the facts fallback keeps a process name the registry already knows", () => {
    useImageStore.setState({ imagePath: "/evidence/capture.lime", kernelViewPath: KERNEL });
    useImageStore.getState().addImageSubView("/case/ram-map/views/pid-42-x.mdview",
      { pid: 42, comm: "sshd", sourceView: KERNEL, origin: "processes", imagePath: "/evidence/capture.lime" });
    active.path = "/case/views/reopened.mdview";
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current.subView).toMatchObject({ pid: 42, comm: "sshd" });
  });

  it("while facts load, an unknown .mdview is not shown as a whole-image view", () => {
    useImageStore.setState({ imagePath: "/evidence/capture.lime", kernelViewPath: KERNEL });
    active.path = "/case/views/loading-p77.mdview";
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current).toMatchObject({ fullImage: false, imageSession: false });
  });

  it("while facts load, the image's own kernel view keeps the image layout", () => {
    const loadingKernel = "/case/views/loading.kernel.mdview";
    useImageStore.setState({ imagePath: "/evidence/capture.lime", kernelViewPath: loadingKernel });
    active.path = loadingKernel;
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current).toMatchObject({ fullImage: true, imageSession: true });
  });
});

describe("image view of a non-Linux image (vol subprocess runs only)", () => {
  const IMAGE_VIEW = "/case/views/win.image.mdview";

  it("is a whole-image session whose tools read the image view itself", () => {
    useImageStore.setState({ imagePath: "/evidence/win.raw", kernelViewPath: IMAGE_VIEW });
    active.path = IMAGE_VIEW;
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current).toMatchObject({ fullImage: true, imageSession: true, subView: null, kind: "image",
      imageOnly: true, kernelWithProfile: true, vol3ViewPath: IMAGE_VIEW, imagePath: "/evidence/win.raw" });
    expect(tabVisibilityOf(result.current, "verification")).toMatchObject({ kind: "image", imageOnly: true });
  });

  it("a kernel view is not image-only (Linux unchanged)", () => {
    useImageStore.setState({ imagePath: "/evidence/capture.lime", kernelViewPath: KERNEL });
    active.path = KERNEL;
    const { result } = renderHook(useWorkspaceMemoryContext);
    expect(result.current).toMatchObject({ kind: "kernel", imageOnly: false, kernelWithProfile: true });
  });
});
