import { beforeEach, expect, it, vi } from "vitest";

const postJson = vi.hoisted(() => vi.fn());
vi.mock("@/api/client", () => ({ postJson, getPathInfo: vi.fn(async () => ({ file_size: 1 })) }));

import { openRamMapHex } from "@/components/image/ram-map-navigation";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useImageStore } from "@/stores/image-store";

beforeEach(() => {
  postJson.mockReset();
  useDumpStore.getState().clearAll();
  useImageStore.getState().reset();
  useImageStore.setState({ imagePath: "/i.lime" });
});

it("registers a RAM-map process target as an image sub-view (origin ram-map) before it opens", async () => {
  postJson.mockResolvedValue({ view_path: "/case/ram-map/views/pid-42-x.mdview", view: "vas", offset: 16, length: 8 });
  let registeredWhenOpened: unknown;
  const unsubscribe = useDumpStore.subscribe((state) => {
    if (state.dumps.length && registeredWhenOpened === undefined) {
      registeredWhenOpened = useImageStore.getState().imageSubViews["/case/ram-map/views/pid-42-x.mdview"];
    }
  });
  const opened = await openRamMapHex("/case/k.mdview", "0x7f0000", 8, 42);
  unsubscribe();
  expect(opened).toBe("/case/ram-map/views/pid-42-x.mdview");
  const expected = { pid: 42, comm: "", sourceView: "/case/k.mdview", origin: "ram-map", imagePath: "/i.lime" };
  expect(registeredWhenOpened).toEqual(expected);
  expect(useImageStore.getState().ramMapProcessViewPath).toBe(opened);
  expect(useAppStore.getState().hexFocus).toMatchObject({ dumpPath: opened, view: "vas", offset: 16, length: 8 });
});

it("keeps a known process name when the RAM map re-targets the same view", async () => {
  useImageStore.getState().addImageSubView("/case/p42.mdview",
    { pid: 42, comm: "sshd", sourceView: "/case/k.mdview", origin: "processes" });
  postJson.mockResolvedValue({ view_path: "/case/p42.mdview", view: "vas", offset: 0, length: 1 });
  await openRamMapHex("/case/k.mdview", "0x1", 1, 42);
  expect(useImageStore.getState().imageSubViews["/case/p42.mdview"]).toMatchObject({ comm: "sshd", origin: "ram-map" });
});

it("a physical target (no pid) is remembered as the physical view, not a sub-view", async () => {
  postJson.mockResolvedValue({ view_path: "/case/ram-map/views/physical-x.mdview", view: "vas", offset: 4096, length: 1 });
  await openRamMapHex("/case/p42.mdview", "0x1000", 1);
  expect(postJson).toHaveBeenCalledWith("/api/image/ram-map/hex-target",
    { view_path: "/case/p42.mdview", address: "0x1000", length: 1, pid: undefined });
  expect(useImageStore.getState()).toMatchObject({
    physicalViewPath: "/case/ram-map/views/physical-x.mdview", imageSubViews: {}, ramMapProcessViewPath: "" });
});

it("rolls the registration back when the target fails to open", async () => {
  postJson.mockResolvedValue({ view_path: "/case/ram-map/views/pid-7.mdview", view: "vas", offset: 0, length: 1 });
  const original = useDumpStore.getState().addDump;
  useDumpStore.setState({ addDump: () => { throw new Error("boom"); } });
  useImageStore.setState({ physicalViewPath: "/case/phys.mdview" });
  try {
    await expect(openRamMapHex("/case/k.mdview", "0x1", 1, 7)).rejects.toThrow("boom");
    expect(useImageStore.getState()).toMatchObject({
      imageSubViews: {}, ramMapProcessViewPath: "", physicalViewPath: "/case/phys.mdview" });
  } finally {
    useDumpStore.setState({ addDump: original });
  }
});
