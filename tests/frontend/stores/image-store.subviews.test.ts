import { afterEach, describe, expect, it } from "vitest";

import { useDumpStore } from "@/stores/dump-store";
import { useImageStore, type ImageSubView } from "@/stores/image-store";

const SUB: ImageSubView = { pid: 9945, comm: "gocryptfs", sourceView: "/case/k.mdview", origin: "processes" };

afterEach(() => {
  useImageStore.getState().reset();
  useDumpStore.getState().clearAll();
});

describe("image sub-views", () => {
  it("adds and removes a process view by its path", () => {
    const store = useImageStore.getState();
    store.addImageSubView("/case/p9945.mdview", SUB);
    store.addImageSubView("/case/p1.mdview", { ...SUB, pid: 1, comm: "systemd" });
    expect(Object.keys(useImageStore.getState().imageSubViews)).toEqual(["/case/p9945.mdview", "/case/p1.mdview"]);
    store.removeImageSubView("/case/p9945.mdview");
    expect(useImageStore.getState().imageSubViews).toEqual({ "/case/p1.mdview": { ...SUB, pid: 1, comm: "systemd" } });
  });

  it("removing an unknown view changes nothing", () => {
    useImageStore.getState().addImageSubView("/case/p9945.mdview", SUB);
    useImageStore.getState().removeImageSubView("/case/none.mdview");
    expect(useImageStore.getState().imageSubViews).toEqual({ "/case/p9945.mdview": SUB });
  });

  it("another image (setImagePath) and reset clear sub-views, the physical view and a pending RAM-map request", () => {
    const store = useImageStore.getState();
    for (const clear of [() => store.setImagePath("/other.lime"), () => store.reset()]) {
      store.addImageSubView("/case/p9945.mdview", SUB);
      store.setPhysicalViewPath("/case/phys.mdview");
      store.requestRamMap("/case/k.mdview", "0x1000");
      clear();
      expect(useImageStore.getState()).toMatchObject({ imageSubViews: {}, physicalViewPath: "", ramMapRequest: null });
    }
  });
});

describe("RAM-map requests", () => {
  it("every request is a new value, even after a clear", () => {
    const store = useImageStore.getState();
    store.requestRamMap("/case/k.mdview", "0x1000");
    const first = useImageStore.getState().ramMapRequest!;
    store.clearRamMapRequest();
    expect(useImageStore.getState().ramMapRequest).toBeNull();
    store.requestRamMap("/case/k.mdview", "0x1000");
    const second = useImageStore.getState().ramMapRequest!;
    expect(second).toMatchObject({ viewPath: "/case/k.mdview", physical: "0x1000" });
    expect(second.seq).toBeGreaterThan(first.seq);
  });
});

describe("the registry follows the workspace", () => {
  const open = (path: string) => useDumpStore.getState().addDump({ path, name: path, size: 1, format: "raw" });

  it("re-setting the SAME image path keeps the sub-views and the physical view", () => {
    const store = useImageStore.getState();
    store.setImagePath("/evidence/host.lime");
    store.addImageSubView("/case/p9945.mdview", SUB);
    store.setPhysicalViewPath("/case/phys.mdview");
    store.setImagePath("/evidence/host.lime");
    expect(useImageStore.getState()).toMatchObject({
      imageSubViews: { "/case/p9945.mdview": SUB }, physicalViewPath: "/case/phys.mdview" });
  });

  it("a view removed from the workspace (Dumps tab) leaves no ghost behind", () => {
    const store = useImageStore.getState();
    store.addImageSubView("/case/p9945.mdview", SUB);
    store.addImageSubView("/case/p1.mdview", { ...SUB, pid: 1 });
    store.setPhysicalViewPath("/case/phys.mdview");
    const gone = open("/case/p9945.mdview");
    open("/case/p1.mdview");
    const physical = open("/case/phys.mdview");
    useDumpStore.getState().removeDump(gone);
    expect(Object.keys(useImageStore.getState().imageSubViews)).toEqual(["/case/p1.mdview"]);
    useDumpStore.getState().removeDump(physical);
    expect(useImageStore.getState().physicalViewPath).toBe("");
    useDumpStore.getState().clearAll();
    expect(useImageStore.getState().imageSubViews).toEqual({});
  });

  it("a sub-view registered before its view is added survives unrelated workspace changes", () => {
    open("/case/other.dump");
    useImageStore.getState().addImageSubView("/case/p9945.mdview", SUB);
    open("/case/another.dump");
    expect(useImageStore.getState().imageSubViews["/case/p9945.mdview"]).toEqual(SUB);
  });
});
