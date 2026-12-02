import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

vi.mock("@/api/client", () => ({ getPathInfo: vi.fn(async () => ({ file_size: 1 })) }));

import { ImageBreadcrumb } from "@/components/image/ImageBreadcrumb";
import { OpenProcessViews } from "@/components/image/OpenProcessViews";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useImageStore, type ImageSubView } from "@/stores/image-store";

const KERNEL = "/case/host.kernel.mdview";
const PHYS = "/case/host.physical.mdview";
const GOCRYPTFS: ImageSubView = { pid: 9945, comm: "gocryptfs", sourceView: KERNEL, origin: "processes" };
const SSHD: ImageSubView = { pid: 812, comm: "sshd", sourceView: KERNEL, origin: "processes" };

const activePath = () => {
  const { dumps, activeDumpId } = useDumpStore.getState();
  return dumps.find((dump) => dump.id === activeDumpId)?.path;
};
function open(path: string) {
  const store = useDumpStore.getState();
  const id = store.addDump({ path, name: path, size: 1, format: "raw" });
  store.setActiveDump(id);
  return id;
}

beforeEach(() => {
  useAppStore.setState({ inputMode: "file", inputPath: KERNEL });
  useDumpStore.getState().clearAll();
  useImageStore.getState().reset();
  useImageStore.setState({ imagePath: "/evidence/host.lime", kernelViewPath: KERNEL });
  open(KERNEL);
  useImageStore.getState().addImageSubView("/case/p9945.mdview", GOCRYPTFS);
  useImageStore.getState().addImageSubView("/case/p812.mdview", SSHD);
  open("/case/p9945.mdview");
});
afterEach(() => vi.clearAllMocks());

describe("ImageBreadcrumb", () => {
  const subViewContext = { imagePath: "/evidence/host.lime", activePath: "/case/p9945.mdview", kind: "process" as const,
    subView: GOCRYPTFS };

  it("shows image › Kernel view › PID N comm in a process sub-view", () => {
    render(<ImageBreadcrumb context={subViewContext} onShowImage={() => {}} />);
    const nav = screen.getByRole("navigation", { name: "Image navigation" });
    expect(nav).toHaveTextContent("host.lime›Kernel view›PID 9945 gocryptfs");
    expect(screen.getByTestId("breadcrumb-process")).toHaveAttribute("aria-current", "page");
    expect(screen.queryByTestId("breadcrumb-physical")).toBeNull();
  });

  it("Kernel view goes back to the view the process was opened from", async () => {
    render(<ImageBreadcrumb context={subViewContext} onShowImage={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: "Kernel view" }));
    await waitFor(() => expect(activePath()).toBe(KERNEL));
  });

  it("the image segment asks for the image settings", () => {
    const onShowImage = vi.fn();
    render(<ImageBreadcrumb context={subViewContext} onShowImage={onShowImage} />);
    fireEvent.click(screen.getByTestId("breadcrumb-image"));
    expect(onShowImage).toHaveBeenCalledOnce();
  });

  it("the switcher jumps between the open process views", async () => {
    render(<ImageBreadcrumb context={subViewContext} onShowImage={() => {}} />);
    const switcher = screen.getByRole("combobox", { name: "Switch process view" });
    expect(switcher).toHaveValue("/case/p9945.mdview");
    expect([...switcher.querySelectorAll("option")].map((o) => o.textContent)).toEqual(
      ["PID 812 sshd", "PID 9945 gocryptfs"]);
    fireEvent.change(switcher, { target: { value: "/case/p812.mdview" } });
    await waitFor(() => expect(activePath()).toBe("/case/p812.mdview"));
  });

  it("on the physical view: Physical view is current and Kernel view is a back action", async () => {
    useImageStore.getState().setPhysicalViewPath(PHYS);
    open(PHYS);
    render(<ImageBreadcrumb context={{ imagePath: "/evidence/host.lime", activePath: PHYS, kind: "physical", subView: null }}
      onShowImage={() => {}} />);
    expect(screen.getByTestId("breadcrumb-physical")).toHaveAttribute("aria-current", "page");
    expect(screen.queryByTestId("breadcrumb-process")).toBeNull();
    expect(screen.getByRole("combobox", { name: "Switch process view" })).toHaveValue("");
    fireEvent.click(screen.getByRole("button", { name: "Kernel view" }));
    await waitFor(() => expect(activePath()).toBe(KERNEL));
  });

  it("on the kernel view: Kernel view is current, the known physical view is offered", async () => {
    useImageStore.getState().setPhysicalViewPath(PHYS);
    render(<ImageBreadcrumb context={{ imagePath: "/evidence/host.lime", activePath: KERNEL, kind: "kernel", subView: null }}
      onShowImage={() => {}} />);
    expect(screen.getByTestId("breadcrumb-kernel")).toHaveAttribute("aria-current", "page");
    fireEvent.click(screen.getByRole("button", { name: "Physical view" }));
    await waitFor(() => expect(activePath()).toBe(PHYS));
  });

  it("without open process views there is no switcher", () => {
    useImageStore.setState({ imageSubViews: {} });
    render(<ImageBreadcrumb context={{ imagePath: "/evidence/host.lime", activePath: KERNEL, kind: "kernel", subView: null }}
      onShowImage={() => {}} />);
    expect(screen.queryByTestId("breadcrumb-switcher")).toBeNull();
  });
});

describe("OpenProcessViews", () => {
  it("lists the open process views in pid order and marks the active one", () => {
    render(<OpenProcessViews />);
    const rows = screen.getAllByTestId("open-process-view");
    expect(rows.map((row) => row.textContent)).toEqual(
      [expect.stringContaining("PID 812 sshd"), expect.stringContaining("PID 9945 gocryptfs")]);
    expect(rows[1]).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("button", { name: "Switch to PID 9945 gocryptfs" })).toBeDisabled();
  });

  it("Switch activates another process view", async () => {
    render(<OpenProcessViews />);
    fireEvent.click(screen.getByRole("button", { name: "Switch to PID 812 sshd" }));
    await waitFor(() => expect(activePath()).toBe("/case/p812.mdview"));
  });

  it("Close on the active view goes back to the kernel view and drops it", async () => {
    render(<OpenProcessViews />);
    fireEvent.click(screen.getByRole("button", { name: "Close PID 9945 gocryptfs" }));
    await waitFor(() => expect(activePath()).toBe(KERNEL));
    expect(useImageStore.getState().imageSubViews["/case/p9945.mdview"]).toBeUndefined();
    expect(useDumpStore.getState().dumps.map((dump) => dump.path)).not.toContain("/case/p9945.mdview");
    expect(screen.getAllByTestId("open-process-view")).toHaveLength(1);
  });

  it("Close on another view keeps the active one", async () => {
    render(<OpenProcessViews />);
    fireEvent.click(screen.getByRole("button", { name: "Close PID 812 sshd" }));
    await waitFor(() => expect(useImageStore.getState().imageSubViews["/case/p812.mdview"]).toBeUndefined());
    expect(activePath()).toBe("/case/p9945.mdview");
  });

  it("renders nothing without open process views", () => {
    useImageStore.setState({ imageSubViews: {} });
    const { container } = render(<OpenProcessViews />);
    expect(container).toBeEmptyDOMElement();
  });
});
