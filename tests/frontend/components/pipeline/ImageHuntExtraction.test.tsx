import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import "@/i18n";

import { getTask } from "@/api/client";
import { startExtractFolderJob, type ExtractFolderResult } from "@/api/image";
import type { CaptureFolderSession } from "@/api/types";
import { ImageHuntExtraction } from "@/components/pipeline/ImageHuntExtraction";
import { useAppStore } from "@/stores/app-store";
import { usePipelineStore } from "@/stores/pipeline-store";

const progress = vi.hoisted(() => ({
  done: undefined as ((event: { extra: ExtractFolderResult }) => void) | undefined,
  update: undefined as ((pct: number, msg: string, event: { extra: unknown }) => void) | undefined,
}));
vi.mock("@/hooks/useTaskProgress", () => ({
  useTaskProgress: (taskId: string | null, handlers: { onDone: typeof progress.done; onProgress: typeof progress.update }) => {
    if (taskId) {
      progress.done = handlers.onDone;
      progress.update = handlers.onProgress;
    }
  },
}));
vi.mock("@/api/client", async (importOriginal) => ({
  ...await importOriginal<typeof import("@/api/client")>(),
  getTask: vi.fn(),
}));
vi.mock("@/api/image", async (importOriginal) => ({
  ...await importOriginal<typeof import("@/api/image")>(),
  startExtractFolderJob: vi.fn(),
}));

const paths = ["/captures/first.lime", "/captures/second.lime", "/captures/third.lime"];
const folder: CaptureFolderSession = {
  path: "/captures", kind: "memory-images", last_view: "hunt", extraction_pending: true,
  profile_path: "/profile.json", process_name: "target", executable_path: "/usr/bin/target",
  captures: paths.map((path, index) => ({
    path, pid: index + 1, size: 1024, mtime_ns: "10", selected: true, excluded: false, check: "unchecked",
  })),
};

function Hunt() {
  const current = useAppStore((state) => state.captureFolder);
  return current?.extraction_pending ? <ImageHuntExtraction folder={current} /> : <p>Configure hunt</p>;
}

describe("image hunt extraction", () => {
  beforeEach(() => {
    progress.done = undefined;
    progress.update = undefined;
    useAppStore.getState().setCaptureFolder(folder);
    usePipelineStore.getState().resetRun();
    vi.mocked(startExtractFolderJob).mockReset();
  });

  it("reattaches a saved running extraction without submitting a second job", async () => {
    useAppStore.getState().setCaptureFolder({ ...folder, extraction_task_id: "saved-extraction" });
    vi.mocked(getTask).mockResolvedValue({
      task_id: "saved-extraction", kind: "image", status: "running", params: { job: "extract_folder" },
      created_at: 0, started_at: 0, ended_at: null, stages: [], artifacts: [], error: null, schema_version: 1,
    });
    render(<Hunt />);
    expect(await screen.findByRole("progressbar", { name: "Extracting processes from memory images" })).toBeVisible();
    expect(getTask).toHaveBeenCalledWith("saved-extraction");
    expect(startExtractFolderJob).not.toHaveBeenCalled();
  });

  it("retries only the chosen failed image and renders the stored reason", async () => {
    useAppStore.getState().setCaptureFolder({
      ...folder,
      captures: folder.captures.map((capture, index) => index === 2 ? { ...capture,
        check: "failed",
        contribution_issue: { kind: "extraction_failed", message: "Temporary staging failure" },
      } : capture),
    });
    vi.mocked(startExtractFolderJob).mockResolvedValue({ task_id: "retry-image", status: "pending" });
    render(<Hunt />);
    expect(screen.getByText(/Temporary staging failure/)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Retry this image" }));
    await waitFor(() => expect(startExtractFolderJob).toHaveBeenCalledWith(expect.objectContaining({ captures: [paths[2]] })));
  });

  it("keeps successful artifacts and opens hunt settings after excluding a failed image", async () => {
    vi.mocked(startExtractFolderJob).mockResolvedValue({ task_id: "image-extraction", status: "pending" });
    render(<Hunt />);
    fireEvent.click(screen.getByRole("button", { name: "Extract selected processes" }));
    await waitFor(() => expect(progress.done).toBeDefined());
    expect(startExtractFolderJob).toHaveBeenCalledWith({
      path: "/captures", captures: paths, isf: "/profile.json", process_name: "target",
      binary_path: "/usr/bin/target", include_ambiguous: false,
    });
    expect(useAppStore.getState().captureFolder?.extraction_task_id).toBe("image-extraction");

    act(() => {
      progress.update?.(1 / 3, "first.lime", { extra: { capture: {
        path: paths[0], status: "ready", captured_bytes: 1024, reused: true,
      } } });
      progress.update?.(1 / 3, "second.lime", { extra: { capture: { path: paths[1], status: "running" } } });
    });
    expect(screen.getByText(/reused$/)).toBeVisible();
    expect(screen.getByText("Extracting · PID 2")).toBeVisible();
    expect(screen.getByText("Queued · PID 3")).toBeVisible();

    act(() => progress.done?.({ extra: { path: "/captures", complete: false, captures: [
      ...paths.slice(0, 2).map((path, index) => ({
        path, error: null, pid: index + 1, size: 1024, mtime_ns: "10", view_path: `${path}.mdview`,
        output_path: `${path}.msl`, captured_bytes: 1024, state_bytes: {}, reused: false,
      })),
      { path: paths[2], error: "Target process unavailable" },
    ] } }));
    expect(screen.getByText(/Target process unavailable/)).toBeVisible();
    expect(screen.getByText("Extracted · PID 1")).toBeVisible();
    expect(screen.queryByText("Configure hunt")).toBeNull();
    fireEvent.click(screen.getByRole("checkbox", { name: "third.lime" }));
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByText("Configure hunt")).toBeVisible();
    expect(usePipelineStore.getState().form.sourcePaths).toEqual(paths.slice(0, 2).map((path) => `${path}.msl`));
    expect(useAppStore.getState().captureFolder?.captures[2]).toMatchObject({
      excluded: true,
      contribution_issue: { kind: "extraction_failed", message: "Target process unavailable" },
    });
  });
});
