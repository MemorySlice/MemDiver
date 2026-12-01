import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
// Real i18n bundle on purpose: asserting the rendered English catches a missing key.
import "@/i18n";

import type { MethodSuggestion, PipelineRunRequest } from "@/api/pipeline";
import { usePipelineStore } from "@/stores/pipeline-store";

/**
 * The heap methods (Windows heap, Go heap) and the automatic method in the
 * threshold form: the request each posts, the stages a heap method locks, and
 * the informational notice saying which method ``auto`` picks.
 */

const { runPipelineMock, suggestMock } = vi.hoisted(() => ({
  runPipelineMock: vi.fn(),
  suggestMock: vi.fn(),
}));

vi.mock("@/api/pipeline", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/pipeline")>()),
  runPipeline: runPipelineMock,
  suggestPipelineMethod: suggestMock,
}));

const DUMPS = ["/dumps/proc-1.msl", "/dumps/proc-2.msl"];
const OTHER_DUMPS = ["/dumps/proc-3.msl", "/dumps/proc-4.msl"];
const SUGGEST_WINDOWS: MethodSuggestion = {
  method: "windows_heap",
  reason: "Both dumps are Windows processes with a segment heap.",
  dumps: [],
};
const SUGGEST_POSITIONAL: MethodSuggestion = { method: "positional", reason: "Not Windows.", dumps: [] };
const PLUGIN_NOTE = /not supported yet with the Windows heap method/;

async function renderStage(): Promise<void> {
  const { StageThresholds } = await import("@/components/pipeline/stages/StageThresholds");
  render(<StageThresholds onAdvance={vi.fn()} />);
}

async function submit(): Promise<PipelineRunRequest> {
  fireEvent.click(screen.getByRole("button", { name: "Run pipeline" }));
  await waitFor(() => expect(runPipelineMock).toHaveBeenCalledTimes(1));
  return runPipelineMock.mock.calls[0][0] as PipelineRunRequest;
}

/** A promise the test settles by hand, to order two in-flight suggestions. */
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => { resolve = r; });
  return { promise, resolve };
}

const PRISTINE = usePipelineStore.getState();

beforeEach(() => {
  runPipelineMock.mockReset();
  runPipelineMock.mockResolvedValue({ task_id: "task-1", status: "pending" });
  suggestMock.mockReset();
  suggestMock.mockResolvedValue(SUGGEST_POSITIONAL);
  usePipelineStore.setState({
    ...PRISTINE,
    stage: "thresholds",
    form: { ...PRISTINE.form, sourcePaths: DUMPS, oracleId: "oracle-1" },
  });
});

afterEach(() => {
  usePipelineStore.setState(PRISTINE, true);
});

describe("StageThresholds Windows heap method", () => {
  async function chooseWindowsHeap(): Promise<void> {
    await renderStage();
    fireEvent.click(screen.getByTestId("pipeline-method-windows-heap"));
  }

  it("posts windows_heap instead of reduce, without the escalate opt-out", async () => {
    usePipelineStore.getState().updateForm({ escalate: false });
    await chooseWindowsHeap();
    const body = await submit();

    expect(body.windows_heap).toEqual({ allocator: "auto" });
    expect(Object.keys(body).sort()).toEqual([
      "brute_force",
      "oracle_id",
      "source_paths",
      "windows_heap",
    ]);
  });

  it("sends the allocator chosen in the select", async () => {
    await chooseWindowsHeap();
    fireEvent.change(screen.getByTestId("pipeline-windows-heap-allocator"), {
      target: { value: "nt_heap" },
    });
    expect((await submit()).windows_heap).toEqual({ allocator: "nt_heap" });
  });

  it("clears an already-enabled plugin and sweep when the method is chosen", async () => {
    usePipelineStore.getState().updateForm({ emit: { name: "p" }, nsweep: { n_values: [2] } });
    await chooseWindowsHeap();

    const { form } = usePipelineStore.getState();
    expect(form.emit).toBeNull();
    expect(form.nsweep).toBeNull();
    const body = await submit();
    expect(body).not.toHaveProperty("emit");
    expect(body).not.toHaveProperty("nsweep");
  });

  it("locks the plugin, the sweep and the escalation keys, and says why", async () => {
    await chooseWindowsHeap();
    expect(screen.getByTestId("emit-enable")).toBeDisabled();
    expect(screen.getByTestId("emit-hint")).toHaveTextContent(PLUGIN_NOTE);
    expect(screen.getByTestId("nsweep-enable")).toBeDisabled();
    expect(screen.getByText(/not available with the Windows heap method/)).toBeInTheDocument();
    expect(screen.getByTestId("escalate-enable")).toBeDisabled();
    expect(screen.queryByTestId("expected-keys")).toBeNull();
    expect(screen.queryByTestId("pipeline-heap-policy-select")).toBeNull();
  });

  it("switches cleanly between the two heap methods", async () => {
    await chooseWindowsHeap();
    fireEvent.click(screen.getByTestId("pipeline-method-scudo"));
    expect(usePipelineStore.getState().form.windowsHeap).toBeNull();
    expect(usePipelineStore.getState().form.scudo).toEqual({ allocator: "auto" });

    fireEvent.click(screen.getByTestId("pipeline-method-windows-heap"));
    const body = await submit();
    expect(body).not.toHaveProperty("scudo");
    expect(body.windows_heap).toEqual({ allocator: "auto" });
  });

  it("returns to the positional method with its thresholds intact", async () => {
    await chooseWindowsHeap();
    fireEvent.click(screen.getByRole("radio", { name: /Positional consensus/ }));
    const body = await submit();
    expect(body).not.toHaveProperty("windows_heap");
    expect(body.reduce).toEqual(PRISTINE.form.reduce);
  });

  it("refuses a single dump before asking the server", async () => {
    usePipelineStore.getState().updateForm({ sourcePaths: [DUMPS[0]] });
    await chooseWindowsHeap();
    fireEvent.click(screen.getByRole("button", { name: "Run pipeline" }));

    expect(await screen.findByText(/Windows heap method compares dumps across processes/)).toBeInTheDocument();
    expect(runPipelineMock).not.toHaveBeenCalled();
  });
});

describe("StageThresholds Go heap method", () => {
  async function chooseGoHeap(): Promise<void> {
    await renderStage();
    fireEvent.click(screen.getByTestId("pipeline-method-go-heap"));
  }

  it("posts go_heap instead of reduce, without the escalate opt-out", async () => {
    usePipelineStore.getState().updateForm({ escalate: false });
    await chooseGoHeap();
    const body = await submit();

    expect(body.go_heap).toEqual({ allocator: "auto" });
    expect(Object.keys(body).sort()).toEqual(["brute_force", "go_heap", "oracle_id", "source_paths"]);
  });

  it("sends the allocator chosen in the select", async () => {
    await chooseGoHeap();
    fireEvent.change(screen.getByTestId("pipeline-go-heap-allocator"), { target: { value: "golang" } });
    expect((await submit()).go_heap).toEqual({ allocator: "golang" });
  });

  it("locks the plugin, the sweep and the escalation, and says why", async () => {
    usePipelineStore.getState().updateForm({ emit: { name: "p" }, nsweep: { n_values: [2] } });
    await chooseGoHeap();
    expect(usePipelineStore.getState().form.emit).toBeNull();
    expect(screen.getByTestId("emit-enable")).toBeDisabled();
    expect(screen.getByTestId("emit-hint")).toHaveTextContent(/not supported yet with the Go heap method/);
    expect(screen.getByTestId("nsweep-enable")).toBeDisabled();
    expect(screen.getByText(/not available with the Go heap method/)).toBeInTheDocument();
    expect(screen.getByTestId("escalate-enable")).toBeDisabled();
    expect(screen.queryByTestId("pipeline-heap-policy-select")).toBeNull();
    expect(screen.queryByTestId("auto-positional-note")).toBeNull();
  });

  it("refuses a single dump before asking the server", async () => {
    usePipelineStore.getState().updateForm({ sourcePaths: [DUMPS[0]] });
    await chooseGoHeap();
    fireEvent.click(screen.getByRole("button", { name: "Run pipeline" }));
    expect(await screen.findByText(/Go heap method compares dumps across separately started processes/))
      .toBeInTheDocument();
    expect(runPipelineMock).not.toHaveBeenCalled();
  });
});

describe("StageThresholds automatic method", () => {
  it("is the default and keeps the positional-only controls usable, with a note", async () => {
    await renderStage();
    expect(screen.getByTestId("pipeline-method-auto")).toBeChecked();
    expect(screen.getByRole("radio", { name: /Automatic \(recommended\)/ })).toBeChecked();
    expect(screen.getByTestId("emit-enable")).toBeEnabled();
    expect(screen.getByTestId("nsweep-enable")).toBeEnabled();
    expect(screen.getByTestId("escalate-enable")).toBeEnabled();
    expect(screen.getAllByTestId("auto-positional-note").length).toBeGreaterThan(0);
  });

  it("sends an enabled plugin alongside method auto", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("emit-enable"));
    const body = await submit();
    expect(body.method).toBe("auto");
    expect(body.emit).toBeTruthy();
    expect(body).not.toHaveProperty("reduce");
  });

  it("sends reduce alongside method auto once a threshold changed", async () => {
    usePipelineStore.getState().updateForm({ reduce: { ...PRISTINE.form.reduce, alignment: 4 } });
    await renderStage();
    const body = await submit();
    expect(body.method).toBe("auto");
    expect(body.reduce?.alignment).toBe(4);
  });
});

describe("StageThresholds method suggestion", () => {
  it("says which method auto will use and why, without switching anything", async () => {
    suggestMock.mockResolvedValue(SUGGEST_WINDOWS);
    await renderStage();

    const notice = await screen.findByTestId("pipeline-method-suggestion");
    expect(notice).toHaveTextContent("Automatic will use: Windows heap");
    expect(notice).toHaveTextContent(SUGGEST_WINDOWS.reason);
    expect(notice).toHaveAttribute("data-mode", "auto");
    // No key material entered: no key field rides along.
    expect(suggestMock).toHaveBeenCalledWith(DUMPS, expect.any(AbortSignal), {});
    // Informational only: no apply button, and the method stays on auto.
    expect(screen.queryByRole("button", { name: /Windows heap/ })).toBeNull();
    expect(usePipelineStore.getState().form.windowsHeap).toBeNull();
    expect(screen.getByTestId("pipeline-method-auto")).toBeChecked();
  });

  it("names the Go heap method when auto picks it", async () => {
    suggestMock.mockResolvedValue({ method: "go_heap", reason: "Every dump is a Go process.", dumps: [] });
    await renderStage();
    const notice = await screen.findByTestId("pipeline-method-suggestion");
    expect(notice).toHaveTextContent("Automatic will use: Go heap");
    expect(notice).toHaveAttribute("data-method", "go_heap");
  });

  it("names Android Scudo when auto picks it", async () => {
    suggestMock.mockResolvedValue({ method: "scudo", reason: "Every dump is a Scudo process slice.", dumps: [] });
    await renderStage();
    const notice = await screen.findByTestId("pipeline-method-suggestion");
    expect(notice).toHaveTextContent("Automatic will use: Android Scudo");
    expect(notice).toHaveAttribute("data-method", "scudo");
  });

  it("notes auto would pick Android Scudo next to an explicit other method", async () => {
    suggestMock.mockResolvedValue({ method: "scudo", reason: "Every dump is a Scudo process slice.", dumps: [] });
    await renderStage();
    fireEvent.click(screen.getByTestId("pipeline-method-go-heap"));
    const notice = await screen.findByTestId("pipeline-method-suggestion");
    expect(notice).toHaveAttribute("data-mode", "explicit");
    expect(notice).toHaveTextContent("Android Scudo");
  });

  it("hides the notice when the explicit method is the Scudo auto would pick", async () => {
    suggestMock.mockResolvedValue({ method: "scudo", reason: "Every dump is a Scudo process slice.", dumps: [] });
    await renderStage();
    await screen.findByTestId("pipeline-method-suggestion");
    fireEvent.click(screen.getByTestId("pipeline-method-scudo"));
    expect(screen.queryByTestId("pipeline-method-suggestion")).toBeNull();
  });

  it("mentions Android Scudo in the automatic method's hint", async () => {
    await renderStage();
    expect(screen.getByTestId("pipeline-method-auto").closest("label")).toHaveTextContent(/Android Scudo/);
  });

  it("names positional consensus when auto picks it", async () => {
    await renderStage();
    const notice = await screen.findByTestId("pipeline-method-suggestion");
    expect(notice).toHaveTextContent("Automatic will use: Positional consensus");
    expect(notice).toHaveTextContent(SUGGEST_POSITIONAL.reason);
  });

  it("says auto uses positional while a positional-only option is set", async () => {
    suggestMock.mockResolvedValue(SUGGEST_WINDOWS);
    usePipelineStore.getState().updateForm({ emit: { name: "p" } });
    await renderStage();
    await waitFor(() => expect(suggestMock).toHaveBeenCalled());
    const notice = screen.getByTestId("pipeline-method-suggestion");
    expect(notice).toHaveAttribute("data-method", "positional");
    expect(notice).toHaveTextContent("plugin export");
  });

  it("notes what auto would pick next to a different explicit method", async () => {
    suggestMock.mockResolvedValue(SUGGEST_WINDOWS);
    usePipelineStore.getState().updateForm({ scudo: { allocator: "auto" } });
    await renderStage();
    const notice = await screen.findByTestId("pipeline-method-suggestion");
    expect(notice).toHaveAttribute("data-mode", "explicit");
    expect(notice).toHaveTextContent("the automatic method would use: Windows heap");
    expect(usePipelineStore.getState().form.scudo).toEqual({ allocator: "auto" });
  });

  it("shows nothing while the explicit method is the one auto would pick", async () => {
    suggestMock.mockResolvedValue(SUGGEST_WINDOWS);
    usePipelineStore.getState().updateForm({ windowsHeap: { allocator: "auto" } });
    await renderStage();
    await waitFor(() => expect(suggestMock).toHaveBeenCalled());
    await act(async () => {});
    expect(screen.queryByTestId("pipeline-method-suggestion")).toBeNull();
  });

  it("does not ask for fewer than two dumps", async () => {
    usePipelineStore.getState().updateForm({ sourcePaths: [DUMPS[0]] });
    await renderStage();
    await act(async () => {});
    expect(suggestMock).not.toHaveBeenCalled();
  });

  it("stays silent when the probe fails", async () => {
    suggestMock.mockRejectedValue(new Error("boom"));
    await renderStage();
    await waitFor(() => expect(suggestMock).toHaveBeenCalled());
    await act(async () => {});
    expect(screen.queryByTestId("pipeline-method-suggestion")).toBeNull();
    expect(screen.queryByText("boom")).toBeNull();
  });

  it("ignores a late answer for dumps that are no longer selected", async () => {
    const first = deferred<MethodSuggestion>();
    const second = deferred<MethodSuggestion>();
    suggestMock.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    await renderStage();
    await waitFor(() => expect(suggestMock).toHaveBeenCalledTimes(1));

    act(() => usePipelineStore.getState().updateForm({ sourcePaths: OTHER_DUMPS }));
    await waitFor(() => expect(suggestMock).toHaveBeenCalledTimes(2));
    expect(suggestMock.mock.calls[1][0]).toEqual(OTHER_DUMPS);

    // The stale answer for the first selection arrives last and says "Windows".
    await act(async () => { second.resolve(SUGGEST_POSITIONAL); });
    await act(async () => { first.resolve(SUGGEST_WINDOWS); });
    expect(screen.getByTestId("pipeline-method-suggestion")).toHaveAttribute("data-method", "positional");
  });

  it("ignores an answer that lands while the selection is still settling", async () => {
    const first = deferred<MethodSuggestion>();
    suggestMock.mockReturnValueOnce(first.promise).mockResolvedValue(SUGGEST_POSITIONAL);
    await renderStage();
    await waitFor(() => expect(suggestMock).toHaveBeenCalledTimes(1));

    act(() => usePipelineStore.getState().updateForm({ sourcePaths: OTHER_DUMPS }));
    await act(async () => { first.resolve(SUGGEST_WINDOWS); });
    expect(screen.queryByTestId("pipeline-method-suggestion")?.getAttribute("data-method")).not.toBe("windows_heap");
  });

  it("asks again with the key material of an encrypted cohort and shows the keyed method", async () => {
    const SUGGEST_ENCRYPTED: MethodSuggestion = {
      method: "positional", reason: "encrypted", dumps: [],
      reason_code: "method.encrypted", reason_params: { dump: "proc-1.msl", tag_status: "missing_key" },
    };
    const SUGGEST_SCUDO: MethodSuggestion = { method: "scudo", reason: "Every dump is a Scudo process slice.", dumps: [] };
    suggestMock.mockResolvedValueOnce(SUGGEST_ENCRYPTED).mockResolvedValue(SUGGEST_SCUDO);
    await renderStage();
    const notice = await screen.findByTestId("pipeline-method-suggestion");
    expect(notice).toHaveAttribute("data-method", "positional");
    expect(notice).toHaveTextContent("proc-1.msl is encrypted (missing_key)");

    act(() => usePipelineStore.getState().updateKeyInputs({ keyFile: " /keys/cek.bin ", passphrase: "s3cret" }));
    await waitFor(() => expect(suggestMock).toHaveBeenCalledTimes(2));
    expect(suggestMock.mock.calls[1]).toEqual([
      DUMPS, expect.any(AbortSignal), { key_file: "/keys/cek.bin", passphrase: "s3cret" }]);
    await waitFor(() =>
      expect(screen.getByTestId("pipeline-method-suggestion")).toHaveAttribute("data-method", "scudo"));
  });

  it("ignores the keyless answer once key material is entered", async () => {
    const keyless = deferred<MethodSuggestion>();
    suggestMock.mockReturnValueOnce(keyless.promise).mockResolvedValue(SUGGEST_POSITIONAL);
    await renderStage();
    await waitFor(() => expect(suggestMock).toHaveBeenCalledTimes(1));

    act(() => usePipelineStore.getState().updateKeyInputs({ keyFile: "/keys/cek.bin" }));
    await act(async () => { keyless.resolve(SUGGEST_WINDOWS); });
    expect(screen.queryByTestId("pipeline-method-suggestion")?.getAttribute("data-method")).not.toBe("windows_heap");
  });
});
