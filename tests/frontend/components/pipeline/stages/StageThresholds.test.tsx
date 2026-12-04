import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
// Real i18n bundle on purpose: these tests assert the rendered ENGLISH strings,
// which is the only guard in this repo against a missing or typo'd key.
import "@/i18n";

import type { PipelineRunRequest } from "@/api/pipeline";
import { usePipelineStore } from "@/stores/pipeline-store";

/**
 * Check how the threshold form builds the pipeline request.
 *
 * Include the plugin and N-sweep fields when their options are
 * selected. Omit each field when its option is clear.
 */

const { runPipelineMock, uploadPcapMock } = vi.hoisted(() => ({
  runPipelineMock: vi.fn(),
  uploadPcapMock: vi.fn(),
}));

vi.mock("@/api/pipeline", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/pipeline")>()),
  runPipeline: runPipelineMock,
  uploadPcap: uploadPcapMock,
}));

const DUMPS = ["/dumps/run-1/gcore.core", "/dumps/run-2/gcore.core"];

async function renderStage(): Promise<void> {
  const { StageThresholds } = await import(
    "@/components/pipeline/stages/StageThresholds"
  );
  render(<StageThresholds onAdvance={vi.fn()} />);
}

/** Click "Run pipeline" and return the body the form actually posted. */
async function submit(): Promise<PipelineRunRequest> {
  fireEvent.click(screen.getByRole("button", { name: "Run pipeline" }));
  await waitFor(() => expect(runPipelineMock).toHaveBeenCalledTimes(1));
  return runPipelineMock.mock.calls[0][0] as PipelineRunRequest;
}

describe("StageThresholds request body", () => {
  const PRISTINE = usePipelineStore.getState();

  beforeEach(() => {
    runPipelineMock.mockReset();
    runPipelineMock.mockResolvedValue({ task_id: "task-1", status: "pending" });
    usePipelineStore.setState({
      ...PRISTINE,
      stage: "thresholds",
      form: {
        ...PRISTINE.form,
        sourcePaths: DUMPS,
        oracleId: "oracle-1",
      },
    });
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("omits emit and nsweep entirely while both boxes are unchecked", async () => {
    await renderStage();
    const body = await submit();

    // Opting out must not add null keys either, or the backend's
    // `Optional[...] is not None` gating would still fire. A new hunt is on the
    // automatic method, whose untouched reduce settings are not sent at all.
    expect(Object.keys(body).sort()).toEqual([
      "brute_force",
      "method",
      "oracle_id",
      "source_paths",
    ]);
    expect(body.method).toBe("auto");
    expect("emit" in body).toBe(false);
    expect("nsweep" in body).toBe(false);
  });

  it("records the method the submit response announced, so the run knows its stages", async () => {
    runPipelineMock.mockResolvedValue({
      task_id: "task-1", status: "pending",
      method_effective: "go_heap", method_source: "auto", method_reason: "Go.",
      method_reason_code: "method.go_heap", method_reason_params: { go_version: "go1.22" },
    });
    await renderStage();
    await submit();
    await waitFor(() => expect(usePipelineStore.getState().taskId).toBe("task-1"));
    expect(usePipelineStore.getState().methodOutcome).toEqual({
      method_effective: "go_heap", method_source: "auto", method_reason: "Go.",
      method_reason_code: "method.go_heap", method_reason_params: { go_version: "go1.22" },
    });
  });

  it("dispatches rank order with an N-derived (auto) floor on the positional method", async () => {
    usePipelineStore.getState().updateForm({ autoMethod: false });
    await renderStage();
    expect(screen.getByRole("combobox", { name: "Variance" })).toHaveValue("rank");
    expect(screen.getByTestId("reduce-min-variance")).toHaveValue(null);
    expect(screen.getByTestId("reduce-min-variance")).toHaveAttribute("placeholder", "auto (from N)");
    const body = await submit();
    expect(body.reduce?.order).toBe("rank");
    expect(body.reduce?.min_variance ?? null).toBeNull();
  });

  it("offers rank, offset and variance orders", async () => {
    await renderStage();
    const values = Array.from(
      (screen.getByTestId("reduce-order") as HTMLSelectElement).options,
    ).map((option) => option.value);
    expect(values).toEqual(["rank", "offset", "variance"]);
  });

  it("previews the auto floor for the selected dump count, and an explicit floor wins", async () => {
    usePipelineStore.getState().updateForm({
      sourcePaths: Array.from({ length: 20 }, (_, i) => `/d/${i}.msl`),
    });
    await renderStage();
    expect(screen.getByTestId("reduce-min-variance-hint")).toHaveTextContent("Auto: 1500 for 20 dumps");
    fireEvent.change(screen.getByTestId("reduce-min-variance"), { target: { value: "2200" } });
    expect(screen.getByTestId("reduce-min-variance-hint")).toHaveTextContent(/Explicit floor/);
    expect((await submit()).reduce?.min_variance).toBe(2200);
    runPipelineMock.mockClear();
    // Clearing the field returns to auto.
    fireEvent.change(screen.getByTestId("reduce-min-variance"), { target: { value: "" } });
    expect(usePipelineStore.getState().form.reduce.min_variance).toBeNull();
  });

  it("retains the configured floor when switching back to fixed mode", async () => {
    usePipelineStore.getState().updateForm({ reduce: { order: "variance", min_variance: 2300 } });
    await renderStage();
    fireEvent.change(screen.getByRole("combobox", { name: "Variance" }), { target: { value: "offset" } });
    expect((await submit()).reduce).toMatchObject({ order: "offset", min_variance: 2300 });
  });

  it("includes emit with the backend defaults once the plugin box is checked", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("emit-enable"));
    const body = await submit();

    expect(body.emit).toEqual({
      name: "memdiver_plugin",
      min_static_ratio: 0.3,
      template: "auto",
    });
    // Enabling emit must not smuggle in nsweep.
    expect("nsweep" in body).toBe(false);
  });

  it("defaults to the auto template and sends it explicitly", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("emit-enable"));
    expect(screen.getByTestId("emit-template")).toHaveValue("auto");
    expect(screen.getByTestId("emit-template-hint")).toHaveTextContent(/anchor plugin instead/);
    const body = await submit();

    expect(body.emit?.template).toBe("auto");
    expect("escalate" in body).toBe(false);
  });

  it("offers auto, anchor and proven, auto first", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("emit-enable"));
    const options = [...(screen.getByTestId("emit-template") as HTMLSelectElement).options].map((o) => o.value);
    expect(options).toEqual(["auto", "anchor", "proven"]);
  });

  it("sends an emit form persisted without a template as auto", async () => {
    usePipelineStore.getState().updateForm({ emit: { name: "old" } });
    await renderStage();
    expect(screen.getByTestId("emit-template")).toHaveValue("auto");
    expect((await submit()).emit).toEqual({ name: "old", template: "auto" });
  });

  it("sends template=proven when the proven plugin is chosen, and template=anchor explicitly for anchor", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("emit-enable"));
    fireEvent.change(screen.getByTestId("emit-template"), { target: { value: "proven" } });
    expect(screen.getByTestId("emit-template-hint")).toHaveTextContent(/first-party format oracle/);
    const body = await submit();
    expect(body.emit).toEqual({
      name: "memdiver_plugin",
      min_static_ratio: 0.3,
      template: "proven",
    });

    fireEvent.change(screen.getByTestId("emit-template"), { target: { value: "anchor" } });
    expect(usePipelineStore.getState().form.emit?.template).toBe("anchor");
    runPipelineMock.mockClear();
    expect((await submit()).emit?.template).toBe("anchor");
  });

  it("checks escalation by default and leaves it to the server default (ON)", async () => {
    await renderStage();
    expect(screen.getByTestId("escalate-enable")).toBeChecked();
    const body = await submit();
    expect("escalate" in body).toBe(false);
  });

  it("sends escalate=false explicitly once the box is unchecked", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("escalate-enable"));
    const body = await submit();
    expect(body.escalate).toBe(false);
  });

  it("sends expected_keys only when set, as an integer minimum", async () => {
    await renderStage();
    expect(screen.getByText("Expected keys (at least)")).toBeInTheDocument();
    expect("expected_keys" in (await submit())).toBe(false);
    runPipelineMock.mockClear();
    fireEvent.change(screen.getByTestId("expected-keys"), { target: { value: "2" } });
    expect((await submit()).expected_keys).toBe(2);
    runPipelineMock.mockClear();
    fireEvent.change(screen.getByTestId("expected-keys"), { target: { value: "" } });
    expect("expected_keys" in (await submit())).toBe(false);
  });

  it("pre-fills 2 expected keys for a pcap (TLS 1.3) run, with the TLS hint", async () => {
    usePipelineStore.getState().updateForm({ oracleId: null, pcapPath: "/caps/tls13.pcap" });
    await renderStage();
    expect(screen.getByTestId("expected-keys")).toHaveValue(2);
    expect(screen.getByTestId("expected-keys-hint")).toHaveTextContent(/client and server application traffic secrets/);
    expect(screen.getByTestId("expected-keys-hint")).toHaveTextContent(/Exporter, handshake, key-update and ECH secrets are extra/);
  });

  it("never overwrites an expected-keys value the analyst already chose", async () => {
    usePipelineStore.getState().updateForm({ pcapPath: "/caps/tls13.pcap", expectedKeys: 5 });
    await renderStage();
    expect(screen.getByTestId("expected-keys")).toHaveValue(5);
  });

  it("round-trips the plugin-name field into emit.name", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("emit-enable"));
    fireEvent.change(screen.getByTestId("emit-name"), {
      target: { value: "gocryptfs_keys" },
    });
    const body = await submit();

    expect(body.emit?.name).toBe("gocryptfs_keys");
    expect(usePipelineStore.getState().form.emit?.name).toBe("gocryptfs_keys");
  });

  it("refuses a plugin name that is no Python identifier before posting the run", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("emit-enable"));
    fireEvent.change(screen.getByTestId("emit-name"), {
      target: { value: "chatgpt_Load-Cpu" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Run pipeline" }));

    expect(await screen.findByText(/is not a Python identifier/)).toHaveTextContent(
      /"chatgpt_Load-Cpu".*Try "chatgpt_Load_Cpu"/,
    );
    expect(runPipelineMock).not.toHaveBeenCalled();
  });

  it("leaves a blank plugin name to the backend default", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("emit-enable"));
    fireEvent.change(screen.getByTestId("emit-name"), { target: { value: "  " } });
    const body = await submit();

    expect(body.emit?.name).toBe("  ");
  });

  it("round-trips the min static ratio into emit.min_static_ratio", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("emit-enable"));
    fireEvent.change(screen.getByTestId("emit-min-static-ratio"), {
      target: { value: "0.55" },
    });
    const body = await submit();

    expect(body.emit?.min_static_ratio).toBe(0.55);
  });

  it("drops emit again when the box is unchecked", async () => {
    await renderStage();
    const box = screen.getByTestId("emit-enable");
    fireEvent.click(box);
    fireEvent.click(box);
    const body = await submit();

    expect("emit" in body).toBe(false);
    expect(usePipelineStore.getState().form.emit).toBeNull();
  });

  it("includes nsweep with the N ladder clamped to the selected dumps", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("nsweep-enable"));
    // Two dumps -> the CLI ladder (1,3,5,...) filtered to <= 2, plus the
    // corpus size itself so the sweep ends on the full fold.
    expect(screen.getByTestId("nsweep-n-values")).toHaveValue("1,2");
    const body = await submit();

    expect(body.nsweep).toEqual({ n_values: [1, 2] });
    expect("emit" in body).toBe(false);
  });

  it("round-trips edited N values into nsweep.n_values", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("nsweep-enable"));
    fireEvent.change(screen.getByTestId("nsweep-n-values"), {
      target: { value: "1, 2, 4" },
    });
    const body = await submit();

    expect(body.nsweep?.n_values).toEqual([1, 2, 4]);
  });

  it("ignores a half-typed N list instead of posting NaN", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("nsweep-enable"));
    fireEvent.change(screen.getByTestId("nsweep-n-values"), {
      target: { value: "2," },
    });
    const body = await submit();

    expect(body.nsweep?.n_values).toEqual([2]);
  });

  it("round-trips the sweep stride into nsweep.stride", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("nsweep-enable"));
    fireEvent.change(screen.getByTestId("nsweep-stride"), {
      target: { value: "8" },
    });
    const body = await submit();

    // The sweep carries its OWN stride and inherits nothing from the
    // brute-force panel, so this must reach the wire on its own.
    expect(body.nsweep?.stride).toBe(8);
    expect(body.brute_force?.stride).toBe(1);
  });

  it("maps the first-hit checkbox to the INVERSE of exhaustive", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("nsweep-enable"));
    const firstHit = screen.getByTestId("nsweep-first-hit");

    // Unchecked is the backend default: sweep every candidate.
    expect(firstHit).not.toBeChecked();

    fireEvent.click(firstHit);
    expect(firstHit).toBeChecked();
    expect(usePipelineStore.getState().form.nsweep?.exhaustive).toBe(false);

    fireEvent.click(firstHit);
    expect(firstHit).not.toBeChecked();
    expect(usePipelineStore.getState().form.nsweep?.exhaustive).toBe(true);
  });

  it("posts the checked first-hit box as exhaustive: false", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("nsweep-enable"));
    fireEvent.click(screen.getByTestId("nsweep-first-hit"));
    const body = await submit();

    expect(body.nsweep?.exhaustive).toBe(false);
  });

  it("preserves stride and exhaustive across an off/on toggle", async () => {
    await renderStage();
    const box = screen.getByTestId("nsweep-enable");
    fireEvent.click(box);
    fireEvent.change(screen.getByTestId("nsweep-stride"), {
      target: { value: "8" },
    });
    fireEvent.click(screen.getByTestId("nsweep-first-hit"));

    // Regression guard: toggling the sweep off and on used to rebuild a bare
    // `{ n_values }`, silently discarding the recipe's candidate grid.
    fireEvent.click(box);
    fireEvent.click(box);

    expect(screen.getByTestId("nsweep-stride")).toHaveValue(8);
    expect(screen.getByTestId("nsweep-first-hit")).toBeChecked();

    const body = await submit();
    expect(body.nsweep?.stride).toBe(8);
    expect(body.nsweep?.exhaustive).toBe(false);
  });

  it("sends both keys when both boxes are checked", async () => {
    await renderStage();
    fireEvent.click(screen.getByTestId("emit-enable"));
    fireEvent.click(screen.getByTestId("nsweep-enable"));
    const body = await submit();

    expect(body.emit).toBeTruthy();
    expect(body.nsweep).toBeTruthy();
  });
});

describe("StageThresholds nsweep on a pcap-oracle run", () => {
  const PRISTINE = usePipelineStore.getState();

  beforeEach(() => {
    runPipelineMock.mockReset();
    runPipelineMock.mockResolvedValue({ task_id: "task-2", status: "pending" });
    usePipelineStore.setState({
      ...PRISTINE,
      stage: "thresholds",
      form: {
        ...PRISTINE.form,
        sourcePaths: DUMPS,
        oracleId: null,
        pcapPath: "/pcaps/session.pcapng",
        nsweep: { n_values: [1, 2] },
      },
    });
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("offers the sweep and posts it alongside the capture", async () => {
    await renderStage();

    // P2.2: the sweep re-runs whichever oracle the run armed, so a pcap run
    // reaches it too — the checkbox that used to be hard-gated is live.
    expect(screen.getByTestId("nsweep-enable")).toBeEnabled();
    expect(screen.getByTestId("nsweep-enable")).toBeChecked();
    expect(
      screen.getByText(/through the same pcap oracle/i),
    ).toBeInTheDocument();

    const body = await submit();
    expect(body.nsweep).toEqual({ n_values: [1, 2] });
    expect(body.pcap_path).toBe("/pcaps/session.pcapng");
    // Still exactly one oracle source: no BYO oracle id rides along.
    expect(body.oracle_id).toBeUndefined();
  });

  it("still lets the sweep be turned off on a pcap run", async () => {
    await renderStage();

    fireEvent.click(screen.getByTestId("nsweep-enable"));
    expect(screen.getByTestId("nsweep-enable")).not.toBeChecked();

    const body = await submit();
    expect("nsweep" in body).toBe(false);
  });
});

describe("StageThresholds optional-stage labels", () => {
  const PRISTINE = usePipelineStore.getState();

  beforeEach(() => {
    usePipelineStore.setState({
      ...PRISTINE,
      stage: "thresholds",
      form: { ...PRISTINE.form, sourcePaths: DUMPS, oracleId: "oracle-1" },
    });
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("renders the English section headings and opt-in labels", async () => {
    await renderStage();

    expect(screen.getByText("Volatility 3 plugin")).toBeInTheDocument();
    expect(screen.getByText("N-sweep report")).toBeInTheDocument();
    expect(
      screen.getByText("Emit a Volatility 3 plugin from the best hit"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "Run the N-sweep harness and build the interactive report",
      ),
    ).toBeInTheDocument();
  });

  it("advertises only the stages the run will actually execute", async () => {
    await renderStage();
    const runButton = screen.getByRole("button", { name: "Run pipeline" });

    // The old copy promised "-> sweep -> emit" unconditionally, on a form that
    // could not request either stage.
    expect(runButton).toHaveAttribute(
      "title",
      "Start consensus → reduce → verify",
    );

    fireEvent.click(screen.getByTestId("emit-enable"));
    expect(runButton).toHaveAttribute(
      "title",
      "Start consensus → reduce → verify → emit",
    );

    fireEvent.click(screen.getByTestId("nsweep-enable"));
    expect(runButton).toHaveAttribute(
      "title",
      "Start consensus → reduce → verify → sweep → emit",
    );
  });
});

describe("StageThresholds heap policy", () => {
  const PRISTINE = usePipelineStore.getState();

  beforeEach(() => {
    runPipelineMock.mockReset();
    runPipelineMock.mockResolvedValue({ task_id: "task-1", status: "pending" });
    usePipelineStore.setState({
      ...PRISTINE,
      stage: "thresholds",
      form: { ...PRISTINE.form, sourcePaths: DUMPS, oracleId: "oracle-1" },
    });
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("shows Automatic (default) and sends no heap_policy while untouched", async () => {
    await renderStage();
    const select = screen.getByTestId("pipeline-heap-policy-select");
    expect(select).toHaveValue("");
    expect(screen.getByRole("option", { name: "Automatic (default)" })).toBeInTheDocument();
    const body = await submit();
    // The automatic method sends no untouched reduce settings at all.
    expect(body).not.toHaveProperty("reduce");
  });

  it("sends no heap_policy inside reduce on an untouched positional run", async () => {
    usePipelineStore.getState().updateForm({ autoMethod: false });
    await renderStage();
    const body = await submit();
    expect(body.method).toBe("positional");
    expect(body.reduce).not.toHaveProperty("heap_policy");
  });

  it("returning to Automatic removes heap_policy from the request again", async () => {
    await renderStage();
    const select = screen.getByTestId("pipeline-heap-policy-select");
    fireEvent.change(select, { target: { value: "mask" } });
    fireEvent.change(select, { target: { value: "" } });
    expect(select).toHaveValue("");
    expect(usePipelineStore.getState().form.reduce).not.toHaveProperty("heap_policy");
    const body = await submit();
    // Back at the defaults, so the automatic method sends no reduce at all.
    expect(body).not.toHaveProperty("reduce");
  });

  it("sends the chosen heap_policy inside reduce", async () => {
    await renderStage();
    fireEvent.change(screen.getByTestId("pipeline-heap-policy-select"), {
      target: { value: "mask" },
    });
    const body = await submit();
    expect(body.reduce?.heap_policy).toBe("mask");
  });
});

describe("StageThresholds Android Scudo method", () => {
  const PRISTINE = usePipelineStore.getState();
  const PLUGIN_NOTE = /Volatility 3 plugin generation is not supported yet/;

  beforeEach(() => {
    runPipelineMock.mockReset();
    runPipelineMock.mockResolvedValue({ task_id: "task-1", status: "pending" });
    usePipelineStore.setState({
      ...PRISTINE,
      stage: "thresholds",
      form: { ...PRISTINE.form, sourcePaths: DUMPS, oracleId: "oracle-1" },
    });
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  async function chooseScudo(): Promise<void> {
    await renderStage();
    fireEvent.click(screen.getByTestId("pipeline-method-scudo"));
  }

  it("starts on the automatic method, with the positional settings still shown", async () => {
    await renderStage();
    expect(screen.getByTestId("pipeline-method-auto")).toBeChecked();
    expect(screen.getByTestId("pipeline-heap-policy-select")).toBeInTheDocument();

    const body = await submit();
    expect(Object.keys(body).sort()).toEqual([
      "brute_force",
      "method",
      "oracle_id",
      "source_paths",
    ]);
  });

  it("posts the explicit positional method with its reduce settings", async () => {
    await renderStage();
    fireEvent.click(screen.getByRole("radio", { name: /Positional consensus/ }));
    const body = await submit();
    expect(body.method).toBe("positional");
    expect(body.reduce).toEqual(PRISTINE.form.reduce);
  });

  it("posts scudo instead of reduce once the method is chosen", async () => {
    await chooseScudo();
    const body = await submit();

    expect(body.scudo).toEqual({ allocator: "auto" });
    expect(Object.keys(body).sort()).toEqual([
      "brute_force",
      "oracle_id",
      "scudo",
      "source_paths",
    ]);
  });

  it("can force the allocator", async () => {
    await chooseScudo();
    fireEvent.click(screen.getByTestId("pipeline-scudo-force"));
    expect((await submit()).scudo).toEqual({ allocator: "scudo" });
  });

  it("sends the key sizes typed for the secret", async () => {
    await chooseScudo();
    fireEvent.change(screen.getByTestId("pipeline-scudo-key-sizes"), {
      target: { value: "32, 48" },
    });
    expect((await submit()).brute_force?.key_sizes).toEqual([32, 48]);
  });

  it("keeps the last valid key sizes while the field is half typed", async () => {
    await chooseScudo();
    fireEvent.change(screen.getByTestId("pipeline-scudo-key-sizes"), {
      target: { value: "48" },
    });
    fireEvent.change(screen.getByTestId("pipeline-scudo-key-sizes"), {
      target: { value: "" },
    });
    expect((await submit()).brute_force?.key_sizes).toEqual([48]);
  });

  it("hides the variance thresholds, which the method does not use", async () => {
    await chooseScudo();
    expect(screen.queryByTestId("pipeline-heap-policy-select")).toBeNull();
    expect(screen.queryByText("Search-reduce")).toBeNull();
  });

  it("offers its own block plugin: one template, no variance knobs", async () => {
    await chooseScudo();
    expect(screen.getByTestId("emit-enable")).toBeEnabled();
    expect(screen.getByTestId("emit-hint")).toHaveTextContent(
      /Volatility 3 plugin generation is supported with the Android Scudo method/);
    expect(screen.getByTestId("emit-hint")).toHaveTextContent(/Scudo block header/);
    expect(screen.getByTestId("emit-hint")).not.toHaveTextContent(PLUGIN_NOTE);
    fireEvent.click(screen.getByTestId("emit-enable"));
    expect(screen.getByTestId("emit-heap-plugin")).toBeInTheDocument();
    expect(screen.queryByTestId("emit-template")).toBeNull();
    expect(screen.queryByTestId("emit-min-static-ratio")).toBeNull();
    // An armed-oracle run checks every dump with that oracle: no capture list.
    expect(screen.queryByTestId("emit-test-pcaps")).toBeNull();

    const body = await submit();
    expect(body.scudo).toEqual({ allocator: "auto" });
    expect(body.emit).toMatchObject({ name: "memdiver_plugin", template: "auto" });
    expect(body.emit).not.toHaveProperty("test_pcaps");
  });

  /** Drop *name* on the capture row of dump *index*; the mock answers with *stored*. */
  async function dropCapture(index: number, name: string, stored: string): Promise<void> {
    uploadPcapMock.mockResolvedValueOnce({ pcap_path: stored, filename: name, size: 4 });
    fireEvent.drop(screen.getByTestId(`emit-test-pcap-${index}`), {
      dataTransfer: { files: [new File(["\xd4\xc3\xb2\xa1"], name)] },
    });
    await waitFor(() => expect(screen.getByTestId(`emit-test-pcap-name-${index}`)).toHaveTextContent(name));
  }

  it("uploads one test capture per dump on a pcap run and sends it once one is set", async () => {
    uploadPcapMock.mockReset();
    usePipelineStore.getState().updateForm({ pcapPath: "/caps/run-0.pcap", oracleId: null });
    await chooseScudo();
    fireEvent.click(screen.getByTestId("emit-enable"));
    expect(screen.getByTestId("emit-test-pcaps")).toBeInTheDocument();
    // Dump 1 shows the run's capture; the others pair by name while none is chosen.
    expect(screen.getByTestId("emit-test-pcap-name-0")).toHaveTextContent("run-0.pcap");
    expect(screen.getByTestId("emit-test-pcap-name-1")).toHaveTextContent(/same name/);

    // Uploaded and removed again: all empty sends no list (each dump pairs by name).
    await dropCapture(0, "a.pcap", "/srv/uploads/pcaps/0001.pcap");
    fireEvent.click(screen.getByTestId("emit-test-pcap-clear-0"));
    expect(usePipelineStore.getState().form.emit?.test_pcaps).toBeNull();

    // The row shows the picked name, not the stored uuid name.
    await dropCapture(1, "run-2.pcap", "/srv/uploads/pcaps/0002.pcap");
    expect(uploadPcapMock).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId("emit-test-pcap-name-1")).not.toHaveTextContent("0002");
    const body = await submit();
    expect(body.pcap_path).toBe("/caps/run-0.pcap");
    // Dump 1 keeps the run's capture.
    expect(body.emit?.test_pcaps).toEqual(["/caps/run-0.pcap", "/srv/uploads/pcaps/0002.pcap"]);
  });

  it("opens the file dialog for a pcap from the capture button", async () => {
    uploadPcapMock.mockReset();
    usePipelineStore.getState().updateForm({ pcapPath: "/caps/run-0.pcap", oracleId: null });
    await chooseScudo();
    fireEvent.click(screen.getByTestId("emit-enable"));
    const click = vi.spyOn(HTMLInputElement.prototype, "click").mockImplementation(function (
      this: HTMLInputElement,
    ) {
      expect(this.type).toBe("file");
      expect(this.accept).toBe(".pcap,.pcapng,.cap");
    });
    try {
      fireEvent.click(screen.getByTestId("emit-test-pcap-pick-1"));
      expect(click).toHaveBeenCalledTimes(1);
    } finally {
      click.mockRestore();
    }
  });

  it("shows a failed capture upload on its row and keeps the list empty", async () => {
    uploadPcapMock.mockReset();
    uploadPcapMock.mockRejectedValueOnce(new Error("unsupported capture suffix '.txt'"));
    usePipelineStore.getState().updateForm({ pcapPath: "/caps/run-0.pcap", oracleId: null });
    await chooseScudo();
    fireEvent.click(screen.getByTestId("emit-enable"));
    fireEvent.drop(screen.getByTestId("emit-test-pcap-1"), {
      dataTransfer: { files: [new File(["x"], "notes.txt")] },
    });
    await waitFor(() => expect(screen.getByTestId("emit-test-pcap-error-1"))
      .toHaveTextContent(/unsupported capture suffix/));
    expect(usePipelineStore.getState().form.emit?.test_pcaps ?? null).toBeNull();
  });

  it("shows no such note on the positional method", async () => {
    await renderStage();
    expect(screen.getByTestId("emit-enable")).toBeEnabled();
    expect(screen.getByTestId("emit-hint")).not.toHaveTextContent(PLUGIN_NOTE);
  });

  it("locks the N-sweep and says why", async () => {
    await chooseScudo();
    expect(screen.getByTestId("nsweep-enable")).toBeDisabled();
    expect(screen.getByText(/not available with the Android Scudo method/)).toBeInTheDocument();
  });

  it("keeps an already-enabled plugin on template auto and drops the sweep", async () => {
    usePipelineStore.getState().updateForm({
      emit: { name: "p", template: "anchor" },
      nsweep: { n_values: [2] },
    });
    await chooseScudo();

    const body = await submit();
    expect(body.emit).toMatchObject({ name: "p", template: "auto" });
    expect(body).not.toHaveProperty("nsweep");
  });

  it("returns to the positional method with its thresholds intact", async () => {
    await chooseScudo();
    fireEvent.click(screen.getByRole("radio", { name: /Positional consensus/ }));

    const body = await submit();
    expect(body).not.toHaveProperty("scudo");
    expect(body.reduce).toEqual(PRISTINE.form.reduce);
  });

  it("does not carry a Scudo key size over to a positional run", async () => {
    await chooseScudo();
    fireEvent.change(screen.getByTestId("pipeline-scudo-key-sizes"), {
      target: { value: "48" },
    });
    fireEvent.click(screen.getByRole("radio", { name: /Positional consensus/ }));

    expect(usePipelineStore.getState().form.bruteForce.key_sizes).toEqual([32]);
    fireEvent.click(screen.getByTestId("pipeline-method-scudo"));
    expect(screen.getByTestId("pipeline-scudo-key-sizes")).toHaveValue("32");
  });

  it("shows a server refusal as its sentence, not as JSON", async () => {
    const { ApiError } = await import("@/api/client");
    runPipelineMock.mockRejectedValue(
      new ApiError(
        400,
        JSON.stringify({ error: "dump.bin is a raw dump", code: "scudo.not_msl", category: "UNSUPPORTED" }),
      ),
    );
    await chooseScudo();
    fireEvent.click(screen.getByRole("button", { name: "Run pipeline" }));

    expect(await screen.findByText("dump.bin is a raw dump")).toBeInTheDocument();
  });

  it("refuses a single dump before asking the server", async () => {
    usePipelineStore.getState().updateForm({ sourcePaths: [DUMPS[0]] });
    await chooseScudo();
    fireEvent.click(screen.getByRole("button", { name: "Run pipeline" }));

    expect(await screen.findByText(/needs at least 2/)).toBeInTheDocument();
    expect(runPipelineMock).not.toHaveBeenCalled();
  });
});
