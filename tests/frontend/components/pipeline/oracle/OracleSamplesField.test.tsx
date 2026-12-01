import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { OracleEntry } from "@/api/oracles";
import { OracleSamplesField } from "@/components/pipeline/oracle/OracleSamplesField";
import { runRequestFromForm } from "@/stores/pipeline-run-request";
import { usePipelineStore } from "@/stores/pipeline-store";

const DUMPS = ["/s/gocryptfs_aes.msl", "/s/gocryptfs_xchacha.msl"];
const FORMAT: OracleEntry = {
  id: "o1", filename: "format:gocryptfs-gcm", sha256: "a".repeat(64), size: 0, shape: 2,
  head_lines: [], uploaded_at: 0, armed: true, description: null, format_kind: "gocryptfs-gcm",
};

describe("OracleSamplesField", () => {
  const PRISTINE = usePipelineStore.getState();

  beforeEach(() => {
    usePipelineStore.setState((s) => ({ form: { ...s.form, sourcePaths: DUMPS, oracleId: "o1", oracleSamples: null } }));
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("gives each further dump its own sample and sends one entry per dump", () => {
    render(<OracleSamplesField oracle={FORMAT} />);
    expect(screen.getByText("Sample for gocryptfs_xchacha.msl")).toBeInTheDocument();
    expect(screen.queryByTestId("oracle-sample-0")).toBeNull();
    fireEvent.change(screen.getByTestId("oracle-sample-1"), { target: { value: "/s/gocryptfs_xchacha.oracle" } });
    const form = usePipelineStore.getState().form;
    expect(form.oracleSamples).toEqual([null, "/s/gocryptfs_xchacha.oracle"]);
    expect(runRequestFromForm(form).oracle_samples).toEqual([null, "/s/gocryptfs_xchacha.oracle"]);
  });

  it("is hidden for an uploaded (non-format) oracle or a single dump", () => {
    const { rerender } = render(<OracleSamplesField oracle={{ ...FORMAT, format_kind: null }} />);
    expect(screen.queryByTestId("oracle-samples-field")).toBeNull();
    usePipelineStore.setState((s) => ({ form: { ...s.form, sourcePaths: DUMPS.slice(0, 1) } }));
    rerender(<OracleSamplesField oracle={FORMAT} />);
    expect(screen.queryByTestId("oracle-samples-field")).toBeNull();
  });
});
