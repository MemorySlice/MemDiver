import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
// Real i18n bundle: the English strings guard against a missing key.
import "@/i18n";

// The browse dialog has its own test; here it stands in for "the user picked a file".
const PICKED = "/keys/picked.bin";
const fileBrowserProps = vi.hoisted(() => ({ last: null as Record<string, unknown> | null }));
vi.mock("@/components/wizard/FileBrowser", () => ({
  FileBrowser: (props: { onSelect: (p: string) => void } & Record<string, unknown>) => {
    fileBrowserProps.last = props;
    return (
      <button type="button" onClick={() => props.onSelect(PICKED)}>
        pick-file
      </button>
    );
  },
}));

const { PipelineKeyMaterial } = await import("@/components/pipeline/stages/PipelineKeyMaterial");
const { usePipelineStore } = await import("@/stores/pipeline-store");

const PRISTINE = usePipelineStore.getState();

afterEach(() => {
  usePipelineStore.setState(PRISTINE, true);
  fileBrowserProps.last = null;
});

describe("PipelineKeyMaterial", () => {
  it("renders the passphrase as a password field without autocomplete", () => {
    render(<PipelineKeyMaterial />);
    expect(screen.getByText("Encrypted .msl dumps")).toBeInTheDocument();
    const passphrase = screen.getByTestId("pipeline-passphrase");
    expect(passphrase).toHaveAttribute("type", "password");
    expect(passphrase).toHaveAttribute("autocomplete", "off");
  });

  it("writes typed values into the store's keyInputs", () => {
    render(<PipelineKeyMaterial />);
    fireEvent.change(screen.getByTestId("pipeline-passphrase"), { target: { value: " s3cret " } });
    fireEvent.change(screen.getByTestId("pipeline-key-file"), { target: { value: "/keys/cek.bin" } });
    fireEvent.change(screen.getByTestId("pipeline-kem-key-file"), { target: { value: "/keys/kem.key" } });
    expect(usePipelineStore.getState().keyInputs).toEqual({
      keyFile: "/keys/cek.bin", passphrase: " s3cret ", kemKeyFile: "/keys/kem.key",
    });
  });

  it.each([
    ["pipeline-key-file-browse", "keyFile"],
    ["pipeline-kem-key-file-browse", "kemKeyFile"],
  ] as const)("%s opens a single-file browser and fills %s", (button, field) => {
    render(<PipelineKeyMaterial />);
    expect(screen.queryByText("pick-file")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId(button));
    expect(fileBrowserProps.last).toMatchObject({ allFiles: true, allowDirectorySelection: false });
    fireEvent.click(screen.getByText("pick-file"));
    expect(usePipelineStore.getState().keyInputs[field]).toBe(PICKED);
    expect(screen.queryByText("pick-file")).not.toBeInTheDocument();
  });

  it("starts open when this tab already holds key material", () => {
    usePipelineStore.getState().updateKeyInputs({ keyFile: "/k" });
    render(<PipelineKeyMaterial />);
    expect(screen.getByTestId("pipeline-key-material")).toHaveAttribute("open");
  });
});
