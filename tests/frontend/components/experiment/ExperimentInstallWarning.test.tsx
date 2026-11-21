import { afterEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import "@/i18n";
import { ExperimentPanel } from "@/components/experiment/ExperimentPanel";

vi.mock("@/components/charts/ConvergenceChart", () => ({ ConvergenceChart: () => null }));

afterEach(() => vi.unstubAllGlobals());

it("shows the install warning before opening an experiment stream", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json(
    { code: "capture.extra_required" }, { status: 412 },
  )));
  render(<ExperimentPanel />);
  fireEvent.change(screen.getByTestId("experiment-target"), { target: { value: "/target" } });
  fireEvent.click(screen.getByTestId("experiment-run"));
  const dialog = await screen.findByRole("dialog", { name: "Capture tools required" });
  expect(within(dialog).getByText("python -m pip install 'memdiver[capture]'")).toBeInTheDocument();
  fireEvent.keyDown(document, { key: "Escape" });
  expect(screen.queryByTestId("capture-install-warning")).not.toBeInTheDocument();
  expect(screen.getByTestId("experiment-target")).toHaveValue("/target");
});
