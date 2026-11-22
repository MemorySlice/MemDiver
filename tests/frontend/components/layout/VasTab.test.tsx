import { StrictMode } from "react";
import { describe, it, expect, beforeEach, vi, type Mock } from "vitest";
import { render, screen } from "@testing-library/react";
// See the comment in `ErrorBoundary.test.tsx`.
import "@testing-library/jest-dom/vitest";
import "@/i18n";

const ENTRIES = [{ start: 0x1000, size: 0x1000, name: "heap", captured: true }];

vi.mock("@/api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/api/client")>();
  return { ...actual, getVasRegions: vi.fn(async () => ({ vas_entries: ENTRIES })) };
});

// The real chart pulls in a chart backend; the entry count is what matters.
vi.mock("@/components/charts/VasChart", () => ({
  VasChart: ({ entries }: { entries: unknown[] }) => <p data-testid="vas-chart-stub">{entries.length}</p>,
}));

import { getVasRegions } from "@/api/client";
import { VasTab } from "@/components/layout/VasTab";

beforeEach(() => {
  (getVasRegions as unknown as Mock).mockClear();
});

describe("VasTab", () => {
  it("draws the fetched regions when it first mounts under StrictMode", async () => {
    // StrictMode runs mount -> cleanup -> mount; the cancelled first fetch must
    // not leave the tab believing the dump's regions were already fetched.
    render(
      <StrictMode>
        <VasTab dumpPath="/dumps/a.msl" active />
      </StrictMode>,
    );
    expect(await screen.findByText("1")).toBeInTheDocument();
  });

  it("does not refetch a dump whose regions already arrived", async () => {
    const { rerender } = render(<VasTab dumpPath="/dumps/a.msl" active />);
    expect(await screen.findByText("1")).toBeInTheDocument();
    rerender(<VasTab dumpPath="/dumps/a.msl" active={false} />);
    rerender(<VasTab dumpPath="/dumps/a.msl" active />);
    expect(await screen.findByText("1")).toBeInTheDocument();
    expect(getVasRegions).toHaveBeenCalledTimes(1);
  });

  it("draws nothing while inactive", () => {
    render(<VasTab dumpPath="/dumps/a.msl" active={false} />);
    expect(screen.queryByTestId("vas-chart-stub")).not.toBeInTheDocument();
    expect(getVasRegions).not.toHaveBeenCalled();
  });
});
