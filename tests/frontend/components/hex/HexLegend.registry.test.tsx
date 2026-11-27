import { beforeEach, describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { HexLegend } from "@/components/hex/HexLegend";
import { useHexStore, type HighlightRegion } from "@/stores/hex-store";

const region = (type: HighlightRegion["type"], kind?: string): HighlightRegion => ({
  offset: 0, length: 1, type, label: "x", ...(kind ? { kind } : {}),
});

beforeEach(() => useHexStore.setState({ dumpPath: "/d.msl", highlightedRegions: [] }));

describe("HexLegend reads the highlight registry", () => {
  it("lists every layer kind side by side with localised labels", () => {
    useHexStore.setState({
      highlightedRegions: [
        region("entropy"), region("search"), region("strings"), region("structure"),
        region("neighborhood"), region("pattern", "key_hit"), region("pattern", "yara_hit"),
        region("pattern", "vol3:linux.pslist.PsList"),
      ],
    });
    render(<HexLegend />);
    for (const label of ["Entropy Scan", "Search hits", "Strings", "Structure Scan", "Neighborhood",
      "Key finder hits", "YARA rule hits", "Vol3 rows: linux.pslist.PsList"]) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
  });

  it("shows an unregistered kind as its own entry, not as Pattern Match", () => {
    useHexStore.setState({ highlightedRegions: [region("pattern", "mystery_kind")] });
    render(<HexLegend />);
    expect(screen.getByTestId("hex-legend-kind-other")).toHaveTextContent("Highlights: mystery_kind");
    expect(screen.queryByText("Pattern Match")).toBeNull();
  });

  it("renders nothing when no layer, heap or page-state legend is active", () => {
    const { container } = render(<HexLegend />);
    expect(container).toBeEmptyDOMElement();
  });
});
