import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { discoveryAsDiffResult } from "@/components/image/discover-slots";
import { SiblingCandidateTable } from "@/components/image/SiblingCandidateTable";
import { DISCOVERY, provenRow } from "./discover-fixtures";

describe("SiblingCandidateTable proof copies", () => {
  it("shows how many addresses a low-entropy key was proven at, and nothing for a single copy", () => {
    const discovery = {
      ...DISCOVERY,
      members: [
        { ...DISCOVERY.members[0], proven: [
          provenRow({ rank: null, offset: null, key_id: "low", low_entropy: true, copies: 12 }),
          provenRow({ rank: null, offset: null, va: 0x8000, va_hex: "0x8000", key_id: "one" }),
        ] },
      ],
    };
    render(<SiblingCandidateTable result={discoveryAsDiffResult(discovery)} onJump={vi.fn()} discovery={discovery} />);
    const copies = screen.getAllByTestId("sibling-proof-copies");
    expect(copies).toHaveLength(1);
    expect(copies[0]).toHaveTextContent("proven at 12 addresses");
  });
});
