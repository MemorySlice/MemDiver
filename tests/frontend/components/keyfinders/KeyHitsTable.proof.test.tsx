import { describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { KeyHitRow } from "@/api/keyfinders";
import { KeyHitsTable } from "@/components/keyfinders/KeyHitsTable";

const hit = (metadata: Record<string, unknown>): KeyHitRow => ({
  finder: "aes_schedule", label: "aes128_schedule", addr: 4096, space: "va", length: 176, confidence: 1,
  metadata, va: 4096, vas_offset: 0, heap: null, region: null,
});
const renderRows = (rows: KeyHitRow[]) => render(
  <KeyHitsTable rows={rows} active={null} onRowClick={vi.fn()} onVerify={vi.fn()} />);

describe("KeyHitsTable proof column", () => {
  it("has a Proof header", () => {
    renderRows([hit({})]);
    expect(screen.getByRole("columnheader", { name: "Proof" })).toBeInTheDocument();
  });

  it("renders proven and unverified badges with class and detail tooltip", () => {
    renderRows([
      hit({ proof: "proven", proof_class: "D", proof_detail: "live key, role unknown" }),
      hit({ proof: "unverified", proof_class: "D", proof_detail: "candidate key, role unknown" }),
    ]);
    const [a, b] = screen.getAllByTestId("keyfinders-proof-badge");
    expect(a).toHaveTextContent("Proven D");
    expect(a).toHaveAttribute("title", "Proof class D · live key, role unknown");
    expect(b).toHaveTextContent("Unverified D");
    expect(b).toHaveAttribute("title", "Proof class D · candidate key, role unknown");
  });

  it("renders a test-vector status and an unknown status verbatim", () => {
    renderRows([hit({ proof: "test-vector" }), hit({ proof: "weird" })]);
    const [a, b] = screen.getAllByTestId("keyfinders-proof-badge");
    expect(a).toHaveTextContent("Test vector");
    expect(a).not.toHaveAttribute("title");
    expect(b).toHaveTextContent("weird");
  });

  it("shows 'not checked' when the hit has no proof metadata", () => {
    renderRows([hit({})]);
    const cell = screen.getByTestId("keyfinders-proof");
    expect(within(cell).getByText("not checked")).toBeInTheDocument();
    expect(within(cell).queryByTestId("keyfinders-proof-badge")).toBeNull();
  });

  it("draws proven and unverified with the shared verdict badge (icon + word)", () => {
    renderRows([hit({ proof: "proven" }), hit({ proof: "unverified" })]);
    const badges = screen.getAllByTestId("verdict-badge");
    expect(badges.map((b) => b.dataset.verdict)).toEqual(["pass", "indeterminate"]);
    expect(badges[0]).toHaveTextContent("Proven");
    expect(badges[0].className).not.toMatch(/text-green|text-amber/);
  });
});
