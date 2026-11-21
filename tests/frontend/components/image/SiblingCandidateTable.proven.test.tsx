import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { SiblingDiffResult } from "@/api/image-siblings";
import { SiblingCandidateTable } from "@/components/image/SiblingCandidateTable";
import type { DiscoverResult } from "@/api/vol3-discover";
import { DISCOVERY, provenRow } from "./discover-fixtures";

const cand = (rank: number) => ({
  rank, length: 64, score: 0.5, slab_offset: rank * 64, taxonomy: "session_secret_candidate",
  members: [
    { pid: 20, va: 0x7000 + rank, va_hex: "0x7000", share_class: "private" },
    { pid: 21, va: 0x9000 + rank, va_hex: "0x9000", share_class: "private" },
  ],
});
const DIFF: SiblingDiffResult = {
  image: "/img.lime",
  members: [
    { pid: 20, comm: "dropbear", role: "child", view_path: "/case/p20.mdview" },
    { pid: 21, comm: "dropbear", role: "child", view_path: "/case/p21.mdview" },
  ],
  regime: { regime: "module_relative", reason: "", explanation: "", shape: "forked" },
  num_candidates: 2, candidates: [cand(1), cand(2)],
};

const rowOf = (rank: number) => screen.getAllByTestId("sibling-candidate-row").find((r) => r.dataset.rank === String(rank))!;

describe("SiblingCandidateTable Proven / Oracle columns", () => {
  it("has the two new column headers", () => {
    render(<SiblingCandidateTable result={DIFF} onJump={vi.fn()} />);
    expect(screen.getByRole("columnheader", { name: "Proven" })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Oracle" })).toBeInTheDocument();
  });

  it("says 'not checked' and offers no export before a discovery", () => {
    render(<SiblingCandidateTable result={DIFF} onJump={vi.fn()} onExport={vi.fn()} />);
    for (const cell of screen.getAllByTestId("sibling-proven-cell")) expect(cell.dataset.proven).toBe("notChecked");
    expect(screen.queryByTestId("sibling-export-plugin")).toBeNull();
  });

  it("marks proven and unverified rows from the discovery and names the proving chain", () => {
    render(<SiblingCandidateTable result={DIFF} onJump={vi.fn()} discovery={DISCOVERY} onExport={vi.fn()} />);
    const proven = rowOf(1);
    expect(within(proven).getByTestId("sibling-proven-cell")).toHaveAttribute("data-proven", "proven");
    expect(within(proven).getByTestId("sibling-proven-cell")).toHaveTextContent("enc_1 r12 member(s) · key k20");
    expect(within(proven).getByTestId("sibling-oracle-cell")).toHaveTextContent("ds:aes");
    const unverified = rowOf(2);
    expect(within(unverified).getByTestId("sibling-proven-cell")).toHaveAttribute("data-proven", "unverified");
    expect(within(unverified).getByTestId("sibling-oracle-cell")).toHaveTextContent("—");
  });

  it("enables export only on proven, exportable rows", () => {
    const onExport = vi.fn();
    const onJump = vi.fn();
    render(<SiblingCandidateTable result={DIFF} onJump={onJump} discovery={DISCOVERY} onExport={onExport} />);
    expect(within(rowOf(2)).queryByTestId("sibling-export-plugin")).toBeNull();
    const button = within(rowOf(1)).getByTestId("sibling-export-plugin");
    expect(button).toBeEnabled();
    fireEvent.click(button);
    expect(onExport).toHaveBeenCalledWith(expect.objectContaining({ id: "enc@r1+0/32" }));
    expect(onJump).not.toHaveBeenCalled(); // the click does not also jump the row
    // Keys beyond the shown regions get rows of their own; a low-entropy one cannot be exported.
    const lone = screen.getAllByTestId("sibling-proven-row");
    expect(lone.map((r) => r.dataset.slot)).toEqual(["mac@r9+0/32", "key:low21"]);
    expect(within(lone[0]).getByTestId("sibling-export-plugin")).toBeEnabled();
    expect(within(lone[1]).getByTestId("sibling-export-plugin")).toBeDisabled();
  });

  it("shows the slot being prepared as busy", () => {
    render(<SiblingCandidateTable result={DIFF} onJump={vi.fn()} discovery={DISCOVERY} onExport={vi.fn()}
      exportingSlotId="enc@r1+0/32" />);
    const button = within(rowOf(1)).getByTestId("sibling-export-plugin");
    expect(button).toBeDisabled();
    expect(button).toHaveTextContent("Reading keys...");
  });
});

/** Two AES keys in the same propagation region (ranks 1 and 2), plus a copy of the first at rank 9. */
const TWO_KEYS: DiscoverResult = {
  ...DISCOVERY,
  members: [20, 21].map((pid) => ({
    pid, path: `/case/p${pid}.mdview`, comm: "dropbear", process_pid: pid, keys: 2, proven: [
      provenRow({ rank: 1, key_id: `c2s${pid}aaaaaaaaaa` }),
      provenRow({ rank: 2, va: 0x7100, key_id: `s2c${pid}bbbbbbbbbb` }),
      provenRow({ rank: 9, va: 0x7800, key_id: `c2s${pid}aaaaaaaaaa` }),
    ],
  })),
};
const SAME_PATH: SiblingDiffResult = {
  ...DIFF, candidates: [1, 2].map((rank) => ({
    ...cand(rank), propagation: [{ path: "r:0x000000028a00->session->keys", depth: 1, state: "paired" }],
  })),
};

describe("SiblingCandidateTable layout and distinguishable keys", () => {
  it("truncates a long path with the full value in its title and keeps a gap to the next column", () => {
    render(<SiblingCandidateTable result={SAME_PATH} onJump={vi.fn()} discovery={TWO_KEYS} onExport={vi.fn()} />);
    const path = within(rowOf(1)).getByTestId("sibling-path-cell");
    expect(path).toHaveAttribute("title", "r:0x000000028a00->session->keys");
    expect(path.className).toMatch(/\btruncate\b/);
    expect(path.className).toMatch(/\bpr-3\b/);
    for (const cell of within(rowOf(1)).getAllByRole("cell").slice(0, -1)) expect(cell.className).toMatch(/\bpr-3\b/);
  });

  it("tells two keys of one region apart by label, rank and short key_id (never key bytes)", () => {
    render(<SiblingCandidateTable result={SAME_PATH} onJump={vi.fn()} discovery={TWO_KEYS} onExport={vi.fn()} />);
    const first = within(rowOf(1)).getByTestId("sibling-proven-slot");
    const second = within(rowOf(2)).getByTestId("sibling-proven-slot");
    expect(first).toHaveTextContent("enc_1 r12 member(s) · key c2s20aaa");
    expect(second).toHaveTextContent("enc_2 r22 member(s) · key s2c20bbb");
    expect(first.dataset.keyId).not.toBe(second.dataset.keyId);
    // The member selector switches the fingerprint to that member's own key.
    fireEvent.change(screen.getByTestId("sibling-member-select"), { target: { value: "21" } });
    expect(within(rowOf(1)).getByTestId("sibling-proven-slot")).toHaveTextContent("key c2s21aaa");
  });

  it("does not repeat a copy of a listed key as a row of its own", () => {
    render(<SiblingCandidateTable result={SAME_PATH} onJump={vi.fn()} discovery={TWO_KEYS} onExport={vi.fn()} />);
    expect(screen.queryAllByTestId("sibling-proven-row")).toHaveLength(0);
  });

  it("marks a copy shown in a ranked row as the same key", () => {
    const withRank9 = { ...SAME_PATH, candidates: [...SAME_PATH.candidates, cand(9)] };
    render(<SiblingCandidateTable result={withRank9} onJump={vi.fn()} discovery={TWO_KEYS} onExport={vi.fn()} />);
    expect(within(rowOf(9)).getByTestId("sibling-same-key")).toHaveTextContent("(same key as enc_1)");
  });

  it("uses a compact export button with the long text as title and accessible name", () => {
    render(<SiblingCandidateTable result={SAME_PATH} onJump={vi.fn()} discovery={TWO_KEYS} onExport={vi.fn()} />);
    const button = within(rowOf(1)).getByTestId("sibling-export-plugin");
    expect(button).toHaveTextContent(/^Export plugin$/);
    expect(button).toHaveAccessibleName("Export enc_1 as a Volatility 3 plugin (one key per member)");
    expect(button).toHaveAttribute("title", "Export enc_1 as a Volatility 3 plugin (one key per member)");
    expect(button.className).toMatch(/whitespace-nowrap/);
  });
});
