import { memo, useMemo, useState, type KeyboardEvent } from "react";
import { useTranslation } from "react-i18next";

import type { SiblingCandidate, SiblingDiffResult } from "@/api/image-siblings";
import type { DiscoverResult } from "@/api/vol3-discover";
import {
  canExportSlot, chainsOf, copiesOf, provenSlots, shortKeyIdOf, slotsByRank, type ProvenSlot,
} from "./discover-slots";

interface Props {
  result: SiblingDiffResult;
  onJump: (viewPath: string, va: number, length: number) => void;
  /** A finished "Find and prove keys" run: fills the Proven and Oracle columns. */
  discovery?: DiscoverResult | null;
  /** "Export as Volatility 3 plugin" for one proven slot. */
  onExport?: (slot: ProvenSlot) => void;
  /** The slot whose export is being prepared (its button shows busy). */
  exportingSlotId?: string | null;
  /** An export is being prepared: every export button waits (one export at a time). */
  exportBusy?: boolean;
}

const SCORE_DIGITS = 3;
const COLUMNS = ["rank", "member", "va", "length", "score", "regime", "taxonomy", "path", "proven", "oracle"] as const;
const exportClass =
  "px-1.5 py-0 text-[11px] leading-4 whitespace-nowrap rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";
/** Cell padding shared by every column: a real gap to the neighbour, one line by default. */
const cellClass = "py-1 pr-3 align-top whitespace-nowrap";

/** Row props of a row that jumps the hex view on click / Enter / Space (`undefined`: not mapped). */
function jumpRowProps(jump: (() => void) | undefined, t: (key: string) => string) {
  return {
    tabIndex: jump ? 0 : undefined,
    onClick: jump,
    onKeyDown: jump ? (e: KeyboardEvent) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); jump(); }
    } : undefined,
    title: jump ? t("siblings.diff.jumpTitle") : t("siblings.diff.notMapped"),
    className: `border-b border-[var(--md-border)] ${jump ? "cursor-pointer hover:bg-[var(--md-bg-hover)]" : "md-text-muted"}`,
  };
}

/** The propagation path of a candidate (the first object it overlaps), or an em dash. */
const pathOf = (c: SiblingCandidate): string => c.propagation?.[0]?.path ?? "—";

/** One proven slot in a cell: its label, region rank, member count and short key_id. */
function SlotSummary({ slot, pid }: { slot: ProvenSlot; pid: number }) {
  const { t } = useTranslation("image");
  const keyId = shortKeyIdOf(slot, pid);
  const copies = copiesOf(slot, pid);
  return (
    <div className="leading-4" data-testid="sibling-proven-slot" data-slot={slot.id} data-key-id={keyId ?? ""}>
      <span className="md-text-accent font-semibold">{slot.label}</span>
      <span className="md-text-muted">{" "}{t("siblings.discover.slotRank", { rank: slot.rank ?? "—" })}</span>
      <span className="md-text-muted block">{t("siblings.discover.slotKey", {
        n: slot.members.length, keyId: keyId ?? "—" })}</span>
      {copies > 1 && <span className="md-text-muted block" data-testid="sibling-proof-copies"
        title={t("siblings.discover.copiesTitle")}>{t("siblings.discover.copies", { count: copies })}</span>}
      {slot.sameKeyAs && <span className="md-text-muted" data-testid="sibling-same-key">
        {" "}{t("siblings.discover.sameKeyAs", { label: slot.sameKeyAs })}</span>}
    </div>
  );
}

/** Proven / Oracle cells + the export action of one row (a candidate region or a lone slot). */
function ProvenCells({ slots, checked, pid, onExport, exportingSlotId, exportBusy }: {
  slots: readonly ProvenSlot[]; checked: boolean; pid: number;
  onExport?: (slot: ProvenSlot) => void; exportingSlotId?: string | null; exportBusy?: boolean;
}) {
  const { t } = useTranslation("image");
  const proven = slots.length > 0;
  const status = !checked ? "notChecked" : proven ? "proven" : "unverified";
  return (
    <>
      <td className={cellClass} data-testid="sibling-proven-cell" data-proven={status}
        title={t(`siblings.discover.status.${status}Title`)}>
        {proven
          ? slots.map((s) => <SlotSummary key={s.id} slot={s} pid={pid} />)
          : <span className="md-text-muted">{t(`siblings.discover.status.${status}`)}</span>}
      </td>
      <td className={`${cellClass} font-mono`} data-testid="sibling-oracle-cell">{proven ? chainsOf(slots).join(", ") : "—"}</td>
      <td className="py-1 align-top whitespace-nowrap" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
        {onExport && slots.map((s) => {
          const long = canExportSlot(s)
            ? t("siblings.discover.exportAria", { label: s.label })
            : t("siblings.discover.exportLowEntropy");
          return (
            <div key={s.id} className="leading-4">
              <button type="button" className={exportClass} data-testid="sibling-export-plugin"
                data-slot={s.id} disabled={!canExportSlot(s) || exportBusy === true || exportingSlotId === s.id}
                title={long} aria-label={long} onClick={() => onExport(s)}>
                {exportingSlotId === s.id ? t("siblings.discover.exportPreparing") : t("siblings.discover.exportShort")}
              </button>
            </div>
          );
        })}
      </td>
    </>
  );
}

/**
 * Display ranked candidates for one sibling group member.
 *
 * Use each row's member address for navigation. After discovery,
 * show the verification result and add separate rows for proven
 * keys outside the ranked regions.
 */
export const SiblingCandidateTable = memo(function SiblingCandidateTable(
  { result, onJump, discovery, onExport, exportingSlotId, exportBusy }: Props,
) {
  const { t } = useTranslation("image");
  const [pid, setPid] = useState(result.members[0]?.pid ?? 0);
  const member = result.members.find((m) => m.pid === pid);
  const { byRank, loneSlots } = useMemo(() => {
    const slots = discovery ? provenSlots(discovery) : [];
    const shownRanks = new Set(result.candidates.map((c) => c.rank));
    return {
      byRank: slotsByRank(slots),
      // A key already listed under another label is not repeated as a row of its own.
      loneSlots: slots.filter((s) => (s.rank === null || !shownRanks.has(s.rank)) && s.sameKeyAs === null),
    };
  }, [discovery, result.candidates]);
  const checked = Boolean(discovery);
  const cells = (rowSlots: readonly ProvenSlot[]) => (
    <ProvenCells slots={rowSlots} checked={checked} pid={pid} onExport={onExport}
      exportingSlotId={exportingSlotId} exportBusy={exportBusy} />
  );
  return (
    <div className="space-y-1" data-testid="sibling-diff-result">
      <p className="md-text-secondary" data-testid="sibling-regime" title={result.regime.explanation}>
        {t("siblings.diff.regimeLine", { regime: result.regime.regime, shape: result.regime.shape })}
      </p>
      <label className="flex gap-2 items-center md-text-secondary">
        <span>{t("siblings.diff.viewFrom")}</span>
        <select value={pid} onChange={(e) => setPid(Number(e.target.value))}
          data-testid="sibling-member-select"
          className="px-1 py-0.5 text-xs rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)]">
          {result.members.map((m) => (
            <option key={m.pid} value={m.pid}>{`${m.comm} (${m.pid})`}</option>
          ))}
        </select>
      </label>
      {result.candidates.length === 0 && loneSlots.length === 0
        ? <p className="md-text-muted" data-testid="sibling-no-candidates">{t("siblings.diff.empty")}</p>
        : (
          <div className="overflow-x-auto">
            <table className="w-full text-[11px] border-collapse" data-testid="sibling-candidate-table">
              <caption className="sr-only">{t("siblings.diff.caption")}</caption>
              <thead>
                <tr className="md-text-muted text-left border-b border-[var(--md-border)]">
                  {COLUMNS.map((k) => (
                    <th key={k} scope="col" className="py-1 pr-3 font-medium whitespace-nowrap">{t(`siblings.diff.col.${k}`)}</th>
                  ))}
                  <th scope="col" className="py-1 font-medium"><span className="sr-only">{t("siblings.diff.col.actions")}</span></th>
                </tr>
              </thead>
              <tbody>
                {result.candidates.map((c) => {
                  const at = c.members.find((m) => m.pid === pid);
                  const va = at?.va ?? null;
                  const jump = va !== null && member
                    ? () => onJump(member.view_path, va, c.length) : undefined;
                  return (
                    <tr key={`${c.rank}-${c.slab_offset}`} data-testid="sibling-candidate-row"
                      data-rank={c.rank} data-va={va ?? ""} {...jumpRowProps(jump, t)}>
                      <td className={cellClass}>{c.rank}</td>
                      <td className={cellClass}>{member ? `${member.comm} (${member.pid})` : pid}</td>
                      <td className={`${cellClass} font-mono`}>{at?.va_hex ?? "—"}</td>
                      <td className={`${cellClass} text-right`}>{c.length}</td>
                      <td className={`${cellClass} text-right`}>{c.score.toFixed(SCORE_DIGITS)}</td>
                      <td className={cellClass}>{result.regime.regime}</td>
                      <td className={cellClass}>{t(`siblings.taxonomy.${c.taxonomy}`, { defaultValue: c.taxonomy })}</td>
                      <td className={`${cellClass} font-mono max-w-[9rem] truncate`} title={pathOf(c)} data-testid="sibling-path-cell">{pathOf(c)}</td>
                      {cells(byRank.get(c.rank) ?? [])}
                    </tr>
                  );
                })}
                {loneSlots.map((s) => {
                  const at = s.members.find((m) => m.pid === pid);
                  const jump = at ? () => onJump(at.viewPath, at.va, at.length) : undefined;
                  return (
                    <tr key={s.id} data-testid="sibling-proven-row" data-slot={s.id} data-va={at?.va ?? ""}
                      {...jumpRowProps(jump, t)}>
                      <td className={cellClass}>{s.rank ?? "—"}</td>
                      <td className={cellClass}>{member ? `${member.comm} (${member.pid})` : pid}</td>
                      <td className={`${cellClass} font-mono`}>{at?.vaHex ?? "—"}</td>
                      <td className={`${cellClass} text-right`}>{s.length}</td>
                      <td className={`${cellClass} text-right`}>—</td>
                      <td className={cellClass}>{result.regime.regime}</td>
                      <td className={cellClass}>—</td>
                      <td className={`${cellClass} max-w-[9rem] truncate`} title={t("siblings.discover.outsideShown")}>{t("siblings.discover.outsideShown")}</td>
                      {cells([s])}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
    </div>
  );
});
