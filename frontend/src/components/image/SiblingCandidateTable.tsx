import { useState } from "react";
import { useTranslation } from "react-i18next";

import type { SiblingCandidate, SiblingDiffResult } from "@/api/image-siblings";

interface Props {
  result: SiblingDiffResult;
  onJump: (viewPath: string, va: number, length: number) => void;
}

const SCORE_DIGITS = 3;

/** The propagation path of a candidate (the first object it overlaps), or an em dash. */
const pathOf = (c: SiblingCandidate): string => c.propagation?.[0]?.path ?? "—";

/**
 * Ranked sibling-differential candidates, seen from ONE member at a time.
 * Every row carries a per-member virtual address, so a click can jump the hex view
 * to that member's own bytes (slab offsets are never used).
 */
export function SiblingCandidateTable({ result, onJump }: Props) {
  const { t } = useTranslation("image");
  const [pid, setPid] = useState(result.members[0]?.pid ?? 0);
  const member = result.members.find((m) => m.pid === pid);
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
      {result.candidates.length === 0
        ? <p className="md-text-muted" data-testid="sibling-no-candidates">{t("siblings.diff.empty")}</p>
        : (
          <div className="overflow-x-auto">
            <table className="w-full text-[11px] border-collapse" data-testid="sibling-candidate-table">
              <caption className="sr-only">{t("siblings.diff.caption")}</caption>
              <thead>
                <tr className="md-text-muted text-left border-b border-[var(--md-border)]">
                  {(["rank", "member", "va", "length", "score", "regime", "taxonomy", "path"] as const).map((k) => (
                    <th key={k} scope="col" className="py-1 pr-2 font-medium">{t(`siblings.diff.col.${k}`)}</th>
                  ))}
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
                      data-rank={c.rank} data-va={va ?? ""}
                      tabIndex={jump ? 0 : undefined} onClick={jump}
                      onKeyDown={jump ? (e) => {
                        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); jump(); }
                      } : undefined}
                      title={jump ? t("siblings.diff.jumpTitle") : t("siblings.diff.notMapped")}
                      className={`border-b border-[var(--md-border)] ${jump ? "cursor-pointer hover:bg-[var(--md-bg-hover)]" : "md-text-muted"}`}>
                      <td className="py-1 pr-2">{c.rank}</td>
                      <td className="py-1 pr-2">{member ? `${member.comm} (${member.pid})` : pid}</td>
                      <td className="py-1 pr-2 font-mono">{at?.va_hex ?? "—"}</td>
                      <td className="py-1 pr-2 text-right">{c.length}</td>
                      <td className="py-1 pr-2 text-right">{c.score.toFixed(SCORE_DIGITS)}</td>
                      <td className="py-1 pr-2">{result.regime.regime}</td>
                      <td className="py-1 pr-2">{t(`siblings.taxonomy.${c.taxonomy}`, { defaultValue: c.taxonomy })}</td>
                      <td className="py-1 font-mono">{pathOf(c)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
    </div>
  );
}
