import { useTranslation } from "react-i18next";

import type { KeyHitRow } from "@/api/keyfinders";
import { wireIntHex as hex } from "@/api/lossless-json";
import type { Vol3Verdict } from "@/api/vol3";
import { VerdictBadge } from "@/components/vol3/VerdictBadge";
import { ExportPluginButton } from "@/components/vol3/ExportPluginButton";

const KEY_PREVIEW_CHARS = 16;
const smallButton =
  "px-1.5 py-0.5 rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // Clipboard unavailable (insecure context / denied): the full key stays in the tooltip.
  }
}

function heapText(row: KeyHitRow, t: (k: string, o?: Record<string, unknown>) => string): string {
  if (!row.heap) return "—";
  const role = t(`heap.role.${row.heap.role}`, { defaultValue: row.heap.role });
  const span = row.heap.spans_chunks ? ` ${t("heap.spans")}` : "";
  return `${role} · ${hex(row.heap.chunk_va)} (${row.heap.chunk_size} B)${span}`;
}

type Translate = (k: string, o?: Record<string, unknown>) => string;
/** The verdict badge a proof status maps to; any other status stays a neutral label. */
const PROOF_VERDICT: Record<string, Vol3Verdict> = { proven: "pass", unverified: "indeterminate" };

/** Proof badge from the finder's `proof` / `proof_class` / `proof_detail` metadata; "not checked" when absent. */
function ProofCell({ metadata, t }: { metadata: Record<string, unknown>; t: Translate }) {
  const status = typeof metadata.proof === "string" && metadata.proof ? metadata.proof : null;
  if (!status) {
    return <span className="md-text-secondary" title={t("proof.notCheckedHint")}>{t("proof.notChecked")}</span>;
  }
  const cls = typeof metadata.proof_class === "string" ? metadata.proof_class : "";
  const detail = typeof metadata.proof_detail === "string" ? metadata.proof_detail : "";
  const title = [cls && t("proof.class", { cls }), detail].filter(Boolean).join(" · ");
  const label = `${t(`proof.status.${status}`, { defaultValue: status })}${cls ? ` ${cls}` : ""}`;
  const verdict = PROOF_VERDICT[status];
  return (
    <span data-testid="keyfinders-proof-badge" data-proof={status} title={title || undefined}
      className="inline-block whitespace-nowrap">
      {verdict
        ? <VerdictBadge verdict={verdict} label={label} />
        : <span className="px-1 rounded border md-text-secondary border-[var(--md-border)]">{label}</span>}
    </span>
  );
}

/**
 * The finder-hit table: one row per hit, click to navigate, button to verify.
 * With `dumpPath`, a hit that carries its key also offers "Export as Volatility 3 plugin".
 */
export function KeyHitsTable({ rows, active, onRowClick, onVerify, dumpPath }: {
  rows: readonly KeyHitRow[];
  active: number | null;
  onRowClick: (index: number) => void;
  onVerify: (index: number) => void;
  dumpPath?: string;
}) {
  const { t } = useTranslation("keyfinders");
  return (
    <div className="overflow-auto">
      <table className="w-full text-left" data-testid="keyfinders-table">
        <thead className="md-text-secondary">
          <tr>
            {["finder", "label", "address", "length", "confidence", "proof", "key", "heap", "region", "actions"].map((c) => (
              <th key={c} scope="col" className="px-1 py-0.5 font-normal">{t(`col.${c}`)}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => {
            const keyHex = typeof row.metadata.key_hex === "string" ? row.metadata.key_hex : null;
            return (
              <tr key={`${row.finder}:${String(row.addr)}:${i}`} data-testid="keyfinders-row"
                aria-selected={active === i} onClick={() => onRowClick(i)}
                className={`cursor-pointer hover:bg-[var(--md-bg-hover)] ${active === i ? "bg-[var(--md-bg-hover)]" : ""}`}>
                <td className="px-1 py-0.5">{t(`finders.${row.finder}.label`, { defaultValue: row.finder })}</td>
                <td className="px-1 py-0.5">{row.label}</td>
                <td className="px-1 py-0.5 font-mono" title={row.space}>{hex(row.addr)}</td>
                <td className="px-1 py-0.5">{row.length}</td>
                <td className="px-1 py-0.5">{row.confidence.toFixed(2)}</td>
                <td className="px-1 py-0.5" data-testid="keyfinders-proof"><ProofCell metadata={row.metadata} t={t} /></td>
                <td className="px-1 py-0.5 font-mono" data-testid="keyfinders-key">
                  {keyHex ? (
                    <span className="inline-flex items-center gap-1">
                      <span title={keyHex}>
                        {keyHex.length > KEY_PREVIEW_CHARS ? `${keyHex.slice(0, KEY_PREVIEW_CHARS)}…` : keyHex}
                      </span>
                      <button type="button" className={smallButton} data-testid="keyfinders-copy"
                        aria-label={t("row.copyAria", { addr: hex(row.addr) })}
                        onClick={(e) => { e.stopPropagation(); void copyText(keyHex); }}>{t("row.copy")}</button>
                    </span>
                  ) : "—"}
                </td>
                <td className="px-1 py-0.5" data-testid="keyfinders-heap">{heapText(row, t)}</td>
                <td className="px-1 py-0.5 font-mono" data-testid="keyfinders-region">{row.region?.perms ?? "—"}</td>
                <td className="px-1 py-0.5">
                  <button type="button" className={smallButton} data-testid="keyfinders-verify"
                    aria-label={t("row.verifyAria", { addr: hex(row.addr) })}
                    onClick={(e) => { e.stopPropagation(); onVerify(i); }}>{t("row.verify")}</button>
                  {dumpPath && keyHex && (
                    <ExportPluginButton className={`${smallButton} ml-1`} testId="keyfinders-export"
                      dumps={() => [dumpPath]} secretHex={() => keyHex} />
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
