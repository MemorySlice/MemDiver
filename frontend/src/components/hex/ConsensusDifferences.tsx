import { useTranslation } from "react-i18next";

import { VARIANCE_META, type VarianceCategory } from "@/utils/variance-classes";

export type Difference = { offset: number; length: number; category: VarianceCategory | "not_in_dump" };

export function ConsensusDifferences({ differences, first, end, selected, onJump }: {
  differences: Difference[];
  first: number;
  end: number;
  selected: number | null;
  onJump: (offset: number) => void;
}) {
  const { t } = useTranslation("hex");
  if (end <= first) return null;
  const label = (category: Difference["category"]) => category === "not_in_dump"
    ? t("consensusDetail.absent") : t(VARIANCE_META[category].labelKey);
  const color = (category: Difference["category"]) => category === "not_in_dump"
    ? "var(--md-hl-kind-7)" : VARIANCE_META[category].colorVar;
  const selectedRun = differences.find(({ offset, length }) => selected !== null && offset <= selected && selected < offset + length);
  return (
    <aside className="hidden xl:flex w-56 shrink-0 min-h-0 flex-col border-l border-[var(--md-border)] text-xs" aria-label={t("consensusDetail.differences")}>
      <div className="p-2 border-b border-[var(--md-border)] space-y-2 md-bg-secondary">
        <h3 className="font-semibold">{t("consensusDetail.differences")}</h3>
        {differences.length > 0 && <div className="h-3 relative rounded md-bg-tertiary" aria-hidden="true">
          {differences.map(({ offset, length, category }) => (
            <button type="button" tabIndex={-1} key={offset} className="absolute top-0 h-full min-w-px"
              onClick={() => onJump(offset)}
              title={`${label(category)} · +${offset.toString(16)}`}
              style={{ backgroundColor: color(category),
                left: `${(offset - first) / (end - first) * 100}%`, width: `${length / (end - first) * 100}%` }} />
          ))}
        </div>}
      </div>
      <div className="overflow-auto flex-1 p-1">
        {differences.length ? differences.map(({ offset, length, category }) => (
          <button type="button" key={offset} aria-current={selectedRun?.offset === offset ? "location" : undefined}
            className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left hover:bg-[var(--md-bg-hover)] aria-current:bg-[var(--md-bg-selected)]"
            onClick={() => onJump(offset)}>
            <span className="font-mono">+{offset.toString(16)}</span>
            <span className="flex-1">{label(category)}</span>
            <span className="md-text-muted">{length} B</span>
          </button>
        )) : <p className="p-2 md-text-muted">{t("consensusDetail.empty")}</p>}
      </div>
    </aside>
  );
}
