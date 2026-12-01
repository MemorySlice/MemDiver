import { SessionIcon } from "@/components/common/SessionIcon";
import { forwardRef } from "react";
import { useTranslation } from "react-i18next";
import type { BrowseEntry, BrowseSort } from "@/api/types";
import { preventMouseDownFocus } from "./file-browser-entry";

interface FileBrowserEntryListProps {
  loading: boolean;
  sorting: boolean;
  sort: BrowseSort;
  onSort: (by: BrowseSort["by"]) => void;
  error: string | null;
  parentPath: string | null;
  displayEntries: BrowseEntry[];
  filter: string;
  onNavigateParent: (path: string) => void;
  onEntryClick: (entry: BrowseEntry) => void;
}

const ENTRY_CLASS =
  "group w-full items-center gap-2 px-3 py-2 text-sm hover:bg-[var(--md-bg-hover)] transition-colors text-left";
const COLUMNS = "grid grid-cols-[minmax(0,1fr)_4.25rem_6rem] items-center gap-2";
const SORT_FIELDS = ["name", "size", "modified"] as const;
const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "short" });

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export const FileBrowserEntryList = forwardRef<HTMLDivElement, FileBrowserEntryListProps>(
  function FileBrowserEntryList(
    { loading, sorting, sort, onSort, error, parentPath, displayEntries, filter, onNavigateParent, onEntryClick },
    ref,
  ) {
    const { t } = useTranslation("wizard");
    return (
      <div className="overflow-y-auto" aria-busy={sorting} style={{ maxHeight: "calc(70vh - 140px)" }}>
        {loading && <div className="p-4 text-sm md-text-muted text-center">{t("browser.loading")}</div>}

        {error && (
          <div className="p-4 text-sm text-center" style={{ color: "var(--md-accent-red)" }}>
            {error}
          </div>
        )}

        {!loading && !error && (
          <div ref={ref} className="divide-y divide-[var(--md-border)]">
            {parentPath && !filter && (
              <button
                data-entry-row
                onMouseDown={preventMouseDownFocus}
                onClick={() => onNavigateParent(parentPath)}
                className={`${ENTRY_CLASS} flex`}
              >
                <span className="text-[var(--md-accent-blue)]">..</span>
                <span className="md-text-muted text-xs">{t("browser.entries.parentDirectory")}</span>
              </button>
            )}

            {displayEntries.length === 0 && (
              <div className="p-4 text-sm md-text-muted text-center">
                {filter ? t("browser.entries.noMatches", { filter }) : t("browser.entries.emptyDirectory")}
              </div>
            )}

            <div className={`${COLUMNS} sticky top-0 z-10 bg-[var(--md-bg-primary)] px-3 py-1 text-xs`}>
              {SORT_FIELDS.map((field) => {
                const active = sort.by === field;
                return (
                  <button type="button" key={field} onClick={() => onSort(field)}
                    aria-disabled={sorting} aria-pressed={active}
                    aria-description={active ? t(`browser.entries.${sort.order}`) : undefined}
                    className={`rounded px-1 py-1 hover:bg-[var(--md-bg-hover)] ${field === "name" ? "text-left" : "text-right"}`}>
                    {t(`browser.entries.${field}`)}
                    {active && <span aria-hidden="true"> {sort.order === "asc" ? "↑" : "↓"}</span>}
                  </button>
                );
              })}
            </div>

            {displayEntries.map((entry) => (
              <button
                key={entry.path}
                data-entry-row
                onMouseDown={preventMouseDownFocus}
                onClick={() => onEntryClick(entry)}
                className={`${ENTRY_CLASS} ${COLUMNS}`}
                aria-label={entry.name}
              >
                <span className="flex min-w-0 items-center gap-2">
                  <span className={entry.is_dir ? "text-[var(--md-accent-blue)]" : "md-text-secondary"}>
                    <SessionIcon name={entry.is_dir ? "kind-directory" : "kind-process-dump"} />
                  </span>
                  <span className="min-w-0 truncate group-focus-visible:whitespace-normal group-focus-visible:[overflow-wrap:anywhere]"
                    onMouseEnter={({ currentTarget }) => {
                      currentTarget.title = currentTarget.scrollWidth > currentTarget.clientWidth ? entry.name : "";
                    }}>{entry.name}</span>
                </span>
                <span className="md-text-muted text-right text-xs">{entry.is_dir ? "—" : formatSize(entry.size)}</span>
                <span className="md-text-muted text-right text-xs">
                  {entry.modified_at == null ? "—" : dateFormat.format(entry.modified_at * 1000)}
                </span>
              </button>
            ))}
          </div>
        )}
      </div>
    );
  },
);
