import { useEffect, useLayoutEffect, useState, useCallback, useRef } from "react";
import { useTranslation } from "react-i18next";
import { StructureEditor } from "./StructureEditor";
import { downloadJsonFile } from "@/utils/download";
import { useHexStore } from "@/stores/hex-store";
import { useDumpStore } from "@/stores/dump-store";
import { useActiveDump } from "@/hooks/useActiveDump";
import { useSingleGutterAddressing } from "@/hooks/useGutterAddressing";
import { autoDetectStructure, applyStructure } from "@/api/client";
import { Modal } from "@/components/common/Modal";
import { SessionIcon } from "@/components/common/SessionIcon";

interface StructureEntry {
  name: string;
  protocol: string;
  description: string;
  total_size: number;
  field_count: number;
  tags: string[];
  user_defined?: boolean;
}

function groupByProtocol(items: StructureEntry[]) {
  const groups = new Map<string, StructureEntry[]>();
  for (const s of items) {
    const key = s.protocol || "general";
    const group = groups.get(key);
    if (group) group.push(s);
    else groups.set(key, [s]);
  }
  return [...groups].sort(([a], [b]) => a.localeCompare(b));
}

const actionClass = "rounded-md border border-[var(--md-border)] md-bg-secondary px-2 py-1 font-medium hover:bg-[var(--md-bg-hover)]! disabled:opacity-40";

async function requireSuccess(response: Response) {
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response;
}

export function StructureList() {
  const { t } = useTranslation("structures");
  const [structures, setStructures] = useState<StructureEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [showEditor, setShowEditor] = useState(false);
  const [applyingName, setApplyingName] = useState<string | null>(null);
  const [detecting, setDetecting] = useState(false);
  const [detectResult, setDetectResult] = useState<string | null>(null);

  const [query, setQuery] = useState("");
  const [loadFailed, setLoadFailed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [deleteName, setDeleteName] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const parseGeneration = useRef(0);
  const cancelDelete = useRef<HTMLButtonElement>(null);

  const activeDump = useActiveDump();
  const cursorOffset = useHexStore((s) => s.cursorOffset);
  const setOverlay = useHexStore((s) => s.setActiveStructureOverlay);
  // The cursor addresses the viewer's current view; read the structure there.
  const viewMode = useHexStore((s) => s.viewMode);
  const dumpPath = activeDump?.path ?? "";
  const canApply = !!dumpPath && cursorOffset !== null;
  const { offsetBase, addressDigits } = useSingleGutterAddressing();
  const cursorAddress = cursorOffset === null
    ? ""
    : ((offsetBase ?? 0) + cursorOffset).toString(16).padStart(addressDigits, "0");

  useLayoutEffect(() => () => { parseGeneration.current += 1; }, [dumpPath, viewMode]);

  const reload = useCallback(() => {
    setLoading(true);
    setLoadFailed(false);
    fetch("/api/structures/list")
      .then(requireSuccess)
      .then((r) => r.json())
      .then(setStructures)
      .catch(() => setLoadFailed(true))
      .finally(() => setLoading(false));
  }, []);

  useEffect(reload, [reload]);

  const handleApply = async (name: string) => {
    if (!canApply || applyingName || detecting) return;
    const generation = parseGeneration.current;
    setError(null);
    setApplyingName(name);
    try {
      const res = await applyStructure(
        dumpPath,
        cursorOffset!,
        name,
        useDumpStore.getState().getKeyMaterialByPath(dumpPath),
        viewMode,
      );
      if (generation !== parseGeneration.current) return;
      setOverlay({
        structureName: res.structure.name,
        baseOffset: res.structure.offset,
        totalSize: res.structure.total_size,
        fields: res.structure.fields,
        view: viewMode,
      });
    } catch {
      if (generation === parseGeneration.current) setError(t("list.applyFailed"));
    } finally {
      setApplyingName(null);
    }
  };

  const handleAutoDetect = async () => {
    if (!canApply || applyingName || detecting) return;
    const generation = parseGeneration.current;
    setError(null);
    setDetecting(true);
    setDetectResult(null);
    try {
      const res = await autoDetectStructure(dumpPath, cursorOffset!, undefined, viewMode);
      if (generation !== parseGeneration.current) return;
      if (res.match) {
        setOverlay({
          structureName: res.match.name,
          baseOffset: cursorOffset!,
          totalSize: res.match.total_size,
          fields: res.match.fields,
          view: viewMode,
        });
        setDetectResult(t("list.matched", { name: res.match.name, confidence: (res.match.confidence * 100).toFixed(0) }));
      } else {
        setDetectResult(t("list.noMatch"));
      }
    } catch {
      if (generation === parseGeneration.current) setError(t("list.detectionFailed"));
    } finally {
      setDetecting(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteName) return;
    setDeleting(true);
    setError(null);
    try {
      await requireSuccess(await fetch(`/api/structures/${encodeURIComponent(deleteName)}`, { method: "DELETE" }));
      setDeleteName(null);
      reload();
    } catch {
      setError(t("list.deleteFailed"));
    } finally {
      setDeleting(false);
    }
  };

  const handleExport = async (name: string) => {
    setError(null);
    try {
      const response = await requireSuccess(await fetch(`/api/structures/${encodeURIComponent(name)}/export`));
      downloadJsonFile(await response.json(), `${name}.json`);
    } catch {
      setError(t("list.exportFailed"));
    }
  };

  const search = query.trim().toLowerCase();
  const grouped = groupByProtocol(structures.filter((entry) =>
    entry.name.toLowerCase().includes(search) || entry.protocol.toLowerCase().includes(search),
  ));
  const busy = detecting || applyingName !== null;

  return (
    <section className="p-3 text-xs space-y-3" data-tour-id="structures-panel">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">{t("list.title")}</h3>
        <button type="button" onClick={() => setShowEditor(true)} className={actionClass}>{t("list.createNew")}</button>
      </div>
      <label className="flex items-center gap-2 rounded-md border border-[var(--md-border)] md-bg-secondary px-2">
        <SessionIcon name="search" size={14} />
        <input className="w-full bg-transparent py-1.5" aria-label={t("list.search")} placeholder={t("list.search")}
          value={query} onChange={(event) => setQuery(event.target.value)} />
      </label>
      <div className="space-y-2 rounded-md border border-[var(--md-border)] md-bg-secondary p-2">
        <p className="md-text-muted">{t("list.cursor")}{" "}
          {cursorOffset === null || !dumpPath ? t("list.applyNoCursor") : <code>0x{cursorAddress}</code>}
        </p>
        <button type="button" onClick={handleAutoDetect} disabled={!canApply || busy}
          data-tour-id="structure-autodetect-button" className={actionClass}>
          {detecting ? t("list.autoDetectBusy") : t("list.autoDetectIdle")}
        </button>
        {detectResult && <p role="status" className="md-text-muted">{detectResult}</p>}
      </div>
      {error && !deleteName && <p role="alert" className="text-[var(--md-accent-red)]">{error}</p>}
      {showEditor && (
        <StructureEditor onSave={() => { setShowEditor(false); reload(); }} onCancel={() => setShowEditor(false)} />
      )}
      {deleteName && (
        <Modal title={t("list.deleteTitle")} onClose={() => { if (!deleting) setDeleteName(null); }} initialFocusRef={cancelDelete}
          footer={<>
            <button ref={cancelDelete} type="button" className={actionClass} disabled={deleting} onClick={() => setDeleteName(null)}>{t("common:cancel")}</button>
            <button type="button" className={actionClass} disabled={deleting} onClick={handleDelete}>{t("common:delete")}</button>
          </>}>
          <p>{t("list.confirmDelete", { name: deleteName })}</p>
          {error && <p role="alert" className="mt-2 text-[var(--md-accent-red)]">{error}</p>}
        </Modal>
      )}
      {loading ? <p role="status" className="md-text-muted">{t("list.loading")}</p>
        : loadFailed ? <div role="alert" className="flex items-center gap-2">{t("list.loadFailed")}
          <button type="button" className={actionClass} onClick={reload}>{t("list.retry")}</button>
        </div>
        : !grouped.length ? <p className="md-text-muted">{t(search ? "list.noResults" : "list.empty")}</p>
        : grouped.map(([protocol, items]) => (
          <section key={protocol} className="space-y-1.5">
            <h4 className="font-semibold md-text-secondary">{protocol === "general" ? t("list.generalGroup") : protocol}</h4>
            {items.map((entry) => (
              <article key={entry.name} className="space-y-1.5 rounded-md border border-[var(--md-border)] md-bg-secondary p-2">
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                  <code className="font-semibold break-all">{entry.name}</code>
                  <span className="md-text-muted">{t("list.fieldSummary", { size: entry.total_size, count: entry.field_count })}</span>
                </div>
                {entry.description && <p className="md-text-muted">{entry.description}</p>}
                <div className="flex flex-wrap gap-1.5">
                  <button type="button" onClick={() => handleApply(entry.name)} disabled={!canApply || busy}
                    data-tour-id="structure-apply-button" className={actionClass}
                    title={canApply ? t("list.applyAtOffset", { offset: cursorAddress }) : t("list.applyNoCursor")}>
                    {t(applyingName === entry.name ? "list.applying" : "list.apply")}
                  </button>
                  <button type="button" onClick={() => handleExport(entry.name)} className={actionClass}>{t("list.exportTitle")}</button>
                  {entry.user_defined && (
                    <button type="button" onClick={() => { setError(null); setDeleteName(entry.name); }} className={actionClass}>
                      {t("common:delete")}
                    </button>
                  )}
                </div>
              </article>
            ))}
          </section>
        ))}
    </section>
  );
}
