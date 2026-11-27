import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useHexStore } from "@/stores/hex-store";
import { HIGHLIGHT_LAYERS } from "@/utils/highlight-types";
import { useDumpStore } from "@/stores/dump-store";
import { detectFormat, importKsy } from "@/api/client";
import type { FormatSuggestion } from "@/api/types";
import { splitSuggested } from "./FormatNavigator.helpers";

interface NavNode {
  label: string;
  offset: number;
  size: number;
  node_type: string;
  children: NavNode[];
}

interface FieldOverlay {
  field_name: string;
  offset: number;
  length: number;
  display: string;
  description: string;
  path: string;
  valid: boolean;
}

interface OverlaysInfo {
  structure_name: string;
  base_offset: number;
  fields: FieldOverlay[];
}

interface FormatInfo {
  format: string | null;
  detected_format?: string | null;
  forced?: boolean;
  suggested_formats?: FormatSuggestion[];
  available_formats?: string[];
  nav_tree: NavNode | null;
  overlays: OverlaysInfo | null;
}

interface Props {
  dumpPath: string;
}

const TYPE_ICONS: Record<string, string> = {
  header: "\u{1F4CB}",
  section: "\u{1F4C2}",
  segment: "\u{1F9E9}",
};

function NodeRow({ node, depth }: { node: NavNode; depth: number }) {
  const [expanded, setExpanded] = useState(depth < 1);
  const hasChildren = node.children.length > 0;
  const handleNodeClick = (clickedNode: NavNode) => {
    const store = useHexStore.getState();
    store.scrollToOffset(clickedNode.offset);
    const overlay = store.activeStructureOverlay;
    const matchesField =
      overlay?.fields.some((f) => f.offset === clickedNode.offset) ?? false;
    if (matchesField) {
      store.setActiveFieldOffset(clickedNode.offset);
    } else {
      store.replaceHighlightsOfKind(HIGHLIGHT_LAYERS.structure, [
        {
          offset: clickedNode.offset,
          length: clickedNode.size,
          type: "structure",
          label: clickedNode.label,
        },
      ]);
      store.setActiveFieldOffset(null);
    }
  };

  return (
    <div>
      <button
        className="flex items-center gap-1 w-full text-left py-0.5 hover:bg-[var(--md-bg-hover)] rounded px-1"
        style={{ paddingLeft: `${depth * 16 + 4}px` }}
        aria-expanded={hasChildren ? expanded : undefined}
        onClick={() => {
          if (hasChildren) setExpanded((p) => !p);
          handleNodeClick(node);
        }}
      >
        {hasChildren ? (
          <span className="md-text-secondary text-[10px] w-3 text-center">
            {expanded ? "▼" : "▶"}
          </span>
        ) : (
          <span className="w-3" />
        )}
        <span>{TYPE_ICONS[node.node_type] ?? "•"}</span>
        <span className="truncate font-medium">{node.label}</span>
        <span className="ml-auto font-mono text-[10px] md-text-muted shrink-0">
          0x{node.offset.toString(16)}
        </span>
      </button>
      {expanded &&
        hasChildren &&
        node.children.map((child, i) => (
          <NodeRow key={i} node={child} depth={depth + 1} />
        ))}
    </div>
  );
}

function applyOverlayToStore(overlays: OverlaysInfo | null): void {
  const store = useHexStore.getState();
  if (!overlays || overlays.fields.length === 0) {
    store.setActiveStructureOverlay(null);
    return;
  }
  store.setActiveStructureOverlay({
    structureName: overlays.structure_name,
    baseOffset: overlays.base_offset,
    // Use a reduce instead of Math.max(...spread): a large Kaitai parse can
    // have tens of thousands of fields, and spreading one argument per field
    // can blow the call-stack limit (RangeError).
    totalSize: overlays.fields.reduce(
      (max, f) => Math.max(max, f.offset + f.length),
      0,
    ),
    fields: overlays.fields.map((f) => ({
      name: f.field_name,
      offset: f.offset,
      length: f.length,
      display: `${f.path || f.field_name}: ${f.display}`,
      valid: f.valid,
    })),
  });
}

interface PickerProps {
  info: FormatInfo;
  onSelect: (format: string | null) => void;
}

function ParserPicker({ info, onSelect }: PickerProps) {
  const { t } = useTranslation("misc");
  const [open, setOpen] = useState(false);
  const [showOthers, setShowOthers] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, [open]);

  const { suggested, others } = splitSuggested(
    info.available_formats,
    info.suggested_formats,
  );

  const handlePick = (fmt: string | null) => {
    setOpen(false);
    onSelect(fmt);
  };

  const activeFormat = info.format ?? "";

  return (
    <div ref={ref} className="relative inline-block">
      <button
        onClick={() => setOpen((p) => !p)}
        data-testid="format-pill"
        className="px-1.5 py-0.5 rounded bg-[var(--md-bg-hover)] font-mono text-[10px] md-text-secondary hover:bg-[var(--md-bg-active)] transition-colors cursor-pointer"
        aria-haspopup="menu"
        aria-expanded={open}
        title={t("format.changeParser")}
      >
        {activeFormat}
        {info.forced && (
          <span className="ml-1 md-text-muted">{t("format.forced")}</span>
        )}
        <span className="ml-1 md-text-muted">{"▾"}</span>
      </button>
      {open && (
        <div
          role="menu"
          className="absolute left-0 top-full mt-1 w-56 max-h-[60vh] overflow-auto rounded border border-[var(--md-border)] bg-[var(--md-bg-primary)] shadow-lg z-50 text-xs"
        >
          <div className="px-3 py-1.5 border-b border-[var(--md-border)] text-[10px] uppercase tracking-wider font-semibold md-text-muted">
            {t("format.parser")}
          </div>

          {suggested.length > 0 && (
            <div className="py-1 border-b border-[var(--md-border)]">
              <div className="px-3 py-0.5 text-[10px] md-text-muted">
                {t("format.suggested")}
              </div>
              {suggested.map((s) => (
                <SuggestedRow
                  key={s.format}
                  suggestion={s}
                  active={s.format === activeFormat}
                  onSelect={handlePick}
                />
              ))}
            </div>
          )}

          <div className="py-1 border-b border-[var(--md-border)]">
            <button
              onClick={() => setShowOthers((p) => !p)}
              aria-expanded={showOthers}
              className="w-full flex items-center gap-1 px-3 py-0.5 text-[10px] md-text-muted hover:bg-[var(--md-bg-hover)]"
            >
              <span className="w-3 text-center">
                {showOthers ? "▼" : "▶"}
              </span>
              <span>{t("format.otherParsers", { total: others.length })}</span>
            </button>
            {showOthers &&
              others.map((fmt) => (
                <OtherRow
                  key={fmt}
                  format={fmt}
                  active={fmt === activeFormat}
                  onSelect={handlePick}
                />
              ))}
          </div>

          <button
            onClick={() => handlePick(null)}
            disabled={!info.forced}
            role="menuitem"
            className="w-full text-left px-3 py-1 md-text-secondary hover:bg-[var(--md-bg-hover)] disabled:opacity-40 disabled:cursor-not-allowed"
          >
            {t("format.resetToAuto")}
          </button>
        </div>
      )}
    </div>
  );
}

interface SuggestedRowProps {
  suggestion: FormatSuggestion;
  active: boolean;
  onSelect: (fmt: string) => void;
}

function SuggestedRow({ suggestion, active, onSelect }: SuggestedRowProps) {
  const { t } = useTranslation("misc");
  return (
    <button
      onClick={() => onSelect(suggestion.format)}
      role="menuitem"
      className="w-full flex items-center gap-2 px-3 py-1 text-left hover:bg-[var(--md-bg-hover)] md-text-secondary"
      title={suggestion.reason}
    >
      <span className="w-3 text-center md-text-accent">
        {active ? "✓" : "★"}
      </span>
      <span className="font-mono">{suggestion.format}</span>
      <span className="ml-auto text-[10px] md-text-muted">{t("format.recommended")}</span>
    </button>
  );
}

interface OtherRowProps {
  format: string;
  active: boolean;
  onSelect: (fmt: string) => void;
}

function OtherRow({ format, active, onSelect }: OtherRowProps) {
  const { t } = useTranslation("misc");
  return (
    <button
      onClick={() => onSelect(format)}
      role="menuitem"
      className="w-full flex items-center gap-2 px-3 py-1 text-left hover:bg-[var(--md-bg-hover)] md-text-secondary"
      title={t("format.magicMismatch")}
    >
      <span className="w-3 text-center">{active ? "✓" : ""}</span>
      <span className="font-mono">{format}</span>
      <span
        className="ml-auto text-[10px] md-text-muted"
        aria-label={t("format.magicMismatchWarning")}
      >
        {"⚠"}
      </span>
    </button>
  );
}

export function FormatNavigator({ dumpPath }: Props) {
  const { t } = useTranslation("misc");
  const [info, setInfo] = useState<FormatInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [forcedFormat, setForcedFormat] = useState<string | null>(null);
  const keyMaterial = useDumpStore((s) => s.getKeyMaterialByPath(dumpPath));
  // Reset the user's parser override when the viewed dump changes by
  // comparing against the previous prop during render — idiomatic React
  // "adjusting state while rendering" pattern.
  const [lastDumpPath, setLastDumpPath] = useState<string>(dumpPath);
  if (lastDumpPath !== dumpPath) {
    setLastDumpPath(dumpPath);
    setForcedFormat(null);
  }
  // Same pattern for the detection result: drop it as soon as any request
  // input changes so the "detecting" state shows without a stale frame.
  const [lastRequest, setLastRequest] = useState({ dumpPath, forcedFormat, keyMaterial });
  if (
    lastRequest.dumpPath !== dumpPath ||
    lastRequest.forcedFormat !== forcedFormat ||
    lastRequest.keyMaterial !== keyMaterial
  ) {
    setLastRequest({ dumpPath, forcedFormat, keyMaterial });
    setInfo(null);
    setError(null);
  }

  useEffect(() => {
    // Clear any stale structure overlay from the previous dump/parser
    // immediately — otherwise e.g. ELF field boxes linger across a dump
    // switch until the new detect call lands.
    useHexStore.getState().setActiveStructureOverlay(null);

    let cancelled = false;
    detectFormat(dumpPath, 0, forcedFormat ?? undefined, keyMaterial)
      .then((data) => {
        if (cancelled) return;
        const next = data as unknown as FormatInfo;
        setInfo(next);
        applyOverlayToStore(next.overlays);
      })
      .catch((e) => {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [dumpPath, forcedFormat, keyMaterial]);

  if (error) {
    return (
      <div className="p-3 text-xs md-text-muted">
        {t("format.detectionFailed", { error })}
      </div>
    );
  }

  if (!info) {
    return <div className="p-3 text-xs md-text-muted">{t("format.detecting")}</div>;
  }

  if (!info.format) {
    return (
      <div className="p-3 text-xs space-y-2">
        <p className="md-text-muted">{t("format.noFormatDetected")}</p>
        <KsyImportButton />
      </div>
    );
  }

  return (
    <div className="p-3 text-xs space-y-2">
      <div className="flex items-center gap-2">
        <h3 className="text-sm font-semibold md-text-accent">{t("format.heading")}</h3>
        <ParserPicker info={info} onSelect={setForcedFormat} />
        {info.forced && (
          <button
            onClick={() => setForcedFormat(null)}
            className="text-[10px] md-text-muted hover:text-[var(--md-text-secondary)]! underline"
            title={t("format.resetToAutoTitle")}
          >
            {t("format.reset")}
          </button>
        )}
      </div>
      {info.nav_tree ? (
        <div className="space-y-0">
          <NodeRow node={info.nav_tree} depth={0} />
        </div>
      ) : (
        <p className="md-text-muted">
          {t("format.beyondWindow")}
        </p>
      )}
      {info.overlays && (
        <p className="md-text-muted text-[10px]">
          {t("format.fieldsParsed", { total: info.overlays.fields.length })}
        </p>
      )}
      <KsyImportButton />
    </div>
  );
}

function KsyImportButton() {
  const { t } = useTranslation("misc");
  const fileRef = useRef<HTMLInputElement>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setMsg(t("format.importing"));
    try {
      const data = await importKsy(file);
      setMsg(t("format.imported", { name: data.name }));
    } catch (err) {
      setMsg(err instanceof Error ? err.message : t("format.importFailed"));
    }
    if (fileRef.current) fileRef.current.value = "";
  };

  return (
    <div className="pt-1 border-t border-[var(--md-border)]">
      <input ref={fileRef} type="file" accept=".ksy,.yaml,.yml" onChange={handleUpload} className="hidden" />
      <button
        onClick={() => fileRef.current?.click()}
        className="text-[10px] px-2 py-0.5 rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] transition-colors"
      >
        {t("format.importKsyTemplate")}
      </button>
      {msg && <p className="mt-1 text-[10px] md-text-muted">{msg}</p>}
    </div>
  );
}
