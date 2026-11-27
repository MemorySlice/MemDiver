import { memo, useEffect, useRef, useState, type KeyboardEvent } from "react";
import { useTranslation } from "react-i18next";

import { listPlaybooks, renderPlaybook, type Playbook } from "@/api/agent";
import { readableFailure } from "@/api/client";
import type { TranscriptItem } from "@/stores/agent-reducer";
import { AgentSettingsForm } from "./AgentSettingsForm";
import { AgentStatusBanner } from "./AgentStatusBanner";
import { ApprovalCard } from "./ApprovalCard";
import { EvidenceText } from "./EvidenceText";
import { ToolCallCard } from "./ToolCallCard";
import { UsageMeter } from "./UsageMeter";
import { chatScope, useAgentChat } from "./useAgentChat";

const btn = "px-2 py-1 rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-50 text-xs";

function PlaybookMenu({ onText, suggested = false }: { onText: (text: string) => void; suggested?: boolean }) {
  const { t } = useTranslation("agent");
  const [books, setBooks] = useState<Playbook[]>([]);
  const [name, setName] = useState("");
  const [args, setArgs] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { listPlaybooks().then(setBooks).catch(() => setBooks([])); }, []);
  const book = books.find((b) => b.name === name);
  const fill = async () => {
    try { onText((await renderPlaybook(name, args)).text); setError(null); }
    catch (e) { setError(t("playbooks.failed", { error: readableFailure(e) })); }
  };
  if (books.length === 0) return null;
  const choose = (value: string) => { setName(value); setArgs({}); };
  return (
    <div className="space-y-1 text-xs">
      {suggested ? <fieldset className="space-y-2">
        <legend className="mb-2 text-xs font-semibold">{t("playbooks.suggested")}</legend>
        {books.map((b) => <button key={b.name} type="button" onClick={() => choose(b.name)} aria-pressed={name === b.name}
          className="md-panel w-full rounded-lg px-3 py-2 text-left hover:bg-[var(--md-bg-hover)]! aria-pressed:bg-[var(--md-bg-selected)]!">
          <strong className="block">{b.name}</strong>
          <span className="md-text-secondary">{b.summary}</span>
        </button>)}
      </fieldset> : <label className="block">
        <span>{t("playbooks.label")}</span>
        <select value={name} onChange={(e) => choose(e.target.value)}
          className="w-full px-1 py-0.5 rounded border border-[var(--md-border)] bg-[var(--md-bg-primary)]">
          <option value="">{t("playbooks.choose")}</option>
          {books.map((b) => <option key={b.name} value={b.name} title={b.summary}>{b.name}</option>)}
        </select>
      </label>}
      {book && !suggested && <p className="md-text-muted">{book.summary}</p>}
      {book?.params.map((p) => (
        <input key={p} aria-label={t("playbooks.param", { name: p })} placeholder={p} value={args[p] ?? ""}
          onChange={(e) => setArgs((a) => ({ ...a, [p]: e.target.value }))}
          className="w-full px-1 py-0.5 rounded border border-[var(--md-border)] bg-[var(--md-bg-primary)]" />
      ))}
      {book && <button type="button" className={btn} onClick={() => void fill()}>{t("playbooks.render")}</button>}
      {error && <p role="alert" style={{ color: "var(--md-accent-red)" }}>{error}</p>}
    </div>
  );
}

/**
 * Memoized: the reducer keeps every settled item's identity on a streamed token, so only
 * the bubble that is still streaming re-renders (onDecide is a stable store action).
 */
const Bubble = memo(function Bubble({ item, onDecide, onOpenEvidence }: { item: TranscriptItem; onOpenEvidence?: () => void; onDecide: ReturnType<typeof useAgentChat>["sendApproval"] }) {
  const { t } = useTranslation("agent");
  switch (item.kind) {
    case "user":
      return (
        <div className="self-end max-w-[90%] rounded p-2 bg-[var(--md-bg-selected)] text-xs whitespace-pre-wrap break-words" data-testid="user-bubble">
          <span className="sr-only">{t("chat.you")}: </span>{item.text}
        </div>
      );
    case "assistant":
      return (
        <div className="max-w-[95%] rounded p-2 bg-[var(--md-bg-secondary)]" data-testid="assistant-bubble" aria-busy={item.streaming}>
          <span className="sr-only">{t("chat.assistant")}: </span><EvidenceText text={item.text} />
        </div>
      );
    case "tool": return <ToolCallCard item={item} onOpenEvidence={onOpenEvidence} />;
    case "approval": return <ApprovalCard item={item} onDecide={onDecide} />;
    case "error":
      return <p role="alert" className="text-xs" style={{ color: "var(--md-accent-red)" }}>{t("chat.error", { code: item.code, message: item.message })}</p>;
  }
});

export function AgentChatPanel({ workspace = false, docked = false, onOpenEvidence, suggestedDraft, contextPrompts = [] }: {
  workspace?: boolean;
  docked?: boolean;
  onOpenEvidence?: () => void;
  suggestedDraft?: { text: string };
  contextPrompts?: { label: string; text: string }[];
}) {
  const { t } = useTranslation("agent");
  const chat = useAgentChat();
  const [draft, setDraft] = useState("");
  const [lastSuggestion, setLastSuggestion] = useState<typeof suggestedDraft>();
  if (suggestedDraft !== lastSuggestion) {
    setLastSuggestion(suggestedDraft);
    if (suggestedDraft && !draft.includes(suggestedDraft.text)) {
      setDraft(draft.trim() ? `${draft}\n\n${suggestedDraft.text}` : suggestedDraft.text);
    }
  }
  const queuedMessage = useRef<string | null>(null);
  const endRef = useRef<HTMLDivElement>(null);
  useEffect(() => { endRef.current?.scrollIntoView?.({ block: "end" }); }, [chat.items]);

  const live = chat.state === "ready" || chat.state === "running";
  const provider = chat.bundle?.settings.provider;
  const model = chat.bundle?.settings.model;
  const canStart = !!chat.status?.available && chat.state !== "starting";
  const scope = chatScope();
  const canCompose = live || (docked && canStart);
  const setup = docked && chat.status?.available === false && !live && chat.items.length === 0;
  const sendMessage = chat.sendMessage;
  useEffect(() => {
    const text = queuedMessage.current;
    if (chat.state !== "ready" || text === null) return;
    if (sendMessage(text)) {
      queuedMessage.current = null;
      queueMicrotask(() => setDraft((current) => current === text ? "" : current));
    }
  }, [chat.state, sendMessage]);
  const send = () => {
    if (!draft.trim()) return;
    if (live && sendMessage(draft)) {
      setDraft("");
    } else if (!live && docked && canStart) {
      queuedMessage.current = draft;
      void chat.start();
    }
  };
  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); send(); }
  };

  const controls = (
    <div className={`flex min-h-0 flex-col gap-2 ${workspace ? "overflow-auto lg:gap-4" : setup ? "overflow-auto" : "shrink-0"}`}>
      <AgentStatusBanner status={chat.status} error={chat.statusError} onRefresh={docked ? chat.loadStatus : undefined} />
      {workspace && provider && <p className="text-sm font-medium">
        {t("workspace.model", { provider, model: model || "—" })}
      </p>}
      <details className="shrink-0 rounded border border-[var(--md-border)] p-2">
        <summary className="text-xs cursor-pointer">{t("settings.title")}</summary>
        {chat.bundle && (
          <div className={`overflow-auto ${workspace ? "max-h-[40vh] pt-3" : "max-h-56"}`}>
            <AgentSettingsForm bundle={chat.bundle} onSave={chat.saveSettings} />
          </div>
        )}
      </details>
      <div className="flex items-center gap-2 flex-wrap shrink-0">
        {!live ? (!docked && (
          <button type="button" className={btn} disabled={!canStart} onClick={() => void chat.start()}>
            {chat.state === "starting" ? t("chat.starting") : t("chat.start")}
          </button>
        )) : (
          <button type="button" className={btn} onClick={() => void chat.endChat()}>{t("chat.end")}</button>
        )}
        <span className="text-[11px] md-text-muted" aria-live="polite">{t(`chat.state.${chat.state}`)}</span>
        <span className="text-[11px] md-text-muted">
          {scope.case_dir || scope.dump_paths
            ? t("chat.scope", { case: scope.case_dir ?? "-", count: scope.dump_paths?.length ?? 0 })
            : t("chat.noScope")}
        </span>
      </div>
      {chat.connectionError && chat.connectionError !== "connection" && (
        <p role="alert" className="text-xs" style={{ color: "var(--md-accent-red)" }}>{chat.connectionError}</p>
      )}
      <UsageMeter usage={chat.usage} />
    </div>
  );
  const conversation = (
    <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-hidden">
      {docked && canStart && chat.items.length === 0 && <div className="max-h-[60%] shrink-0 overflow-y-auto">
        <PlaybookMenu onText={setDraft} suggested />
      </div>}
      <div role="log" aria-label={t("chat.transcriptAria")} aria-live="polite"
        className={`flex min-h-0 flex-1 flex-col gap-3 overflow-auto ${workspace ? "rounded-lg bg-[var(--md-bg-secondary)] p-4" : ""}`}>
        {chat.items.map((item, i) => <Bubble key={i} item={item} onDecide={chat.sendApproval} onOpenEvidence={onOpenEvidence} />)}
        {chat.state === "closed" && <p className="text-xs md-text-muted">{t("chat.closedNotice")}</p>}
        <div ref={endRef} />
      </div>
      {contextPrompts.length > 0 && canCompose && <div className="flex flex-wrap gap-1">
        {contextPrompts.map((prompt) => <button type="button" key={prompt.label} className={btn}
          onClick={() => setDraft((current) => current.trim() ? `${current}\n\n${prompt.text}` : prompt.text)}>
          {prompt.label}
        </button>)}
      </div>}
      {(!docked || chat.items.length > 0) && <PlaybookMenu onText={setDraft} />}
      <div className="flex flex-col gap-1 shrink-0">
        <label className="text-xs" htmlFor="agent-composer">{t("composer.label")}</label>
        <textarea id="agent-composer" rows={3} value={draft} disabled={!canCompose} onKeyDown={onKey}
          onChange={(e) => setDraft(e.target.value)} placeholder={t("composer.placeholder")}
          className="w-full rounded-lg border border-[var(--md-border)] bg-[var(--md-bg-primary)] px-3 py-2 text-xs" />
        <div className="flex gap-2">
          <button type="button" className={btn} disabled={!canCompose || !draft.trim()} onClick={send}>{t("composer.send")}</button>
          {chat.state === "running" && (
            <button type="button" className={btn} onClick={() => chat.interrupt()}>{t("composer.interrupt")}</button>
          )}
        </div>
      </div>
    </div>
  );

  return (
    <section aria-label={t("panelAria")} className={workspace
      ? "flex h-full min-h-0 flex-col gap-4 lg:grid lg:grid-cols-[minmax(0,1fr)_minmax(270px,340px)]"
      : "flex h-full min-h-0 flex-col gap-2 overflow-hidden p-2"}>
      {workspace ? (
        <>
          <aside className="md-panel order-first max-h-[38%] overflow-auto rounded-xl p-3 lg:order-last lg:max-h-none lg:p-5">
            <h2 className="mb-3 text-sm font-semibold">{t("workspace.configuration")}</h2>
            {controls}
          </aside>
          <div className="md-panel flex min-h-0 flex-1 flex-col rounded-xl p-4 sm:p-5">{conversation}</div>
        </>
      ) : <>{controls}{!setup && conversation}</>}
    </section>
  );
}
