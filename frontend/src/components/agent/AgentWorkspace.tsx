import { useState } from "react";
import { useTranslation } from "react-i18next";

import { SessionIcon } from "@/components/common/SessionIcon";
import { AgentChatPanel } from "./AgentChatPanel";

export interface AssistantFinding {
  capture: string;
  capturePath: string;
  address: string;
  coordinate: "virtual" | "aligned";
  region?: string;
  length: number;
  verified: boolean;
}

export function AgentWorkspace({ onBack, suggestedDraft, finding, view }: {
  onBack: () => void;
  suggestedDraft?: { text: string };
  finding?: AssistantFinding;
  view?: { label: string; path: string; image: boolean };
}) {
  const { t } = useTranslation("agent");
  const [hiddenFinding, setHiddenFinding] = useState<string>();
  const [hiddenView, setHiddenView] = useState<string>();
  const findingId = finding ? JSON.stringify([finding.capturePath, finding.coordinate, finding.address]) : undefined;
  const selected = findingId === hiddenFinding ? undefined : finding;
  const activeView = view?.path === hiddenView ? undefined : view;

  const prompts = selected ? [
    { label: t("workspace.reviewFindingLabel"), text: t("workspace.reviewFinding", { ...selected }) },
    { label: t("workspace.compareFindingLabel"), text: t("workspace.compareFinding", { ...selected }) },
  ] : activeView?.image ? [
    { label: t("workspace.reviewImageLabel"), text: t("workspace.reviewImage", activeView) },
  ] : [];

  return (
    <main className="md-session-redesign flex h-full min-h-0 flex-col bg-[var(--md-bg-primary)]">
      <header className="flex items-center gap-2 border-b border-[var(--md-border)] px-3 py-2">
        <button type="button" onClick={onBack} className="rounded-lg border border-[var(--md-border)] px-3 py-2 text-sm hover:bg-[var(--md-bg-hover)]">
          {t("workspace.back")}
        </button>
        <div className="flex flex-1 items-center gap-2">
          <SessionIcon name="nav-agent" size={20} />
          <div>
            <h1 className="font-semibold">{t("workspace.title")}</h1>
            <p className="text-xs md-text-secondary">{t("workspace.permissionRule")}</p>
          </div>
        </div>
      </header>
      {selected && <section aria-label={t("workspace.finding")} className="space-y-1 border-b border-[var(--md-border)] px-3 py-2 text-xs">
        <h2 className="font-semibold">{t("workspace.finding")}</h2>
        <ul className="flex flex-wrap gap-1">
          <li className="max-w-full break-all rounded border border-[var(--md-border)] px-2 py-1" title={selected.capturePath}>{selected.capture}</li>
          <li className="rounded border border-[var(--md-border)] px-2 py-1 font-mono">
            {t(`workspace.${selected.coordinate}Address`, { address: selected.address })}
          </li>
          {selected.region && <li className="rounded border border-[var(--md-border)] px-2 py-1">{selected.region}</li>}
          <li className="rounded border border-[var(--md-border)] px-2 py-1">{t("workspace.findingBytes", { count: selected.length })}</li>
          {selected.verified && <li className="rounded md-bg-success-subtle px-2 py-1 md-text-success">{t("workspace.verifiedFinding")}</li>}
          <li><button type="button" className="px-2 py-1 underline"
            onClick={() => setHiddenFinding(findingId)}>{t("workspace.removeFinding")}</button></li>
        </ul>
      </section>}
      {activeView && <div className="border-b border-[var(--md-border)] px-3 py-2 text-xs">
        <button type="button" className="rounded border border-[var(--md-border)] px-2 py-1"
          title={activeView.path} onClick={() => setHiddenView(activeView.path)}
          aria-label={t("workspace.removeView", activeView)}>{activeView.label} ×</button>
      </div>}
      <div className="min-h-0 w-full flex-1 overflow-hidden p-2">
        <AgentChatPanel docked onOpenEvidence={onBack} suggestedDraft={suggestedDraft} contextPrompts={prompts} />
      </div>
    </main>
  );
}
