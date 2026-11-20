import { useTranslation } from "react-i18next";

import { SessionIcon } from "@/components/common/SessionIcon";
import { ThemeToggle } from "@/components/ThemeToggle";
import { AgentChatPanel } from "./AgentChatPanel";

export function AgentWorkspace({ onBack }: { onBack: () => void }) {
  const { t } = useTranslation("agent");

  return (
    <main className="md-session-redesign flex h-full min-h-0 flex-col bg-[var(--md-bg-primary)]">
      <header className="flex flex-wrap items-center gap-3 border-b border-[var(--md-border)] px-5 py-3">
        <button type="button" onClick={onBack} className="rounded-lg border border-[var(--md-border)] px-3 py-2 text-sm hover:bg-[var(--md-bg-hover)]">
          {t("workspace.back")}
        </button>
        <div className="flex flex-1 items-center gap-2">
          <SessionIcon name="nav-agent" size={20} />
          <h1 className="font-semibold">{t("workspace.title")}</h1>
        </div>
        <ThemeToggle segmented />
      </header>
      <div className="mx-auto w-full max-w-6xl flex-1 overflow-hidden px-3 py-3 sm:px-6 sm:py-5">
        <AgentChatPanel workspace onOpenEvidence={onBack} />
      </div>
    </main>
  );
}
