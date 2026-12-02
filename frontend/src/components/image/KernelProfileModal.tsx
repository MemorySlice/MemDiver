import { useState } from "react";
import { useTranslation } from "react-i18next";

import type { ImageProbe } from "@/api/image";
import { SessionIcon } from "@/components/common/SessionIcon";
import { Modal } from "@/components/common/Modal";
import { formatBytes } from "@/utils/format-bytes";
import { FileBrowser } from "@/components/wizard/FileBrowser";
import { IMAGE_INSTALL_COMMAND, profileAttempts } from "./failure-details";

const button = "rounded border border-[var(--md-border)] px-3 py-1.5 hover:bg-[var(--md-bg-hover)]";

export function KernelProfileModal({ image, probe, message, onClose, onRetry, onIsf, onFallback }: {
  image: string;
  probe: ImageProbe | null;
  message: string;
  onClose: () => void;
  onRetry: () => void;
  onIsf: (path: string) => void;
  onFallback: (view: "physical" | "walk") => void;
}) {
  const { t } = useTranslation("image");
  const [isf, setIsf] = useState("");
  const [browsing, setBrowsing] = useState(false);
  const [copied, setCopied] = useState("");
  const attempts = profileAttempts(message, probe?.profile.attempts);
  const needsImageExtra = message.includes(IMAGE_INSTALL_COMMAND)
    || attempts.some(([, outcome]) => outcome.includes(IMAGE_INSTALL_COMMAND));
  const banner = probe?.banners?.find((candidate) => candidate.trim()) || probe?.profile.banner;
  const report = [image, banner, ...attempts.map(([source, outcome]) => `${source} — ${outcome}`), message].filter(Boolean).join("\n");
  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(t("kernelModal.copied"));
    } catch {
      setCopied(t("kernelModal.copyFailed"));
    }
  }
  return (
    <Modal title={t("kernelModal.title")} onClose={() => browsing ? setBrowsing(false) : onClose()}
      testId="kernel-profile-modal" wide maxWidth={820} topAligned icon="status-warning"
      footer={<div className="flex w-full justify-between">
        <button className={button} onClick={() => void copy(report)}><SessionIcon name="copy" /> {t("kernelModal.copyReport")}</button>
        <button className={button} onClick={onClose}>{t("kernelModal.back")}</button>
      </div>}>
      <div className="space-y-4">
        <p className="text-xs font-semibold uppercase text-[var(--md-accent-red)]">{t("kernelModal.step")}</p>
        <div className="rounded bg-[var(--md-bg-secondary)] p-3 break-all">
          <span className="font-mono">{image.split(/[\\/]/).at(-1)}</span>
          {probe && <span className="ml-3 md-text-muted">{formatBytes(probe.size)} · {probe.physical_layer_chain.join(" → ")}</span>}
          {probe?.image_sha256 && <span className="ml-3 font-mono" title={probe.image_sha256}>sha256 {probe.image_sha256.slice(0, 8)}…{probe.image_sha256.slice(-4)}</span>}
          {banner && <p className="mt-2"><span className="md-text-muted">{t("kernelModal.detectedBanner")}</span>{" "}<code className="text-xs">{banner}</code></p>}
        </div>
        <section>
          <h3 className="mb-2 font-semibold">{t("kernelModal.tried")}</h3>
          {attempts.length > 0 && <table className="w-full rounded border border-[var(--md-border)] text-left">
            <tbody>{attempts.map(([source, outcome], index) => {
              const detail = outcome.replace(/^(?:miss|hit):\s*/, "");
              const hit = /^hit(?:\b|:)/i.test(outcome);
              const missed = /^miss(?:\b|:)/i.test(outcome);
              return <tr key={index} className="border-b border-[var(--md-border)]">
                <th scope="row" className="px-3 py-1.5">
                  <span className={`mr-2 ${hit ? "md-text-success" : "text-[var(--md-accent-red)]"}`}>
                    <SessionIcon name={hit ? "check" : "close"} size={13} />
                  </span>
                  {t(`kernelModal.sources.${source}`, { defaultValue: source })}
                </th>
                <td className="px-3 py-1.5">
                  <span className={`inline-block rounded-full px-2 py-0.5 text-xs font-semibold
                    ${hit ? "md-bg-success-subtle md-text-success" : missed ? "md-bg-warning-subtle md-text-warning"
                      : "bg-[var(--md-bg-secondary)] md-text-secondary"}`}>
                    {t(hit ? "kernelModal.hit" : missed ? "kernelModal.miss" : "kernelModal.unresolved")}
                  </span>
                </td>
                <td className="px-3 py-1.5 md-text-secondary">{detail === outcome && hit ? "" : detail}</td>
              </tr>;
            })}</tbody>
          </table>}
        </section>
        <section className="space-y-2">
          <h3 className="font-semibold">{t("kernelModal.continue")}</h3>
          <div className="space-y-2 rounded-lg border-2 border-[var(--md-accent-blue)] p-3">
            <p className="font-semibold">{t("kernelModal.build")}</p>
            <p className="md-text-secondary">{t("kernelModal.buildHint")}</p>
            <div className="flex flex-wrap gap-2 items-center">
              {needsImageExtra && <>
                <p className="w-full md-text-secondary">{t("error.installHint")}</p>
                <code className="mr-auto p-2 rounded bg-[var(--md-bg-secondary)]">{IMAGE_INSTALL_COMMAND}</code>
                <button className={button} onClick={() => void copy(IMAGE_INSTALL_COMMAND)}>{t("kernelModal.copy")}</button>
              </>}
              <button className={button} onClick={onRetry}>{t("kernelModal.retry")}</button>
            </div>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <div className="rounded border border-[var(--md-border)] p-3 space-y-2">
              <label className="block font-semibold">{t("kernelModal.haveIsf")}
                <input className="mt-2 w-full rounded border border-[var(--md-border)] p-2 font-mono"
                  placeholder="/path/to/kernel.json.xz" value={isf} onChange={(event) => setIsf(event.target.value)} />
              </label>
              <button className={button} onClick={() => setBrowsing(true)}>{t("kernelModal.browse")}</button>{" "}
              <button className={button} disabled={!isf.trim()} onClick={() => onIsf(isf.trim())}>{t("profile.isfApply")}</button>
            </div>
            <div className="rounded border border-[var(--md-border)] p-3 space-y-2">
              <p className="font-semibold">{t("kernelModal.without")}</p>
              <div className="flex flex-wrap gap-2">
                <button className={button} onClick={() => onFallback("walk")}>{t("kernelModal.walk")}</button>
                <button className={button} onClick={() => onFallback("physical")}>{t("kernelModal.physical")}</button>
              </div>
            </div>
          </div>
        </section>
        <details className="rounded border border-[var(--md-border)] p-3">
          <summary>{t("kernelModal.details")}</summary>
          <pre className="mt-2 whitespace-pre-wrap break-words">{message}</pre>
        </details>
        {copied && <p role="status">{copied}</p>}
      </div>
      {browsing && <FileBrowser allFiles allowDirectorySelection={false} onClose={() => setBrowsing(false)}
        onSelect={(path) => { setIsf(path); setBrowsing(false); onIsf(path); }} />}
    </Modal>
  );
}
