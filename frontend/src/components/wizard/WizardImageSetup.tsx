import { SessionIcon } from "@/components/common/SessionIcon";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { probeImage, startOpenViewJob, startProfileJob, type ImageProbe, type OpenViewResult, type ProfileResult } from "@/api/image";
import { readableFailure } from "@/api/client";
import { JobStatus } from "@/components/image/JobStatus";
import { KernelProfileModal } from "@/components/image/KernelProfileModal";
import { useManualPaging } from "@/components/image/KernelViewVariants";
import { profileAttempts } from "@/components/image/failure-details";
import { ProbeCard } from "@/components/image/ProbeCard";
import { openViewInWorkspace } from "@/components/image/open-view-in-workspace";
import { useImageJob } from "@/components/image/useImageJob";
import { useAppStore } from "@/stores/app-store";
import { useImageStore } from "@/stores/image-store";

type ProbeOutcome = { probe: ImageProbe | null; error: string };
const VIEW_CHOICES = ["kernel", "physical", "walk"] as const;
type ViewChoice = typeof VIEW_CHOICES[number];

/** The identity of one probe request: the image, the applied ISF and banner scanning. */
const probeKey = (path: string, isf: string, banners: boolean) => JSON.stringify([path, isf, banners]);

const action = "rounded border border-[var(--md-border)] px-3 py-2 hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

export function WizardImageSetup({ path, step }: { path: string; step: string }) {
  const { t } = useTranslation("image");
  const [isf, setIsf] = useState("");
  const [appliedIsf, setAppliedIsf] = useState("");
  const [caseDir, setCaseDir] = useState("");
  const [banners, setBanners] = useState(false);
  const currentProbeKey = probeKey(path, appliedIsf, banners);
  const [previousProbeKey, setPreviousProbeKey] = useState(currentProbeKey);
  const [outcome, setOutcome] = useState<ProbeOutcome | null>(null);
  // Clear the result for every input transition, including a return to earlier inputs.
  if (previousProbeKey !== currentProbeKey) {
    setPreviousProbeKey(currentProbeKey);
    setOutcome(null);
  }
  const probe = outcome?.probe ?? null;
  const error = outcome?.error ?? "";
  const [dismissed, setDismissed] = useState(false);
  const [chosenView, setChosenView] = useState<ViewChoice | null>(null);
  const openingView = useRef<ViewChoice>("physical");
  const profile = useImageJob<ProfileResult>();
  const viewJob = useImageJob<OpenViewResult>((result) => {
    const current = useAppStore.getState();
    if (current.appView !== "wizard" || current.inputPath.trim() !== path) return;
    const image = useImageStore.getState();
    image.setImagePath(path);
    image.setIsfPath(appliedIsf);
    image.setCaseDir(caseDir);
    image.setViewHasProfile(result.view_path, Boolean(result.descriptor?.profile));
    if (openingView.current !== "physical") image.setKernelViewPath(result.view_path);
    const app = useAppStore.getState();
    app.setInputMode("file");
    app.setInputPath("");
    app.setAnalysisApproach("inspect");
    void openViewInWorkspace(result.view_path).then(() => useAppStore.getState().completeWizard());
  });

  useEffect(() => {
    let current = true;
    void probeImage(path, banners, appliedIsf || undefined).then((result) => {
      if (current) setOutcome({ probe: result, error: "" });
    }).catch((failure) => {
      if (current) setOutcome({ probe: null, error: readableFailure(failure) });
    });
    return () => { current = false; };
  }, [path, appliedIsf, banners]);

  const attempts = profileAttempts(profile.state.error ?? "", profile.state.result?.attempts ?? probe?.profile.attempts);
  const profileReady = probe?.profile.status === "found" || profile.state.result?.status === "found";
  const missing = profile.state.error && /no kernel profile|profile_not_found/i.test(profile.state.error);
  const showProfileModal = missing && !dismissed && step === "Kernel profile";
  const selectedView = chosenView === null || (chosenView === "kernel" && !profileReady)
    ? profileReady ? "kernel" : "physical"
    : chosenView;
  const opening = viewJob.state.status === "running";
  const { readPaging, pagingFields } = useManualPaging(opening, true);
  const [pagingError, setPagingError] = useState(false);
  const open = (choice: ViewChoice) => {
    const paging = choice === "walk" ? readPaging() : undefined;
    setPagingError(paging === null);
    if (paging === null) return;
    openingView.current = choice;
    const profilePath = profile.state.result?.isf ?? probe?.profile.isf ?? appliedIsf;
    void viewJob.start(() => startOpenViewJob({
      image_path: path, view: choice === "physical" ? "physical" : "kernel",
      no_profile: choice === "walk" || undefined,
      ...(paging ? { paging } : {}),
      isf: choice === "kernel" ? profilePath || undefined : undefined,
      case_dir: caseDir.trim(),
    }));
  };
  const search = (explicit = appliedIsf) => {
    setAppliedIsf(explicit);
    setDismissed(false);
    void profile.start(() => startProfileJob(path, explicit || undefined));
  };
  return (
    <div className="space-y-4">
      {step === "Kernel profile" && probe && <ProbeCard probe={probe} onScanBanners={() => setBanners(true)} />}
      {error && <p role="alert">{error}</p>}
      {step === "Kernel profile" ? (
        <>
          <h3 className="font-semibold">{t("wizard.profileTitle")}</h3>
          {attempts.length > 0 && <section className="md-panel rounded-lg p-3 text-sm">
            <h4 className="font-semibold">{t("kernelModal.tried")}</h4>
            <ul className="divide-y divide-[var(--md-border)]">
              {attempts.map(([source, outcome], index) => <li key={index} className="flex justify-between gap-3 py-1.5">
                <span>{t(`kernelModal.sources.${source}`, { defaultValue: source })}</span>
                <span className="md-text-secondary">{outcome}</span>
              </li>)}
            </ul>
          </section>}
          <label className="block">{t("profile.isfLabel")}
            <input className="ml-2 rounded border border-[var(--md-border)] p-2" value={isf}
              placeholder={t("profile.isfPlaceholder")} onChange={(event) => setIsf(event.target.value)} />
          </label>
          <button className={action} onClick={() => search(isf.trim())} disabled={profile.state.status === "running"}>
            <SessionIcon name="nav-isf" />{" "}{t("wizard.lookupProfile")}
          </button>
          {!showProfileModal && <JobStatus testId="wizard-profile-progress" state={profile.state} label={t("profile.running")} onCancel={() => void profile.cancel()} />}
        </>
      ) : (
        <>
          <h3 className="font-semibold">{t("wizard.viewTitle")}</h3>
          <fieldset disabled={opening} className="grid gap-2 sm:grid-cols-3">
            <legend className="mb-2 text-sm font-semibold">{t("wizard.viewChoice")}</legend>
            {VIEW_CHOICES.map((choice) => (
              <label key={choice} className="md-panel flex justify-between gap-2 rounded-lg p-3 has-checked:border-[var(--md-accent-blue)] has-disabled:opacity-50">
                <span>
                  <strong className="block">{t(`wizard.viewOptions.${choice}.label`)}</strong>
                  <span className="text-xs md-text-secondary">{t(`wizard.viewOptions.${choice}.description`)}</span>
                </span>
                <input type="radio" name="image-view" className="mt-1 self-start" checked={selectedView === choice}
                  disabled={choice === "kernel" && !profileReady} onChange={() => setChosenView(choice)} />
              </label>
            ))}
          </fieldset>
          {selectedView === "walk" && <>
            {pagingFields}
            {pagingError && <p role="alert">{t("views.badPgd")}</p>}
          </>}
          <label className="grid gap-1 text-sm">{t("case.label")}
            <input className="rounded border border-[var(--md-border)] p-2" value={caseDir} disabled={opening}
              placeholder={t("case.placeholder")} onChange={(event) => setCaseDir(event.target.value)} />
          </label>
          <div className="flex justify-end">
            <button className="rounded bg-[var(--md-accent-blue)] px-4 py-2 font-semibold md-text-on-accent disabled:opacity-50"
              disabled={opening} onClick={() => open(selectedView)}>
              {t(`wizard.viewOptions.${selectedView}.action`)}
            </button>
          </div>
        </>
      )}
      <JobStatus testId="wizard-view-progress" state={viewJob.state} label={t("views.opening")} />
      {showProfileModal && <KernelProfileModal
        image={path} probe={probe} message={profile.state.error ?? ""}
        onClose={() => setDismissed(true)} onRetry={() => search()}
        onIsf={(path) => { setIsf(path); search(path); }}
        onFallback={(choice) => {
          setDismissed(true);
          setChosenView(choice);
          useAppStore.getState().setWizardStep(2);
          open(choice);
        }} />}
    </div>
  );
}
