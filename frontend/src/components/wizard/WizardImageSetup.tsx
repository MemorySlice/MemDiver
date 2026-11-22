import { SessionIcon } from "@/components/common/SessionIcon";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { probeImage, startOpenViewJob, startProfileJob, type ImageProbe, type OpenViewResult, type ProfileResult } from "@/api/image";
import { readableFailure } from "@/api/client";
import { JobStatus } from "@/components/image/JobStatus";
import { KernelProfileModal } from "@/components/image/KernelProfileModal";
import { ProbeCard } from "@/components/image/ProbeCard";
import { openViewInWorkspace } from "@/components/image/open-view-in-workspace";
import { useImageJob } from "@/components/image/useImageJob";
import { useAppStore } from "@/stores/app-store";
import { useImageStore } from "@/stores/image-store";

type ProbeOutcome = { key: string; probe: ImageProbe | null; error: string };

/** The identity of one probe request: the image, the applied ISF and banner scanning. */
const probeKey = (path: string, isf: string, banners: boolean) => JSON.stringify([path, isf, banners]);

const action = "rounded border border-[var(--md-border)] px-3 py-2 hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

export function WizardImageSetup({ path, step }: { path: string; step: string }) {
  const { t } = useTranslation("image");
  const [isf, setIsf] = useState("");
  const [appliedIsf, setAppliedIsf] = useState("");
  const [caseDir, setCaseDir] = useState("");
  const [banners, setBanners] = useState(false);
  // The probe outcome remembers which inputs it answers, so new inputs show no stale
  // card or error while their probe runs (derived here, never reset in the effect).
  const [outcome, setOutcome] = useState<ProbeOutcome | null>(null);
  const currentProbeKey = probeKey(path, appliedIsf, banners);
  const settled = outcome?.key === currentProbeKey ? outcome : null;
  const probe = settled?.probe ?? null;
  const error = settled?.error ?? "";
  const [dismissed, setDismissed] = useState(false);
  const [view, setView] = useState<"kernel" | "walk" | "physical">("physical");
  const profile = useImageJob<ProfileResult>();
  const viewJob = useImageJob<OpenViewResult>((result) => {
    const current = useAppStore.getState();
    if (current.appView !== "wizard" || current.inputPath.trim() !== path) return;
    const image = useImageStore.getState();
    image.setImagePath(path);
    image.setIsfPath(appliedIsf);
    image.setCaseDir(caseDir);
    image.setViewHasProfile(result.view_path, Boolean(result.descriptor?.profile));
    if (view !== "physical") image.setKernelViewPath(result.view_path);
    const app = useAppStore.getState();
    app.setInputMode("file");
    app.setInputPath("");
    app.setAnalysisApproach("inspect");
    void openViewInWorkspace(result.view_path).then(() => useAppStore.getState().completeWizard());
  });

  useEffect(() => {
    let current = true;
    const key = probeKey(path, appliedIsf, banners);
    void probeImage(path, banners, appliedIsf || undefined).then((result) => {
      if (current) setOutcome({ key, probe: result, error: "" });
    }).catch((failure) => {
      if (current) setOutcome({ key, probe: null, error: readableFailure(failure) });
    });
    return () => { current = false; };
  }, [path, appliedIsf, banners]);

  const profileReady = probe?.profile.status === "found" || profile.state.result?.status === "found";
  const missing = profile.state.error && /no kernel profile|profile_not_found/i.test(profile.state.error);
  const open = (choice: typeof view) => {
    setView(choice);
    const profilePath = profile.state.result?.isf ?? probe?.profile.isf ?? appliedIsf;
    void viewJob.start(() => startOpenViewJob({
      image_path: path, view: choice === "physical" ? "physical" : "kernel",
      no_profile: choice === "walk" || undefined,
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
      {probe && <ProbeCard probe={probe} onScanBanners={() => setBanners(true)} />}
      {error && <p role="alert">{error}</p>}
      {step === "Kernel profile" ? (
        <>
          <h3 className="font-semibold">{t("wizard.profileTitle")}</h3>
          <label className="block">{t("profile.isfLabel")}
            <input className="ml-2 rounded border border-[var(--md-border)] p-2" value={isf}
              placeholder={t("profile.isfPlaceholder")} onChange={(event) => setIsf(event.target.value)} />
          </label>
          <button className={action} onClick={() => search(isf.trim())} disabled={profile.state.status === "running"}>
            <SessionIcon name="nav-isf" />{" "}{t("wizard.lookupProfile")}
          </button>
          <JobStatus testId="wizard-profile-progress" state={profile.state} label={t("profile.running")} onCancel={() => void profile.cancel()} />
        </>
      ) : (
        <>
          <h3 className="font-semibold">{t("wizard.viewTitle")}</h3>
          <label className="block">{t("case.label")}
            <input className="ml-2 rounded border border-[var(--md-border)] p-2" value={caseDir}
              placeholder={t("case.placeholder")} onChange={(event) => setCaseDir(event.target.value)} />
          </label>
          <div className="flex flex-wrap gap-2">
            <button className={action} disabled={!profileReady || viewJob.state.status === "running"} onClick={() => open("kernel")}><SessionIcon name="kind-memory-image" />{" "}{t("views.openKernel")}</button>
            <button className={action} disabled={viewJob.state.status === "running"} onClick={() => open("physical")}><SessionIcon name="nav-image" />{" "}{t("kernelModal.physical")}</button>
            <button className={action} disabled={viewJob.state.status === "running"} onClick={() => open("walk")}><SessionIcon name="nav-isf" />{" "}{t("kernelModal.walk")}</button>
          </div>
        </>
      )}
      <JobStatus testId="wizard-view-progress" state={viewJob.state} label={t("views.opening")} />
      {missing && !dismissed && step === "Kernel profile" && <KernelProfileModal
        image={path} probe={probe} message={profile.state.error ?? ""}
        onClose={() => setDismissed(true)} onRetry={() => search()}
        onIsf={(path) => { setIsf(path); search(path); }}
        onFallback={(choice) => {
          setDismissed(true);
          useAppStore.getState().setWizardStep(2);
          open(choice);
        }} />}
    </div>
  );
}
