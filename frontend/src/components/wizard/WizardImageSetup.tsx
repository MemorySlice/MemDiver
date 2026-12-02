import { SessionIcon } from "@/components/common/SessionIcon";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { probeImage, startOpenViewJob, startProfileJob, validateImageIsf, type ImageProbe, type OpenViewResult, type ProfileResult } from "@/api/image";
import { ImageError } from "@/components/image/ImageError";
import { readableFailure } from "@/api/client";
import { JobStatus } from "@/components/image/JobStatus";
import { KernelProfileModal } from "@/components/image/KernelProfileModal";
import { useManualPaging } from "@/components/image/useManualPaging";
import { profileAttempts } from "@/components/image/failure-details";
import { ProbeCard } from "@/components/image/ProbeCard";
import { recordViewDescriptor } from "@/components/image/record-view-descriptor";
import { openViewInWorkspace } from "@/components/image/open-view-in-workspace";
import { useImageJob } from "@/components/image/useImageJob";
import { useAppStore } from "@/stores/app-store";
import { useImageStore } from "@/stores/image-store";

type ProbeOutcome = { probe: ImageProbe | null; error: string };
const VIEW_CHOICES = ["kernel", "physical", "walk"] as const;
/** A non-Linux profile (e.g. Windows): MemDiver does not page the image, vol plugins run on it. */
const IMAGE_ONLY_CHOICES = ["image"] as const;
type ViewChoice = typeof VIEW_CHOICES[number] | typeof IMAGE_ONLY_CHOICES[number];

/** The OS of a found profile when it is not Linux (the image then opens as an image view), else "". */
const nonLinuxOs = (os: string | null | undefined): string => (os && os !== "linux" ? os : "");

const action = "rounded border border-[var(--md-border)] px-3 py-2 hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

export type WizardProfileStatus = {
  status: "idle" | "pending" | "failed" | "applied";
  path?: string;
  draft: boolean;
};

type WizardImageSetupProps = {
  path: string;
  step: string;
  onAdvance?: () => void;
  onProfileChange?: (profile: WizardProfileStatus) => void;
};

export function WizardImageSetup(props: WizardImageSetupProps) {
  return <ImageSetup key={props.path} {...props} />;
}

function showPathEnd(input: HTMLInputElement) {
  input.scrollLeft = input.scrollWidth;
}

function ImageSetup({ path, step, onAdvance, onProfileChange }: WizardImageSetupProps) {
  const { t } = useTranslation("image");
  const [isf, setIsf] = useState("");
  const [manualProfile, setManualProfile] = useState<{ input: string; probe: ImageProbe }>();
  const [applying, setApplying] = useState(false);
  const [applyError, setApplyError] = useState("");
  const applyRequest = useRef<AbortController | null>(null);
  const isfInput = useRef<HTMLInputElement>(null);
  const profileStep = step === "Kernel profile";
  const edited = isf.trim() !== (manualProfile?.input ?? "");
  const draft = Boolean(isf.trim()) && edited;
  const [caseDir, setCaseDir] = useState("");
  const [banners, setBanners] = useState(false);
  const [outcome, setOutcome] = useState<ProbeOutcome | null>(null);
  const probe = manualProfile
    ? { ...manualProfile.probe, ...outcome?.probe, profile: manualProfile.probe.profile }
    : outcome?.probe ?? null;
  const error = outcome?.error ?? "";
  const [dismissed, setDismissed] = useState(false);
  const [chosenView, setChosenView] = useState<ViewChoice | null>(null);
  const openingView = useRef<{ choice: ViewChoice; isf: string; caseDir: string } | null>(null);
  // A found profile changes what the probe reports (profile, ISF hash, banner): probe again.
  const [probeRefresh, setProbeRefresh] = useState(0);
  const profile = useImageJob<ProfileResult>((result) => {
    if (result.status === "found") setProbeRefresh((count) => count + 1);
  });
  const selectedProfile = manualProfile?.probe.profile ?? (
    profile.state.result?.status === "found" ? profile.state.result : probe?.profile
  );
  const resolvedProfilePath = selectedProfile?.status === "found" ? selectedProfile.isf ?? "" : "";
  const viewJob = useImageJob<OpenViewResult>((result) => {
    const submitted = openingView.current;
    const current = useAppStore.getState();
    if (!submitted || current.appView !== "wizard" || current.wizardStep !== 2 || current.inputPath.trim() !== path) return;
    const image = useImageStore.getState();
    image.setImagePath(path);
    image.setIsfPath(submitted.isf);
    image.setCaseDir(submitted.caseDir);
    recordViewDescriptor(result.view_path, result.descriptor);
    if (submitted.choice !== "physical") image.setKernelViewPath(result.view_path);
    const app = useAppStore.getState();
    app.setInputMode("file");
    app.setInputPath("");
    app.setAnalysisApproach("inspect");
    void openViewInWorkspace(result.view_path).then(() => useAppStore.getState().completeWizard());
  });

  useEffect(() => {
    let current = true;
    void probeImage(path, banners).then((result) => {
      if (!current) return;
      setOutcome({ probe: result, error: "" });
    }).catch((failure) => {
      if (current) setOutcome({ probe: null, error: readableFailure(failure) });
    });
    return () => { current = false; };
  }, [path, banners, probeRefresh]);

  useEffect(() => {
    const result = outcome?.probe;
    if (manualProfile) {
      useImageStore.getState().setProbe(path, { ...manualProfile.probe, ...result, profile: manualProfile.probe.profile });
    } else if (result) {
      useImageStore.getState().setProbe(path, result);
    }
  }, [manualProfile, outcome, path]);

  useLayoutEffect(() => {
    if (!profileStep) setApplying(false);
    return () => { applyRequest.current?.abort(); };
  }, [profileStep]);

  useLayoutEffect(() => {
    if (step === "View") return () => { openingView.current = null; };
  }, [step]);

  useLayoutEffect(() => {
    const input = isfInput.current;
    if (input && document.activeElement !== input) showPathEnd(input);
  }, [isf, profileStep]);

  useLayoutEffect(() => {
    const input = isfInput.current;
    if (!input || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      if (document.activeElement !== input) showPathEnd(input);
    });
    observer.observe(input);
    return () => observer.disconnect();
  }, [profileStep]);

  const profileStatus = applying || profile.state.status === "running" ? "pending"
    : applyError ? "failed" : resolvedProfilePath ? "applied" : "idle";
  useLayoutEffect(() => {
    onProfileChange?.({ status: profileStatus, path: resolvedProfilePath || undefined, draft });
  }, [draft, onProfileChange, profileStatus, resolvedProfilePath]);

  const attempts = profileAttempts(profile.state.error ?? "", profile.state.result?.attempts ?? probe?.profile.attempts);
  const profileReady = Boolean(resolvedProfilePath);
  const missing = profile.state.error && /no kernel profile|profile_not_found/i.test(profile.state.error);
  const showProfileModal = missing && !dismissed && profileStep;
  const profileOs = profileReady ? nonLinuxOs(selectedProfile?.os_family ?? (!manualProfile ? probe?.profile.os_family : null)) : "";
  const viewChoices: readonly ViewChoice[] = profileOs ? IMAGE_ONLY_CHOICES : VIEW_CHOICES;
  const selectedView: ViewChoice = profileOs ? "image"
    : chosenView === null || chosenView === "image" || (chosenView === "kernel" && !profileReady)
      ? profileReady ? "kernel" : "physical"
      : chosenView;
  const opening = viewJob.state.status === "running";
  const { readPaging, pagingFields } = useManualPaging(opening, true);
  const [pagingError, setPagingError] = useState(false);
  const open = (choice: ViewChoice) => {
    const paging = choice === "walk" ? readPaging() : undefined;
    setPagingError(paging === null);
    if (paging === null) return;
    openingView.current = { choice, isf: resolvedProfilePath, caseDir };
    void viewJob.start(() => startOpenViewJob({
      image_path: path, view: choice === "physical" || choice === "image" ? choice : "kernel",
      no_profile: choice === "walk" || undefined,
      ...(paging ? { paging } : {}),
      isf: choice === "kernel" || choice === "image" ? resolvedProfilePath || undefined : undefined,
      case_dir: caseDir.trim(),
    }));
  };
  const search = () => {
    setDismissed(false);
    void profile.start(() => startProfileJob(path));
  };
  const apply = async (input: string) => {
    const controller = new AbortController();
    applyRequest.current?.abort();
    applyRequest.current = controller;
    setDismissed(true);
    setApplying(true);
    setApplyError("");
    try {
      const result = await validateImageIsf(path, input, controller.signal);
      if (controller.signal.aborted) return;
      const accepted = result.profile;
      if (accepted.status !== "found" || accepted.origin !== "explicit" || !accepted.isf) {
        setApplyError(accepted.reason || t("wizard.isfNotApplied"));
        return;
      }
      setManualProfile({ input, probe: result });
      onAdvance?.();
    } catch (failure) {
      if (!controller.signal.aborted) setApplyError(readableFailure(failure));
    } finally {
      if (applyRequest.current === controller) applyRequest.current = null;
      if (!controller.signal.aborted) setApplying(false);
    }
  };
  if (step === "Select Data") return null;
  return (
    <div className="space-y-4">
      {profileStep && probe && <ProbeCard probe={probe} onScanBanners={() => {
        if (banners) return;
        setOutcome(null);
        setBanners(true);
      }} />}
      {error && <ImageError message={error} />}
      {profileStep ? (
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
          <form onSubmit={(event) => {
            event.preventDefault();
            if (isf.trim() && profileStatus !== "pending") void apply(isf.trim());
          }}>
            <label htmlFor="wizard-isf-path" className="block">{t("profile.isfLabel")}</label>
            <div className="mt-1 flex gap-2">
              <input ref={isfInput} id="wizard-isf-path" dir="ltr" spellCheck={false} autoComplete="off"
                className="min-w-0 flex-1 rounded border border-[var(--md-border)] p-2 font-mono" value={isf}
                title={isf || undefined} placeholder={t("profile.isfPlaceholder")} disabled={applying}
                aria-invalid={Boolean(applyError)} aria-describedby={applyError ? "wizard-isf-error" : undefined}
                onBlur={(event) => showPathEnd(event.currentTarget)}
                onChange={(event) => { setIsf(event.target.value); setApplyError(""); }} />
              <button type="submit" className={`${action} shrink-0`} disabled={!isf.trim() || profileStatus === "pending"}>
                {t("wizard.applyIsf")}
              </button>
            </div>
          </form>
          {applying && <p role="status" className="text-sm md-text-secondary">{t("wizard.checkingIsf")}</p>}
          {applyError && <p id="wizard-isf-error" role="alert" className="flex items-start gap-2 text-sm text-[var(--md-accent-red)]">
            <SessionIcon name="close" /> {applyError}
          </p>}
          {(edited || applyError) && !applying && <button type="button" className={action} onClick={() => {
            setIsf(manualProfile?.input ?? "");
            setApplyError("");
          }}>{t("wizard.discardIsfEdit")}</button>}
          <button className={action} onClick={search} disabled={profileStatus === "pending"}>
            <SessionIcon name="nav-isf" />{" "}{t("wizard.lookupProfile")}
          </button>
          {!showProfileModal && <JobStatus testId="wizard-profile-progress" state={profile.state} label={t("profile.running")} onCancel={() => void profile.cancel()} />}
        </>
      ) : (
        <>
          <h3 className="font-semibold">{t("wizard.viewTitle")}</h3>
          <fieldset disabled={opening} className="grid gap-2 sm:grid-cols-3">
            <legend className="mb-2 text-sm font-semibold">{t("wizard.viewChoice")}</legend>
            {viewChoices.map((choice) => (
              <label key={choice} className="md-panel flex justify-between gap-2 rounded-lg p-3 has-checked:border-[var(--md-accent-blue)]! has-disabled:opacity-50">
                <span>
                  <strong className="block">{t(`wizard.viewOptions.${choice}.label`)}</strong>
                  <span className="text-xs md-text-secondary">{t(`wizard.viewOptions.${choice}.description`)}</span>
                </span>
                <input type="radio" name="image-view" className="mt-1 self-start" checked={selectedView === choice}
                  disabled={choice === "kernel" && !profileReady} onChange={() => setChosenView(choice)} />
              </label>
            ))}
          </fieldset>
          {profileOs && <p className="text-sm md-text-secondary" data-testid="wizard-image-only-note">
            {t("wizard.imageOnlyNote", { os: profileOs })}</p>}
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
        onIsf={(path) => { setIsf(path); void apply(path); }}
        onFallback={(choice) => {
          setDismissed(true);
          setChosenView(choice);
          useAppStore.getState().setWizardStep(2);
          open(choice);
        }} />}
    </div>
  );
}
