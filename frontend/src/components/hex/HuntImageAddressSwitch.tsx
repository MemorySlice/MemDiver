import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { getPageStates, readableFailure } from "@/api/client";
import { startOpenViewJob, type OpenViewResult } from "@/api/image";
import type { HuntReferenceLocation } from "@/api/pipeline";
import { openViewInWorkspace } from "@/components/image/open-view-in-workspace";
import { useImageJob } from "@/components/image/useImageJob";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { sameFilePath } from "@/utils/path";

function focusView(dumpPath: string, offset: number, length: number) {
  useAppStore.getState().setHexFocus({ dumpPath, offset, length, view: "va" });
}

export function HuntImageAddressSwitch({ location, length, activePath }: {
  location: HuntReferenceLocation;
  length: number;
  activePath: string;
}) {
  const { t } = useTranslation("hex");
  const [physicalView, setPhysicalView] = useState<{ path: string; offset: number }>();
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState("");
  const physicalAddress = location.physical_address ? Number(location.physical_address) : NaN;
  const originalId = useRef<string | null>(null);
  const live = useRef(true);
  useEffect(() => {
    live.current = true;
    return () => { live.current = false; };
  }, []);
  const job = useImageJob<OpenViewResult>((result) => {
    setOpening(true);
    void (async () => {
      try {
        if (result.capture_id !== location.capture_id) throw new Error(t("huntAddress.changed"));
        const { regions } = await getPageStates(result.view_path);
        const base = regions.reduce((lowest, region) => Math.min(lowest, region.base_addr), Infinity);
        const covered = regions.some((region) => region.intervals.some((interval) =>
          interval.state === "CAPTURED" && physicalAddress >= interval.va &&
          physicalAddress + length <= interval.va + interval.length));
        if (!covered || !Number.isSafeInteger(base)) throw new Error(t("huntAddress.unavailable"));
        if (!live.current || useDumpStore.getState().activeDumpId !== originalId.current) return;
        const offset = physicalAddress - base;
        await openViewInWorkspace(result.view_path);
        setPhysicalView({ path: result.view_path, offset });
        focusView(result.view_path, offset, length);
      } catch (failure) {
        setError(readableFailure(failure));
      } finally {
        setOpening(false);
      }
    })();
  });
  const onPhysical = physicalView ? sameFilePath(physicalView.path, activePath) : false;
  const onVirtual = sameFilePath(location.view_path, activePath);
  if (!location.capture_id || !Number.isSafeInteger(physicalAddress) || (!onPhysical && !onVirtual)) return null;

  const showPhysical = async () => {
    setError("");
    if (physicalView) {
      await openViewInWorkspace(physicalView.path);
      focusView(physicalView.path, physicalView.offset, length);
    } else {
      originalId.current = useDumpStore.getState().activeDumpId;
      await job.start(() => startOpenViewJob({ image_path: location.capture_path, view: "physical" }));
    }
  };
  const showVirtual = async () => {
    await openViewInWorkspace(location.view_path);
    focusView(location.view_path, location.view_offset, length);
  };

  return <div className="space-y-1">
    <div className="inline-flex rounded border border-[var(--md-border)]" role="group" aria-label={t("huntAddress.label")}>
      <button type="button" className="px-2 py-1 aria-pressed:bg-[var(--md-bg-hover)]" aria-pressed={onVirtual}
        disabled={onVirtual || opening || job.state.status === "running"} onClick={() => void showVirtual()}>{t("huntAddress.virtual")}</button>
      <button type="button" className="px-2 py-1 aria-pressed:bg-[var(--md-bg-hover)]" aria-pressed={onPhysical}
        disabled={onPhysical || opening || job.state.status === "running"} onClick={() => void showPhysical()}>{t("huntAddress.physical")}</button>
    </div>
    <span className="ml-2 font-mono md-text-secondary">{onPhysical ? location.physical_address : location.virtual_address}</span>
    {(error || job.state.error) && <p role="alert" className="md-text-error">{error || job.state.error}</p>}
  </div>;
}
