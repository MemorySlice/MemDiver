/**
 * Per-dump test captures for the Scudo plugin test (pcap runs only).
 *
 * Each dump gets its own capture, chosen the same way as the run's capture on
 * the Oracle step: the button (or a drop on the row) opens the file dialog, and
 * the file POSTs to ``/api/pcaps/upload``. The returned server path becomes the
 * dump's entry in ``form.emit.test_pcaps``. Dump 1 is the reference, so it
 * shows the run's own capture until another one is chosen for it.
 *
 * A fresh install has no upload directory: the 409 opens the same
 * configure-on-first-use prompt as ``PcapUpload`` and replays the upload.
 */

import { useCallback, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { ApiError } from "@/api/client";
import { uploadPcap } from "@/api/pipeline";
import { UploadDirPrompt } from "@/components/settings/UploadDirPrompt";
import { isUploadDirUnconfigured } from "@/components/settings/upload-dir-error";
import { baseName } from "@/utils/path";
import { pcapErrorMessage } from "../oracle/use-pcap-arm";

/**
 * The name the user picked, per uploaded server path. An upload is stored as
 * ``<uuid>.pcap``, so without this the row would show the uuid. Module scope:
 * it outlives a remount of the step (going back and forth in the wizard).
 */
const pickedNames = new Map<string, string>();

/** The name to show for a chosen capture path. */
export function capturePathLabel(path: string): string {
  return pickedNames.get(path) ?? baseName(path);
}

const ACCEPTED_SUFFIXES = ".pcap,.pcapng,.cap";

interface TestPcapPickerProps {
  /** The dumps, in run order (dump 1 is the reference). */
  sourcePaths: string[];
  /** One capture path or empty per dump. */
  captures: (string | null | undefined)[];
  /** The run's capture from the Oracle step (dump 1's default). */
  runCapture: string;
  onChange: (index: number, path: string | null) => void;
}

interface Pending {
  index: number;
  file: File;
}

export function TestPcapPicker({ sourcePaths, captures, runCapture, onChange }: TestPcapPickerProps) {
  const { t } = useTranslation("pipeline");
  const [busyIndex, setBusyIndex] = useState<number | null>(null);
  const [errors, setErrors] = useState<Record<number, string>>({});
  const [pending, setPending] = useState<Pending | null>(null);
  // One upload at a time: a second pick while one is in flight is ignored.
  const inFlightRef = useRef(false);
  const anyChosen = captures.some((path) => Boolean(path?.trim()));

  const upload = useCallback(
    async (index: number, file: File): Promise<void> => {
      if (inFlightRef.current) return;
      inFlightRef.current = true;
      setErrors((prev) => ({ ...prev, [index]: "" }));
      setBusyIndex(index);
      try {
        const uploaded = await uploadPcap(file);
        pickedNames.set(uploaded.pcap_path, uploaded.filename || file.name);
        onChange(index, uploaded.pcap_path);
      } catch (e) {
        if (e instanceof ApiError && e.status === 409 && isUploadDirUnconfigured(e.message)) {
          setPending({ index, file });
          return;
        }
        const error = pcapErrorMessage(e, t("stages.oracle.pcap.dpktMissing"));
        setErrors((prev) => ({ ...prev, [index]: error }));
      } finally {
        setBusyIndex(null);
        inFlightRef.current = false;
      }
    },
    [onChange, t],
  );

  const openFilePicker = (index: number): void => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ACCEPTED_SUFFIXES;
    input.onchange = () => {
      if (input.files?.[0]) void upload(index, input.files[0]);
    };
    input.click();
  };

  // After the upload directory is saved, replay the very same file.
  const handleUploadDirSaved = (): void => {
    const replay = pending;
    setPending(null);
    if (replay) void upload(replay.index, replay.file);
  };

  /** What an empty row does on the run: shown in place of a file name. */
  const emptyText = (index: number): string => {
    if (index === 0 && runCapture) {
      return t("stages.thresholds.testPcap.runCapture", { name: capturePathLabel(runCapture) });
    }
    return anyChosen ? t("stages.thresholds.testPcap.untested") : t("stages.thresholds.testPcap.sameName");
  };

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
      {sourcePaths.map((dumpPath, index) => {
        const chosen = captures[index]?.trim() || "";
        const busy = busyIndex === index;
        const locked = busyIndex !== null;
        const error = errors[index];
        return (
          <div
            key={dumpPath}
            data-testid={`emit-test-pcap-${index}`}
            className="block"
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              const file = e.dataTransfer.files[0];
              if (file && !locked) void upload(index, file);
            }}
          >
            <div className="text-xs md-text-secondary" title={dumpPath}>
              {baseName(dumpPath)}
            </div>
            <div className="mt-0.5 flex items-center gap-2">
              <button
                type="button"
                data-testid={`emit-test-pcap-pick-${index}`}
                disabled={locked}
                onClick={() => openFilePicker(index)}
                className="md-control-button text-xs shrink-0"
              >
                {chosen ? t("stages.thresholds.testPcap.change") : t("stages.thresholds.testPcap.choose")}
              </button>
              <span
                data-testid={`emit-test-pcap-name-${index}`}
                className={`text-xs font-mono break-all ${chosen ? "md-text-secondary" : "md-text-muted"}`}
                title={chosen || undefined}
              >
                {busy ? t("stages.oracle.pcap.uploading") : chosen ? capturePathLabel(chosen) : emptyText(index)}
              </span>
              {chosen && !locked && (
                <button
                  type="button"
                  data-testid={`emit-test-pcap-clear-${index}`}
                  aria-label={t("stages.thresholds.testPcap.clear")}
                  title={t("stages.thresholds.testPcap.clear")}
                  onClick={() => onChange(index, null)}
                  className="text-xs md-text-muted px-1"
                >
                  ×
                </button>
              )}
            </div>
            {error && (
              <div data-testid={`emit-test-pcap-error-${index}`} className="text-[10px] md-text-error">
                {t("stages.oracle.pcap.uploadError", { error })}
              </div>
            )}
          </div>
        );
      })}
      {pending && (
        <UploadDirPrompt onSaved={handleUploadDirSaved} onClose={() => setPending(null)} />
      )}
    </div>
  );
}
