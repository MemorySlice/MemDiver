/**
 * Configure-on-first-use prompt for the upload directory.
 *
 * MemDiver refuses to guess where uploaded captures should land, so the first
 * upload of a fresh install is rejected with a 409 (see ``upload-dir-error``)
 * and this modal is what turns that dead end into a one-click answer. It is
 * also the picker the Storage section of ``SettingsMenu`` reuses, so there is
 * exactly one place that knows how to POST the directory.
 *
 * The directory itself is picked with the existing ``wizard/FileBrowser``
 * (``GET /api/path/browse`` + its "Select This Directory" button) -- nothing
 * here re-implements browsing.
 */

import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import type { SetUploadDirResult } from "@/api/settings";
import { Modal } from "@/components/common/Modal";
import { FileBrowser } from "@/components/wizard/FileBrowser";
import { useUploadDir } from "./useUploadDir";

interface UploadDirPromptProps {
  /** Called after the backend has accepted the directory. */
  onSaved: (result: SetUploadDirResult) => void;
  onClose: () => void;
}

/** Local byte formatter for the legacy summary (matches FileBrowserEntryList). */
function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function UploadDirPrompt({ onSaved, onClose }: UploadDirPromptProps) {
  const { t } = useTranslation("misc");
  const { status, loading, error, save } = useUploadDir();

  const [chosenPath, setChosenPath] = useState<string | null>(null);
  const [migrateLegacy, setMigrateLegacy] = useState(false);
  const [browsing, setBrowsing] = useState(false);
  const chooseRef = useRef<HTMLButtonElement>(null);

  // The backend omits ``legacy`` entirely unless a migration is offerable, so
  // its presence -- not its file count -- is what gates the checkbox.
  const legacy = status?.legacy;
  // Pre-fill with whatever is already configured so re-choosing starts nearby.
  const path = chosenPath ?? status?.path ?? null;

  const handleSave = async (): Promise<void> => {
    if (!path) return;
    const result = await save(path, migrateLegacy);
    // A 400 leaves ``result`` null and the reason in ``error``: stay open and
    // render it inline rather than dropping the user back to a broken upload.
    if (result) onSaved(result);
  };

  return (
    <>
      <Modal title={t("settings.uploadDirPromptTitle")} description={t("settings.uploadDirPromptBody")}
        icon="kind-directory" testId="upload-dir-prompt" onClose={onClose}
        closeOnBackdrop={false} initialFocusRef={chooseRef}
        footer={<>
          <button type="button" onClick={onClose} className="md-control-button">{t("common:cancel")}</button>
          <button type="button" data-testid="upload-dir-save" onClick={() => void handleSave()}
            disabled={!path || loading} className="md-control-primary">{t("common:save")}</button>
        </>}>
        <div className="space-y-3 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <output data-testid="upload-dir-chosen-path"
              className="min-w-0 flex-1 break-all rounded-lg border border-[var(--md-border)] bg-[var(--md-bg-secondary)] px-3 py-2 font-mono text-xs md-text-secondary">
              {path ?? t("settings.uploadDirNotConfigured")}
            </output>
            <button ref={chooseRef} type="button" data-testid="upload-dir-choose"
              onClick={() => setBrowsing(true)} className="md-control-button">
              {t("settings.uploadDirChoose")}
            </button>
          </div>
          {legacy && (
            <section data-testid="upload-dir-legacy" className="md-panel space-y-2 rounded-lg p-3">
              <p className="break-all font-mono text-xs md-text-muted">{legacy.path}</p>
              <label className="flex items-start gap-2">
                <input type="checkbox" data-testid="upload-dir-migrate" checked={migrateLegacy}
                  onChange={(event) => setMigrateLegacy(event.target.checked)}
                  className="mt-1 accent-[var(--md-accent-blue)]" />
                <span>{t("settings.uploadDirMigrate", {
                  files: legacy.file_count,
                  size: formatBytes(legacy.total_bytes),
                })}</span>
              </label>
            </section>
          )}
          {error && <p role="alert" data-testid="upload-dir-error" className="md-text-error">{error}</p>}
        </div>
      </Modal>
      {browsing && (
        <FileBrowser directoriesOnly
          onSelect={(selected) => {
            setChosenPath(selected);
            setBrowsing(false);
          }}
          onClose={() => setBrowsing(false)}
        />
      )}
    </>
  );
}
