/**
 * Key material for encrypted `.msl` dumps on the pipeline's dumps stage.
 *
 * Three optional inputs map 1:1 onto the run request's ``key_file`` /
 * ``passphrase`` / ``kem_key_file``. One is enough: the container header
 * decides which one applies. The values live in the pipeline store's
 * ``keyInputs`` slice, which is never persisted, so a passphrase never
 * reaches local storage.
 */

import { useId, useState } from "react";
import { useTranslation } from "react-i18next";

import { FileBrowser } from "@/components/wizard/FileBrowser";
import { type PipelineKeyInputs, usePipelineStore } from "@/stores/pipeline-store";

const INPUT_CLASS =
  "w-full mt-0.5 px-2 py-1 text-sm rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)]";

const BUTTON_CLASS =
  "text-xs px-2 py-1 rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)]";

type PathField = "keyFile" | "kemKeyFile";

const PATH_FIELDS: ReadonlyArray<{ field: PathField; testId: string }> = [
  { field: "keyFile", testId: "pipeline-key-file" },
  { field: "kemKeyFile", testId: "pipeline-kem-key-file" },
];

export function PipelineKeyMaterial() {
  const { t } = useTranslation("pipeline");
  const keyInputs = usePipelineStore((s) => s.keyInputs);
  const updateKeyInputs = usePipelineStore((s) => s.updateKeyInputs);
  const [browsing, setBrowsing] = useState<PathField | null>(null);
  // Open on mount when this tab already holds key material; afterwards the
  // user owns the toggle (clearing a field must not snap the panel shut).
  const [initiallyOpen] = useState(() => Object.values(keyInputs).some(Boolean));

  return (
    <details className="md-panel p-3 text-sm" open={initiallyOpen} data-testid="pipeline-key-material">
      <summary className="cursor-pointer font-medium text-xs">{t("stages.dumps.keyMaterial.title")}</summary>
      <fieldset className="space-y-2 mt-2 p-2 rounded border border-[var(--md-border)]">
        <legend className="font-medium px-1 text-xs">{t("stages.dumps.keyMaterial.legend")}</legend>
        <p className="text-xs md-text-secondary">{t("stages.dumps.keyMaterial.help")}</p>
        {PATH_FIELDS.map(({ field, testId }) => (
          <KeyPathInput
            key={field}
            label={t(`stages.dumps.keyMaterial.${field}`)}
            browseLabel={t("stages.dumps.keyMaterial.browse")}
            value={keyInputs[field]}
            testId={testId}
            onChange={(value) => updateKeyInputs({ [field]: value } as Partial<PipelineKeyInputs>)}
            onBrowse={() => setBrowsing(field)}
          />
        ))}
        <label className="block text-xs">
          {t("stages.dumps.keyMaterial.passphrase")}
          <input
            type="password"
            autoComplete="off"
            value={keyInputs.passphrase}
            onChange={(e) => updateKeyInputs({ passphrase: e.target.value })}
            data-testid="pipeline-passphrase"
            className={INPUT_CLASS}
          />
        </label>
        <p className="text-xs md-text-muted">{t("stages.dumps.keyMaterial.notStored")}</p>
      </fieldset>
      {browsing && (
        <FileBrowser
          allFiles
          allowDirectorySelection={false}
          onSelect={(selected) => {
            updateKeyInputs({ [browsing]: selected } as Partial<PipelineKeyInputs>);
            setBrowsing(null);
          }}
          onClose={() => setBrowsing(null)}
        />
      )}
    </details>
  );
}

interface KeyPathInputProps {
  label: string;
  browseLabel: string;
  value: string;
  testId: string;
  onChange: (value: string) => void;
  onBrowse: () => void;
}

function KeyPathInput({ label, browseLabel, value, testId, onChange, onBrowse }: KeyPathInputProps) {
  const inputId = useId();
  return (
    <div className="text-xs">
      <label htmlFor={inputId} className="block">{label}</label>
      <div className="flex items-center gap-2">
        <input
          id={inputId}
          type="text"
          spellCheck={false}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          data-testid={testId}
          className={INPUT_CLASS}
        />
        <button type="button" onClick={onBrowse} className={BUTTON_CLASS} data-testid={`${testId}-browse`}>
          {browseLabel}
        </button>
      </div>
    </div>
  );
}
