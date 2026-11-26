import { useTranslation } from "react-i18next";

import { SegmentedControl } from "@/components/common/SegmentedControl";
import { useConsensusRun } from "@/stores/consensus-store";
import { useMultiHexStore } from "@/stores/multi-hex-store";

/**
 * Choose the alignment for a new consensus build.
 *
 * Use the normalization flag shared with the dump list. The active
 * segment reflects the completed window's alignment, so the displayed
 * method stays accurate while a rebuild runs.
 */

/**
 * The two builds, and the `normalize` flag each one is.
 *
 * Module-private, unlike `OVERLAY_RENDER_MODES` which lives in its store: this
 * list is not persisted state and nothing else needs it, and exporting a
 * non-component from a component file costs the file its fast refresh.
 */
const ALIGN_OPTIONS = [
  { id: "delta-fit", normalize: true },
  { id: "raw-offsets", normalize: false },
] as const;

type AlignOptionId = (typeof ALIGN_OPTIONS)[number]["id"];

const LABEL_KEY: Record<AlignOptionId, string> = {
  "delta-fit": "alignSwitch.deltaFit",
  "raw-offsets": "alignSwitch.rawOffsets",
};

const TITLE_KEY: Record<AlignOptionId, string> = {
  "delta-fit": "alignSwitch.deltaFitTitle",
  "raw-offsets": "alignSwitch.rawOffsetsTitle",
};

/** The visible label, referenced by the group rather than duplicated into it. */
const LABEL_ID = "hex-overlay-align-switch-label";

export interface OverlayAlignSwitchProps {
  /**
   * The dumps a flip rebuilds over — the LIVE selection, so the new build
   * covers the dumps on screen and `consensus-store.builtFrom` keeps matching.
   */
  paths: string[];
}

export function OverlayAlignSwitch({ paths }: OverlayAlignSwitchProps) {
  const { t } = useTranslation("hex");

  const alignment = useMultiHexStore((s) => s.alignment);
  // ONE in-flight flag for the whole app: the chip, the banner and this switch
  // all render at once, and a `useState` each meant clicking one left the other
  // two live. See `useConsensusRun`.
  const { running, run } = useConsensusRun();

  const method = alignment?.method ?? null;
  /**
   * Which option the LIVE window is. `null` = no aligned window yet, which
   * selects neither segment; `module_offset` and `virtual_address` are both
   * normalized builds and both read as delta-fit, because the distinction
   * between them is the alignment KEY, not whether ASLR was normalized — and
   * `HexAlignmentChip` already states which of the two it was, in words.
   */
  const liveNormalized = method === null ? null : method !== "file_offset";
  const liveOption =
    liveNormalized === null
      ? null
      : (ALIGN_OPTIONS.find((o) => o.normalize === liveNormalized)?.id ?? null);

  /**
   * Rebuild in the other coordinate.
   *
   * Goes through `runConsensus` and nothing else: a rebuild mints a NEW
   * `consensus_id`, and `consensus-store` re-derives `builtFrom` /
   * `builtNormalized` from the response in the same `set()`. Poking
   * `consensusId` directly would leave those two describing the previous build,
   * which is the state `consensusCoversSelection` exists to fence off.
   *
   * Two guards, both load-bearing: `useConsensusRun`'s shared in-flight flag
   * stops a double-click from issuing a second build over the first, and the
   * already-live check here stops a click on the selected segment from re-running
   * a build that would come back identical. The `aslrNormalize` nudge — this
   * control shares that intent with the dump-list checkbox and with
   * `HexAlignmentChip`'s re-run — now also lives in `useConsensusRun`.
   */
  const rebuild = (normalize: boolean) => {
    if (liveNormalized === normalize) return;
    run(paths, normalize);
  };

  return (
    <div className="flex flex-wrap items-center gap-2">
      <span id={LABEL_ID} className="md-text-muted">
        {t("alignSwitch.label")}
      </span>

      <SegmentedControl
        aria-labelledby={LABEL_ID}
        testId="hex-overlay-align-switch"
        data={{ "data-method": method ?? "pending" }}
        selected={liveOption}
        onSelect={(id) => {
          const option = ALIGN_OPTIONS.find((o) => o.id === id);
          if (option) rebuild(option.normalize);
        }}
        options={ALIGN_OPTIONS.map((option) => ({
          id: option.id,
          label: t(LABEL_KEY[option.id]),
          title: t(TITLE_KEY[option.id]),
          testId: `hex-overlay-align-${option.id}`,
          disabled: running,
        }))}
      />

      {running && (
        <span role="status" data-testid="hex-overlay-align-running" className="md-text-muted">
          {t("alignSwitch.running")}
        </span>
      )}

      {/*
        The caution rides the LIVE method, not the click: it describes the grid
        that is actually on screen, so it survives a reload and it does not
        appear for the second between the click and the new window arriving.
      */}
      {method === "file_offset" && (
        <p
          data-testid="hex-overlay-align-raw-caution"
          className="basis-full md-text-muted"
        >
          {t("alignSwitch.rawCaution")}
        </p>
      )}
    </div>
  );
}
