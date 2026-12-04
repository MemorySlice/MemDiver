/**
 * The ONE builder of a pipeline run request from the pipeline form. Both
 * submit paths (the threshold form's Run button and the wizard's "start
 * immediately" hunt) post what this returns, then hand it to the store's
 * ``startRun`` action.
 *
 * Opt-in keys (``image_extraction``, ``emit``, ``nsweep``, ``pcap_path``,
 * ``tls_client_random``) are ABSENT, not null, while unset, so a run
 * configured the way runs were configured before they existed posts a
 * byte-identical body.
 */

import type { HuntExtractionEvidence, PipelineRunRequest } from "@/api/pipeline";
import type { CaptureFolderSession } from "@/api/types";

import {
  heapMethodEmitsPlugin,
  type PipelineKeyInputs,
  reductionMethodBody,
  runOptionsFromForm,
  type PipelineFormValues,
} from "./pipeline-store";

export interface RunRequestOptions {
  /**
   * Memory-image extraction evidence for the run's dumps (see
   * ``imageExtractionEvidence``); absent or empty omits the key.
   */
  imageExtraction?: HuntExtractionEvidence[];
  /** Key material for encrypted ``.msl`` dumps; empty fields are omitted. */
  keyInputs?: PipelineKeyInputs;
}

type RunRequestForm = Pick<
  PipelineFormValues,
  | "sourcePaths" | "oracleId" | "oracleSamples" | "pcapPath" | "tlsClientRandom" | "reduce" | "bruteForce"
  | "nsweep" | "emit" | "escalate" | "expectedKeys" | "scudo" | "windowsHeap" | "goHeap" | "autoMethod"
>;

/** The oracle source: a pcap of the session when one is set, else the armed oracle. */
function oracleSourceBody(form: RunRequestForm): Pick<PipelineRunRequest, "oracle_id" | "pcap_path" | "tls_client_random"> {
  const pcapPath = form.pcapPath?.trim() ?? "";
  if (!pcapPath) return { oracle_id: form.oracleId };
  const clientRandom = form.tlsClientRandom?.trim() ?? "";
  return { pcap_path: pcapPath, ...(clientRandom ? { tls_client_random: clientRandom } : {}) };
}

/**
 * The emit stage's params with the template always explicit: the backend
 * reads an omitted template as ``auto``, so a form that never touched the
 * selector (or was persisted before it existed) sends ``auto`` by name.
 */
function emitBody(form: RunRequestForm): Pick<PipelineRunRequest, "emit"> {
  if (!form.emit) return {};
  const { test_pcaps: testPcaps, ...emit } = form.emit;
  // A heap method's own plugin (Scudo) has one template. Per-dump test captures:
  // only for its pcap run, and only once one is set.
  // An empty field then leaves its dump untested (``null``). Dump 1 is the
  // reference: an empty entry for it means the run's own capture.
  const captures = (testPcaps ?? []).map((path) => path?.trim() || null);
  const heapPlugin = heapMethodEmitsPlugin(form);
  const runCapture = form.pcapPath?.trim() || null;
  const sendCaptures = heapPlugin && runCapture !== null
    && captures.some((path) => path !== null);
  const captureOf = (i: number): string | null => captures[i] ?? (i === 0 ? runCapture : null);
  return {
    emit: {
      ...emit,
      template: heapPlugin ? "auto" : emit.template ?? "auto",
      ...(sendCaptures ? { test_pcaps: form.sourcePaths.map((_path, i) => captureOf(i)) } : {}),
    },
  };
}

/**
 * ``oracle_samples`` (one path or ``null`` per dump) when at least one dump has
 * a sample and the oracle source is the armed oracle (a pcap run has none).
 */
function oracleSamplesBody(form: RunRequestForm): Pick<PipelineRunRequest, "oracle_samples"> {
  if (form.pcapPath?.trim()) return {};
  const samples = (form.oracleSamples ?? []).map((path) => path?.trim() || null);
  return samples.some((path) => path !== null) ? { oracle_samples: samples } : {};
}

/**
 * ``key_file`` / ``passphrase`` / ``kem_key_file``, each only when set. Paths
 * are trimmed; the passphrase is sent verbatim (whitespace may be part of it).
 * Shared with the method suggestion, which probes with the same key material.
 */
export function keyMaterialBody(keyInputs: PipelineKeyInputs | undefined): Pick<PipelineRunRequest, "key_file" | "passphrase" | "kem_key_file"> {
  const keyFile = keyInputs?.keyFile.trim() ?? "";
  const kemKeyFile = keyInputs?.kemKeyFile.trim() ?? "";
  const passphrase = keyInputs?.passphrase ?? "";
  return {
    ...(keyFile ? { key_file: keyFile } : {}),
    ...(passphrase ? { passphrase } : {}),
    ...(kemKeyFile ? { kem_key_file: kemKeyFile } : {}),
  };
}

/** The run request the form describes. Pure: everything outside the form comes in through ``options``. */
export function runRequestFromForm(form: RunRequestForm, options: RunRequestOptions = {}): PipelineRunRequest {
  const { imageExtraction, keyInputs } = options;
  return {
    ...(imageExtraction?.length ? { image_extraction: imageExtraction } : {}),
    source_paths: form.sourcePaths,
    // Exactly one reduction method: the server refuses thresholds that a
    // heap method could only ignore.
    ...reductionMethodBody(form),
    brute_force: form.bruteForce,
    ...emitBody(form),
    // Escalation is ON server-side by default: an unchecked box is sent as an
    // explicit ``false``; ``expected_keys`` only when set.
    ...runOptionsFromForm(form),
    // nsweep runs on either oracle source; the worker picks up the same
    // pcap_path / tls_client_random the brute-force stage uses.
    ...(form.nsweep ? { nsweep: form.nsweep } : {}),
    ...oracleSourceBody(form),
    ...oracleSamplesBody(form),
    ...keyMaterialBody(keyInputs),
  };
}

/**
 * The ``image_extraction`` evidence of a run over dumps extracted from a
 * memory-image folder: one entry per dump (its image and pid) followed by one
 * ``excluded`` entry per image that contributed none. Empty unless EVERY dump
 * traces back to a selected image of a finished extraction.
 */
export function imageExtractionEvidence(
  sourcePaths: string[],
  folder: CaptureFolderSession | null | undefined,
): HuntExtractionEvidence[] {
  if (folder?.kind !== "memory-images" || folder.extraction_pending) return [];
  const evidence: HuntExtractionEvidence[] = sourcePaths.flatMap((artifact) => {
    const capture = folder.captures.find((entry) => entry.extraction_path === artifact && entry.selected && !entry.excluded);
    return capture?.pid ? [{ artifact, image: capture.path, pid: capture.pid,
      captured_bytes: capture.captured_bytes, reused: capture.reused }] : [];
  });
  if (!evidence.length || evidence.length !== sourcePaths.length) return [];
  const includedImages = new Set(evidence.map(({ image }) => image));
  const omitted = folder.captures.filter((capture) => !includedImages.has(capture.path))
    .map((capture) => ({ image: capture.path, pid: capture.pid, excluded: true,
      failed: capture.check === "failed", contribution_issue: capture.contribution_issue }));
  return [...evidence, ...omitted];
}
