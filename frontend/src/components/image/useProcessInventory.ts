import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";

import { readableFailure } from "@/api/client";
import { listImageProcesses, type ProcessList } from "@/api/image";
import type { Vol3ExecViewResult } from "@/api/vol3";
import { useVol3ExecView } from "@/components/vol3/useVol3ExecView";
import { useImageViewFacts, viewFactsOf } from "@/hooks/useImageViewFacts";
import { useSettingsStore } from "@/stores/settings-store";
import { failureCode } from "./failure-details";
import { processPluginFor, processesOfPslist } from "./image-only";

interface InventoryState {
  status: "idle" | "running" | "done" | "error";
  inventory: ProcessList | null;
  execResult: Vol3ExecViewResult | null;
  error: string | null;
  errorCode: string | null;
}

interface InventoryController extends InventoryState {
  viewPath: string;
  osFamily: string | null | undefined;
  plugin: string;
  canLoad: boolean;
  load: () => void;
  visit: () => void;
  progress: { message: string | null; fraction: number | null } | null;
  continueInBackground: () => void;
}

interface InventoryOptions {
  viewPath: string;
  imageOnly?: boolean;
  nativeEligible?: boolean;
}

const IDLE: InventoryState = { status: "idle", inventory: null, execResult: null, error: null, errorCode: null };
export const ProcessInventoryContext = createContext<InventoryController | null>(null);

function stockInventory(result: Vol3ExecViewResult, viewPath: string, captureId: string): ProcessList {
  return {
    view_path: viewPath, capture_id: captureId, row_source: "pslist",
    count: result.row_count, truncated: result.truncated,
    processes: processesOfPslist(result.rows, captureId || null).map(({ pid, ppid, name, location }) => ({
      pid, ppid, comm: name, uid: null, has_mm: null,
      task_offset: location?.value ?? null, location: location ?? null,
    })),
  };
}

/** Owns the default inventory while the workspace switches between its three process surfaces. */
export function useProcessInventoryController({
  viewPath, imageOnly = false, nativeEligible = false,
}: InventoryOptions): InventoryController {
  const facts = useImageViewFacts(viewPath);
  const view = viewFactsOf(facts);
  const osFamily = facts.status === "ready" || facts.status === "error" ? view?.os_family ?? null : undefined;
  const plugin = imageOnly ? processPluginFor(osFamily) : "linux.pslist.PsList";
  const captureId = view?.capture_id ?? "";
  const [identities, setIdentities] = useState<Record<string, { signature: string; version: number }>>({});
  const identity = identities[viewPath];
  // The primed native profile can start a request before the preview. Keep that
  // first request, but invalidate cached rows when a descriptor has been replaced.
  const signature = view ? JSON.stringify([captureId, view.profile, view.paging]) : null;
  const replacement = Boolean(signature && identity && signature !== identity.signature);
  const version = (identity?.version ?? 0) + Number(replacement);
  if (signature && signature !== identity?.signature) {
    setIdentities({ ...identities, [viewPath]: { signature, version } });
  }
  const key = JSON.stringify([viewPath, plugin, version]);
  const canLoad = Boolean(viewPath && (imageOnly ? plugin : nativeEligible));
  const automatic = useSettingsStore((s) => s.analysis.autoListImageProcesses);
  const [entries, setEntries] = useState<Record<string, InventoryState>>({});
  const [visited, setVisited] = useState<Record<string, boolean>>({});
  const [foregroundKey, setForegroundKey] = useState<string | null>(null);
  const runningKeys = useRef(new Set<string>());
  const execOwner = useRef<{ key: string; viewPath: string; captureId: string } | null>(null);
  const { state: execState, run, reset, errorCode } = useVol3ExecView();
  const current = entries[key] ?? IDLE;
  const visit = useCallback(() => {
    if (viewPath) setVisited((previous) => previous[key] ? previous : { ...previous, [key]: true });
  }, [key, viewPath]);
  const continueInBackground = useCallback(() => setForegroundKey(null), []);

  const finish = useCallback((requestKey: string, next: InventoryState) => {
    runningKeys.current.delete(requestKey);
    setEntries((previous) => ({ ...previous, [requestKey]: next }));
  }, []);

  useEffect(() => {
    const owner = execOwner.current;
    if (!owner || (execState.status !== "done" && execState.status !== "error")) return;
    execOwner.current = null;
    const result = execState.result;
    finish(owner.key, {
      status: execState.status, execResult: result, error: execState.error, errorCode,
      inventory: result?.ok ? stockInventory(result, owner.viewPath, owner.captureId) : null,
    });
  }, [errorCode, execState, finish]);

  useEffect(() => reset, [reset]);

  const load = useCallback(() => {
    if (!canLoad || runningKeys.current.has(key)) return;
    runningKeys.current.add(key);
    setForegroundKey(key);
    setEntries((previous) => ({ ...previous, [key]: { ...IDLE, status: "running" } }));
    if (imageOnly) {
      if (execOwner.current) {
        finish(execOwner.current.key, IDLE);
        reset();
      }
      execOwner.current = { key, viewPath, captureId };
      void run({
        plugin, view_path: viewPath, async: true, timeout_s: 900,
        ...(osFamily === "windows" ? { args: ["--physical"] } : {}),
      });
      return;
    }
    void listImageProcesses(viewPath).then((list) => {
      finish(key, { ...IDLE, status: "done", inventory: { ...list, view_path: viewPath, row_source: "pslist" } });
    }).catch((err) => {
      finish(key, { ...IDLE, status: "error", error: readableFailure(err), errorCode: failureCode(err) });
    });
  }, [canLoad, key, imageOnly, viewPath, captureId, plugin, osFamily, finish, reset, run]);

  useEffect(() => {
    if (!automatic || !visited[key] || !canLoad || current.status !== "idle") return;
    let active = true;
    queueMicrotask(() => { if (active) load(); });
    return () => { active = false; };
  }, [automatic, canLoad, current.status, key, load, visited]);

  const progress = current.status === "running" && foregroundKey === key ? {
    message: imageOnly ? execState.msg : null,
    fraction: imageOnly ? execState.pct : null,
  } : null;
  return { ...current, viewPath, osFamily, plugin, canLoad, load, visit, progress, continueInBackground };
}

export function useProcessInventory(viewPath: string, fallback: Omit<InventoryOptions, "viewPath"> = {}) {
  const shared = useContext(ProcessInventoryContext);
  // Standalone panels use the same controller. The workspace provides the shared instance.
  const local = useProcessInventoryController({ ...fallback, viewPath: shared ? "" : viewPath });
  return shared?.viewPath === viewPath ? shared : local;
}
