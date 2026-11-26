import { useCallback, useState } from "react";
import { listSessions, loadSession, recordSessionOpened } from "@/api/client";
import type { SessionInfo } from "@/api/types";
import { useAppStore } from "@/stores/app-store";
import { useAnalysisStore } from "@/stores/analysis-store";
import { applyHitsToStores } from "@/utils/apply-hits";
import { buildSessionSnapshot } from "@/utils/buildSessionSnapshot";
import { beginPristineRestore, markSessionSaved } from "@/utils/session-persistence";
import { isRecoverySession } from "@/utils/session-names";

interface LoadOptions {
  onError?: (msg: string) => void;
  onSuccess?: (name: string) => void;
  relocation?: { from: string; to: string };
}

/**
 * Shared session loading logic used by SessionLanding and SessionManager.
 *
 * Exposes the session listing (with loading state + refresh) and a single
 * canonical load-and-restore path. Both consumers funnel through
 * applyHitsToStores so hit application (results panel + hex highlights +
 * candidate-key flag) stays consistent across the app. Components supply
 * their own success/error UI via the opts callbacks.
 */
export function useSessionLoader() {
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  // Initialized true to match the immediate fetch consumers fire on mount,
  // so the "No saved sessions" empty state does not flash for one frame
  // before that fetch resolves. refresh()'s finally always flips it false.
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const data = await listSessions();
      setSessions(data.sessions);
    } catch (e) {
      throw e instanceof Error ? e : new Error("Failed to load sessions");
    } finally {
      setLoading(false);
    }
  }, []);

  const loadAndRestore = useCallback(
    async (name: string, opts?: LoadOptions) => {
      // Opened BEFORE the first await, and that is the whole point. The restore
      // flips `appView` to "workspace" on its first line, so the workspace is on
      // screen and clickable long before this function reaches `markSessionSaved`
      // below. Without a window that is already open by then, everything in that
      // gap reads as unsaved work -- see `beginPristineRestore`.
      //
      // The recovery copy is the deliberate exception: it is a safety net the
      // user never asked for, so it stays dirty to nudge a real save.
      const restore = isRecoverySession(name) || opts?.relocation ? null : beginPristineRestore();
      try {
        const snap = await loadSession(name);
        if (opts?.relocation) {
          const { from, to } = opts.relocation;
          const replace = (path: string) => path === from ? to : path.startsWith(`${from}/`) ? to + path.slice(from.length) : path;
          snap.input_path = replace(snap.input_path);
          snap.dataset_root = replace(snap.dataset_root);
          if (snap.capture_folder) {
            const folder = snap.capture_folder;
            folder.path = replace(folder.path);
            if (folder.profile_path) folder.profile_path = replace(folder.profile_path);
            for (const capture of folder.captures) {
              capture.path = replace(capture.path);
              if (capture.view_path) capture.view_path = replace(capture.view_path);
              if (capture.extraction_path) capture.extraction_path = replace(capture.extraction_path);
            }
          }
          snap.dumps = snap.dumps?.map((dump) => ({ ...dump, path: replace(dump.path) }));
          if (snap.active_dump_path) snap.active_dump_path = replace(snap.active_dump_path);
          if (snap.origin_dump_path) snap.origin_dump_path = replace(snap.origin_dump_path);
          if (snap.solo_dump_path) snap.solo_dump_path = replace(snap.solo_dump_path);
          snap.selected_dump_paths = snap.selected_dump_paths?.map(replace);
          snap.collapsed_dump_paths = snap.collapsed_dump_paths?.map(replace);
          snap.excluded_dump_paths = snap.excluded_dump_paths?.map(replace);
          if (snap.dump_weights) snap.dump_weights = Object.fromEntries(
            Object.entries(snap.dump_weights).map(([path, weight]) => [replace(path), weight]),
          );
        }
        await useAppStore.getState().restoreSession(snap);
        if (snap.analysis_result) {
          const setResult = useAnalysisStore.getState().setResult;
          setResult(
            snap.analysis_result as unknown as Parameters<typeof setResult>[0],
          );
          applyHitsToStores(
            snap.analysis_result as unknown as Parameters<typeof applyHitsToStores>[0],
          );
        }
        // A session that was just loaded is, by definition, saved, so the
        // unsaved-work guard must not prompt about it. Marking it here -- after
        // the restore has fully settled -- is what covers BOTH entry points,
        // since SessionLanding and SessionManager both come through this hook.
        //
        // It digests what `buildSessionSnapshot` WOULD write rather than the
        // snapshot the server just sent. Those are not the same object: the
        // stored file carries server-stamped fields the UI never produces, so
        // comparing against it would leave every restored session permanently
        // "dirty" and prompt on the very first click.
        //
        // The recovery copy is the deliberate exception: it is a safety net the
        // user never asked for, so it stays unsaved to nudge a real save under
        // a name they chose.
        if (restore) {
          markSessionSaved(buildSessionSnapshot(""));
          // The restore's own chain is done. The window stays open until the
          // analyst touches the page, because effects downstream of the restore
          // are still landing; see `beginPristineRestore`.
          restore?.settle();
        }
        if (!isRecoverySession(name)) void recordSessionOpened(name).catch(() => {});
        opts?.onSuccess?.(name);
      } catch (e) {
        // Never bless a half-applied restore as "saved": whatever did land is
        // not what the file says, and the analyst should be warned before it is
        // thrown away.
        restore?.abandon();
        opts?.onError?.(e instanceof Error ? e.message : "Failed to load session");
      }
    },
    [],
  );

  return { sessions, loading, refresh, loadAndRestore };
}
