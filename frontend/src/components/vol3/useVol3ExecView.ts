import { useCallback, useState } from "react";

import {
  cancelVol3Job, execVol3OnView, getVol3ExecViewJobPayload, isJobTicket, vol3ErrorOf,
  type Vol3ExecViewRequest, type Vol3ExecViewResult, type Vol3JobTicket,
} from "@/api/vol3";
import { useJobRun } from "@/hooks/useJobRun";

/**
 * One plugin run on a view under stock `vol` (`POST /api/vol3/exec-view`): the inline
 * answer of a short run, or a job followed over the task WebSocket. `errorCode` is the
 * backend code of a refused request (for the localized hint); `state.error` is its message.
 */
export function useVol3ExecView() {
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const submit = useCallback(async (req: Vol3ExecViewRequest) => {
    setErrorCode(null);
    try {
      return await execVol3OnView(req);
    } catch (err) {
      setErrorCode(vol3ErrorOf(err).code);
      throw err;
    }
  }, []);
  const { state, run, cancel, reset } = useJobRun<Vol3ExecViewRequest, Vol3ExecViewResult, Vol3JobTicket>({
    submit,
    isTicket: isJobTicket,
    getPayload: getVol3ExecViewJobPayload,
    cancelJob: cancelVol3Job,
    noPayloadKey: "vol3:run.noPayload",
    eventFallback: true,
    cancelMode: "awaitTerminal",
  });
  return { state, run, cancel, reset, errorCode };
}
