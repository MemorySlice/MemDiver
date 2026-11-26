/**
 * Task progress WebSocket client.
 *
 * Events are JSON objects with an increasing sequence number per task.
 * Before opening a socket, the client asks the HTTP events route for
 * available events after its last sequence number. It passes that updated
 * number as `since` to the socket so replay can continue from there.
 *
 * By default the client reconnects with a capped delay after an
 * unexpected close. A terminal `done` or `error` event stops reconnects.
 * HTTP backfill is best effort and uses the server's retained history.
 */

export type {
  TaskProgressEventType,
  ProgressArtifact,
  TaskProgressEvent,
  ProgressStageExtra,
  HitConfirmedBy,
  BruteForceHitPayload,
  BruteForceStageEndExtra,
  ConsensusStageEndExtra,
  EmitPluginStageEndExtra,
  NSweepPointExtra,
  OracleHitExtra,
  StageStartEvent,
  ProgressEvent,
  BruteForceStageEndEvent,
  ConsensusStageEndEvent,
  EmitPluginStageEndEvent,
  GenericStageEndEvent,
  StageEndEvent,
  FunnelEvent,
  NSweepPointEvent,
  OracleTickEvent,
  OracleHitEvent,
  ArtifactEvent,
  DoneEvent,
  ErrorEvent,
} from "./progress-events";
export {
  isTaskProgressEvent,
  isBruteForceStageEnd,
  isConsensusStageEnd,
  isEmitPluginStageEnd,
} from "./progress-events";

import type { TaskProgressEvent, TaskProgressEventType } from "./progress-events";
import { isTaskProgressEvent } from "./progress-events";

export type ProgressHandler = (msg: TaskProgressEvent) => void;

const TERMINAL_TYPES: ReadonlySet<TaskProgressEventType> = new Set([
  "done",
  "error",
]);

const RECONNECT_DELAYS_MS = [500, 1000, 2000, 4000, 8000, 15000] as const;

export interface TaskWebSocketOptions {
  /** Seq the caller has already processed; replay starts after this. */
  since?: number;
  /** Auto-reconnect until a terminal event arrives. Default: true. */
  autoReconnect?: boolean;
  /** Optional override for testing. Default: derived from location. */
  baseUrl?: string;
}

/**
 * Reconnecting WebSocket client for `/ws/tasks/{taskId}`.
 * Use a new client for each task so its replay cursor starts in that task.
 *
 * Usage:
 *
 *     const ws = new TaskWebSocket();
 *     const unsubscribe = ws.onProgress((ev) => { ... });
 *     ws.connect(taskId, { since: lastSeq });
 *     // later
 *     unsubscribe();
 *     ws.close();
 */
export class TaskWebSocket {
  private ws: WebSocket | null = null;
  private handlers: Set<ProgressHandler> = new Set();
  private taskId: string | null = null;
  private lastSeq = 0;
  private autoReconnect = true;
  private reconnectAttempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private closedByCaller = false;
  private terminated = false;
  private baseUrl: string | null = null;

  connect(taskId: string, options: TaskWebSocketOptions = {}): void {
    this.taskId = taskId;
    this.lastSeq = Math.max(this.lastSeq, options.since ?? 0);
    this.autoReconnect = options.autoReconnect !== false;
    this.baseUrl = options.baseUrl ?? null;
    this.closedByCaller = false;
    this.terminated = false;
    this.reconnectAttempt = 0;
    void this.openSocket();
  }

  onProgress(handler: ProgressHandler): () => void {
    this.handlers.add(handler);
    return () => {
      this.handlers.delete(handler);
    };
  }

  close(): void {
    this.closedByCaller = true;
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.ws?.close();
    this.ws = null;
    this.handlers.clear();
    this.taskId = null;
  }

  /** Most recent seq this client has observed (0 if nothing yet). */
  getLastSeq(): number {
    return this.lastSeq;
  }

  // ---- internals --------------------------------------------------------

  private buildWsUrl(taskId: string): string {
    if (this.baseUrl) {
      const sep = this.baseUrl.includes("?") ? "&" : "?";
      return `${this.baseUrl}${sep}since=${this.lastSeq}`;
    }
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    return `${proto}//${location.host}/ws/tasks/${taskId}?since=${this.lastSeq}`;
  }

  private buildBackfillUrl(taskId: string): string {
    return `/api/tasks/${encodeURIComponent(taskId)}/events?since=${this.lastSeq}`;
  }

  private async openSocket(): Promise<void> {
    if (this.taskId === null || this.closedByCaller || this.terminated) return;

    // Before opening the live socket, ask the HTTP backfill endpoint
    // for any events the ring buffer may still have that sit beyond
    // whatever the socket will replay. On first connect this is a
    // no-op (since=0 returns the same events). On reconnect it
    // catches races where new events arrived while we were offline.
    try {
      const resp = await fetch(this.buildBackfillUrl(this.taskId));
      if (resp.ok) {
        const data: unknown = await resp.json();
        const rawEvents =
          data !== null &&
          typeof data === "object" &&
          Array.isArray((data as Record<string, unknown>).events)
            ? ((data as Record<string, unknown>).events as unknown[])
            : [];
        for (const ev of rawEvents) {
          if (!isTaskProgressEvent(ev)) {
            console.warn("[TaskWebSocket] dropping malformed backfill event", ev);
            continue;
          }
          this.handleEvent(ev);
          if (this.terminated) return;
        }
      }
    } catch {
      // HTTP backfill is best-effort; the WS replay covers the common case.
    }

    if (this.taskId === null || this.closedByCaller || this.terminated) return;
    const url = this.buildWsUrl(this.taskId);
    let ws: WebSocket;
    try {
      ws = new WebSocket(url);
    } catch {
      this.scheduleReconnect();
      return;
    }
    this.ws = ws;
    ws.onmessage = (evt) => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(evt.data);
      } catch {
        this.dispatch({
          task_id: this.taskId ?? "",
          type: "error",
          seq: this.lastSeq,
          ts: Date.now() / 1000,
          error: "Invalid message from server",
        });
        return;
      }
      // Runtime validation boundary: a value that merely parses as JSON
      // is not necessarily a well-shaped TaskProgressEvent (a buggy
      // backend build, a proxy error page, etc). Drop anything that
      // doesn't pass the guard rather than let a malformed value crash
      // a handler downstream -- never tear down the socket over it.
      if (!isTaskProgressEvent(parsed)) {
        console.warn("[TaskWebSocket] dropping malformed progress event", parsed);
        return;
      }
      this.handleEvent(parsed);
    };
    ws.onerror = () => {
      // Don't emit here — onclose will follow and handle reconnect.
    };
    ws.onclose = () => {
      this.ws = null;
      if (this.terminated || this.closedByCaller) return;
      this.scheduleReconnect();
    };
  }

  private handleEvent(event: TaskProgressEvent): void {
    if (typeof event.seq === "number" && event.seq > this.lastSeq) {
      this.lastSeq = event.seq;
    }
    this.reconnectAttempt = 0;
    this.dispatch(event);
    if (TERMINAL_TYPES.has(event.type)) {
      this.terminated = true;
      if (this.reconnectTimer !== null) {
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      this.ws?.close();
    }
  }

  private dispatch(event: TaskProgressEvent): void {
    for (const h of this.handlers) {
      h(event);
    }
  }

  private scheduleReconnect(): void {
    if (!this.autoReconnect || this.closedByCaller || this.terminated) return;
    const delay =
      RECONNECT_DELAYS_MS[
        Math.min(this.reconnectAttempt, RECONNECT_DELAYS_MS.length - 1)
      ];
    this.reconnectAttempt += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      void this.openSocket();
    }, delay);
  }
}
