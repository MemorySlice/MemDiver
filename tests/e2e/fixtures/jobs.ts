/** Helpers for specs that submit a background job and read its stored result by task id. */
import type { Page, Response } from "@playwright/test";

/** The task id of a submitted job, from its ticket response. */
export async function ticketOf(response: Response): Promise<string> {
  const body = await response.json() as { task_id?: string };
  if (!body.task_id) throw new Error(`expected a job ticket, got ${JSON.stringify(body).slice(0, 300)}`);
  return body.task_id;
}

/** Whether a response is any job's `GET /api/tasks/<id>/result`. */
export const isTaskResult = (r: Response) => /\/api\/tasks\/[^/]+\/result$/.test(new URL(r.url()).pathname);

/** A finished job's stored result document (`GET /api/tasks/<id>/result`, its `payload`). */
export async function taskResultPayload<T>(page: Page, taskId: string): Promise<T> {
  const res = await page.request.get(`/api/tasks/${encodeURIComponent(taskId)}/result`);
  if (!res.ok()) throw new Error(`GET /api/tasks/${taskId}/result: !${res.status()} ${(await res.text()).slice(0, 400)}`);
  const parsed = JSON.parse(await res.text()) as Record<string, unknown>;
  return (parsed.payload ?? parsed) as T;
}
