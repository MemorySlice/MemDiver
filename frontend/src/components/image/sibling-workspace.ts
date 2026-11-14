import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { openViewInWorkspace } from "./open-view-in-workspace";

/**
 * Open every member view of a sibling group as its own dump and lay them out side by side.
 * The client applies no coordinate: each pane reads its own view (invariant W1).
 */
export async function openGroupInWorkspace(viewPaths: string[]): Promise<void> {
  for (const path of viewPaths) await openViewInWorkspace(path);
  const store = useDumpStore.getState();
  const ids = viewPaths.flatMap((p) => store.dumps.filter((d) => d.path === p).map((d) => d.id));
  const live = useDumpStore.getState();
  const first = viewPaths.length > 0
    ? live.dumps.find((d) => d.path === viewPaths[0])
    : undefined;
  if (ids.length < 2 || !first) return;
  live.setSelectedDumps(ids);
  live.setMainView("sideBySide");
  live.setActiveDump(first.id);
}

/**
 * Show a member's own virtual address in its view. A candidate row carries a per-member VA
 * (the slab offsets the backend refuses to jump to are not what this receives).
 */
export async function jumpToMemberVa(viewPath: string, va: number, length: number): Promise<void> {
  await openViewInWorkspace(viewPath);
  useAppStore.getState().setHexFocus({ offset: va, length });
}
