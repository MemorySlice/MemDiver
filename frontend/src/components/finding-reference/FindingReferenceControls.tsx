import { useState } from "react";
import { readableFailure } from "@/api/client";
import { Modal } from "@/components/common/Modal";
import { openViewInWorkspace } from "@/components/image/open-view-in-workspace";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { notifyError } from "@/utils/errorNotifier";
import { copyFindingReference, resolveFindingReference, type FindingLocation } from "./reference";

const button = "rounded border border-[var(--md-border)] px-2 py-1 text-xs hover:bg-[var(--md-bg-hover)] disabled:opacity-50";

export function CopyFindingReference({ getLocation }: {
  getLocation: () => FindingLocation | Promise<FindingLocation>;
}) {
  const [pending, setPending] = useState(false);
  return <button type="button" className={button} disabled={pending} onClick={async () => {
    setPending(true);
    try {
      await copyFindingReference(await getLocation());
      notifyError("Finding reference copied.", "finding-reference", { severity: "info" });
    } catch (error) {
      notifyError(readableFailure(error), "finding-reference");
    } finally {
      setPending(false);
    }
  }}>Copy finding reference</button>;
}

export function OpenFindingReference({ onOpen }: { onOpen: () => void }) {
  const [open, setOpen] = useState(false);
  const [reference, setReference] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  return <>
    <button type="button" className={button} onClick={() => setOpen(true)}>Open finding reference</button>
    {open && <Modal title="Open finding reference" onClose={() => { if (!pending) setOpen(false); }}>
      <form className="space-y-3" onSubmit={async (event) => {
        event.preventDefault();
        if (pending) return;
        setPending(true);
        setError("");
        try {
          const { ref, location } = await resolveFindingReference(reference.trim());
          await openViewInWorkspace(ref.path);
          useDumpStore.getState().setMainView("single");
          useDumpStore.getState().setViewMode("single");
          onOpen();
          useAppStore.getState().setHexFocus({
            dumpPath: ref.path, view: ref.view, offset: ref.offset, length: ref.length,
            huntLocation: location, restoreSelection: true, openVerification: ref.verify,
          });
          setOpen(false);
          setReference("");
        } catch (failure) {
          setError(readableFailure(failure));
        } finally {
          setPending(false);
        }
      }}>
        <label className="block text-sm">
          Paste finding reference
          <textarea value={reference} onChange={(event) => setReference(event.target.value)}
            rows={6} maxLength={16_384} className="mt-1 w-full rounded border p-2 font-mono text-xs" />
        </label>
        {error && <p role="alert" className="text-sm md-text-error">{error}</p>}
        <button type="submit" className={button} disabled={pending || !reference.trim()}>Open referenced range</button>
      </form>
    </Modal>}
  </>;
}
