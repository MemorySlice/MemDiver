import { useState, type FormEvent } from "react";

import { postJson } from "@/api/client";

interface CaptureInventory {
  protocols: string[];
  adapters: {
    protocol: string;
    key_types: string[];
    prerequisites: string[];
    versions: string[];
  }[];
  sessions: {
    protocol: string;
    stream: string;
    protected_frames: number[];
    protected_frame_count: number;
    missing_prerequisites: string[];
    unsupported_key_types: string[];
    session_identifiers: Record<string, string[]>;
  }[];
  sessions_truncated: boolean;
  reason?: string;
}

const statuses = {
  key_verified: "Key verified",
  decryption_observed: "Decryption observed",
  no_match: "No match",
  verification_unavailable: "Verification unavailable",
};

interface CaptureResult {
  status: keyof typeof statuses;
  frame: number | null;
  evidence: string | null;
  reason: string | null;
}

export function PcapProtocolVerifier({
  pcapPath,
  tlsClientRandom,
}: {
  pcapPath: string;
  tlsClientRandom: string | null;
}) {
  const [inventory, setInventory] = useState<CaptureInventory>();
  const [protocol, setProtocol] = useState("tls");
  const [decodeAs, setDecodeAs] = useState("");
  const [frames, setFrames] = useState("");
  const [metadataText, setMetadataText] = useState("");
  const [result, setResult] = useState<CaptureResult>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const adapter = inventory?.adapters.find((item) => item.protocol === protocol);
  const capture = { pcap_path: pcapPath, protocol, decode_as: decodeAs.trim() };

  async function inspect() {
    setBusy(true);
    setError("");
    setResult(undefined);
    try {
      setInventory(await postJson<CaptureInventory>("/api/pcaps/inspect-protocols", {
        ...capture,
        protocol: capture.decode_as ? protocol : "",
      }));
    } catch {
      setError("Capture inspection failed.");
    } finally {
      setBusy(false);
    }
  }

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const selectedFrames = frames.trim() ? frames.trim().split(/[\s,]+/).map(Number) : [];
    setError("");
    setResult(undefined);
    if (selectedFrames.length > 256 || selectedFrames.some((frame) => !Number.isInteger(frame) || frame < 1 || frame > 2 ** 32 - 1)) {
      setError("Enter up to 256 positive frame numbers.");
      return;
    }
    let metadata: unknown;
    try {
      metadata = JSON.parse(String(form.get("metadata") || "{}"));
      if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) {
        throw new Error("Expected object");
      }
    } catch {
      setError("Enter session metadata as a JSON object.");
      return;
    }
    setBusy(true);
    try {
      setResult(await postJson<CaptureResult>("/api/pcaps/verify", {
        ...capture,
        key_type: String(form.get("key_type") || ""),
        candidate_hex: String(form.get("candidate_hex") || ""),
        resource_type: String(form.get("resource_type") || "").trim(),
        frames: selectedFrames,
        metadata: protocol === "tls" && tlsClientRandom ? { client_random: tlsClientRandom } : metadata,
      }));
    } catch {
      setError("Capture verification failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <details className="space-y-2 text-xs">
      <summary className="cursor-pointer md-text-accent">Inspect protocols and verify a candidate</summary>
      <fieldset disabled={busy} className="space-y-2">
        <label className="block">
          Protocol{" "}
          <select value={protocol} onChange={(event) => {
            setProtocol(event.target.value);
            setFrames("");
            setMetadataText("");
            setDecodeAs("");
            setResult(undefined);
          }}>
            <option value="tls">TLS</option>
            {(inventory?.adapters ?? []).filter((item) => item.protocol !== "tls").map((item) => (
              <option key={item.protocol} value={item.protocol}>{item.protocol}</option>
            ))}
            <option value="custom">Custom resource</option>
          </select>
        </label>
        {adapter && protocol !== "tls" && (
          <label className="block">
            Decode As{" "}
            <input value={decodeAs} onChange={(event) => setDecodeAs(event.target.value)} placeholder="udp.port==4433" />
          </label>
        )}
        <button type="button" onClick={() => void inspect()} className="md-text-accent">Inspect capture</button>
        {inventory?.reason && <div role="status">{inventory.reason}</div>}
        {!!inventory?.protocols.length && <div>Detected protocols · {inventory.protocols.join(", ")}</div>}
        {adapter && <div>Prerequisites · {adapter.prerequisites.join(", ")}</div>}
        {inventory?.sessions_truncated && <div>Showing the first 256 streams per protocol.</div>}
        {protocol !== "tls" && inventory?.sessions.filter((session) => session.protocol === protocol).map((session) => (
          <div key={session.stream}>
            <button
              type="button"
              className="md-text-accent"
              disabled={!session.protected_frames.length}
              onClick={() => {
                setFrames(session.protected_frames.join(", "));
                const fields = Object.fromEntries(
                  Object.entries(session.session_identifiers)
                    .filter(([, values]) => values.length === 1)
                    .map(([name, values]) => [name, values[0]]),
                );
                setMetadataText(Object.keys(fields).length ? JSON.stringify(fields, null, 2) : "");
              }}
            >
              {session.stream} · {session.protected_frame_count} protected frames
            </button>
            {Object.entries(session.session_identifiers).filter(([, values]) => values.length > 1).map(([name, values]) => (
              <div key={name} className="break-all">{name} · {values.join(", ")}</div>
            ))}
            {session.missing_prerequisites.length > 0 && (
              <div>Missing · {session.missing_prerequisites.join(", ")}</div>
            )}
            {session.unsupported_key_types.length > 0 && (
              <div>Unavailable in installed TShark · {session.unsupported_key_types.join(", ")}</div>
            )}
          </div>
        ))}
        <form key={protocol} onSubmit={(event) => void verify(event)} className="space-y-2">
          {adapter && (
            <label className="block">
              Candidate key type{" "}
              <select name="key_type">
                {adapter.key_types.map((type) => <option key={type} value={type}>{type}</option>)}
              </select>
            </label>
          )}
          {protocol === "custom" && <label className="block">Installed resource type <input name="resource_type" required /></label>}
          <label className="block">Candidate key in hex <input name="candidate_hex" type="password" maxLength={32768} autoComplete="off" required /></label>
          {protocol !== "tls" && (
            <>
              <label className="block">Frame numbers <input value={frames} onChange={(event) => setFrames(event.target.value)} /></label>
              <label className="block">Session metadata <textarea name="metadata" value={metadataText} onChange={(event) => setMetadataText(event.target.value)} placeholder="{}" autoComplete="off" /></label>
            </>
          )}
          <button type="submit" className="md-text-accent">Verify candidate</button>
        </form>
      </fieldset>
      {error && <div role="alert">{error}</div>}
      {result && (
        <div role="status">
          {statuses[result.status]}
          {result.frame !== null && ` · Frame ${result.frame}`}
          {result.evidence && ` · ${result.evidence.replaceAll("_", " ")}`}
          {result.reason && ` · ${result.reason}`}
        </div>
      )}
    </details>
  );
}
