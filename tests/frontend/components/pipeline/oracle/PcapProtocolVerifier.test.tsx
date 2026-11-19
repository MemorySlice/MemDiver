import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";

import { postJson } from "@/api/client";
import { PcapProtocolVerifier } from "@/components/pipeline/oracle/PcapProtocolVerifier";

vi.mock("@/api/client", () => ({ postJson: vi.fn() }));

it("selects a protocol and submits its session metadata with the candidate", async () => {
  const clientRandom = "a".repeat(64);
  vi.mocked(postJson).mockResolvedValueOnce({
    protocols: ["dtls", "quic"],
    sessions_truncated: false,
    adapters: [{
      protocol: "dtls",
      key_types: ["CLIENT_RANDOM"],
      prerequisites: ["client_random"],
      versions: ["1.2"],
    }],
    sessions: [{
      protocol: "dtls",
      stream: "udp:0",
      protected_frames: [6, 8],
      protected_frame_count: 2,
      missing_prerequisites: [],
      unsupported_key_types: [],
      session_identifiers: { client_random: [clientRandom] },
    }],
  }).mockResolvedValueOnce({
    status: "decryption_observed",
    frame: 6,
    evidence: "protected_dtls_record",
    reason: null,
  });

  render(<PcapProtocolVerifier pcapPath="/capture.pcap" tlsClientRandom={null} />);
  fireEvent.click(screen.getByText("Inspect protocols and verify a candidate"));
  fireEvent.click(screen.getByRole("button", { name: "Inspect capture" }));
  await screen.findByText("Detected protocols · dtls, quic");
  fireEvent.change(screen.getByLabelText("Protocol"), { target: { value: "dtls" } });
  fireEvent.click(screen.getByRole("button", { name: "udp:0 · 2 protected frames" }));
  fireEvent.change(screen.getByLabelText("Candidate key in hex"), { target: { value: "0199" } });
  fireEvent.click(screen.getByRole("button", { name: "Verify candidate" }));

  expect(await screen.findByRole("status")).toHaveTextContent("Decryption observed · Frame 6");
  expect(postJson).toHaveBeenLastCalledWith("/api/pcaps/verify", {
    candidate_hex: "0199",
    decode_as: "",
    frames: [6, 8],
    key_type: "CLIENT_RANDOM",
    metadata: { client_random: clientRandom },
    pcap_path: "/capture.pcap",
    protocol: "dtls",
    resource_type: "",
  });
});
