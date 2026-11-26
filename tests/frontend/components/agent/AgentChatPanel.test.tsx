import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import "@/i18n";

vi.mock("@/api/agent", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/api/agent")>();
  return {
    ...actual,
    getAgentStatus: vi.fn(),
    getAgentSettings: vi.fn(async () => { throw new Error("n/a"); }),
    listPlaybooks: vi.fn(async () => []),
    startAgentChat: vi.fn(async () => ({ chat_id: "c1", ws_path: "/ws/agent/c1", read_tools: 3, write_tools: 1 })),
    deleteAgentChat: vi.fn(async () => {}),
    putAgentSettings: vi.fn(),
  };
});

import { getAgentSettings, getAgentStatus, putAgentSettings, type AgentStatus } from "@/api/agent";
vi.mock("@/api/isf", async (importOriginal) => ({
  ...await importOriginal<typeof import("@/api/isf")>(),
  getIsfDraft: vi.fn(),
}));

import { getIsfDraft } from "@/api/isf";
import { AgentChatPanel } from "@/components/agent/AgentChatPanel";
import { useAgentStore } from "@/stores/agent-store";
import { bundle, PROVIDERS } from "./fixtures";

class FakeSocket {
  static last: FakeSocket;
  static OPEN = 1;
  readyState = 1;
  sent: string[] = [];
  onmessage: ((e: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  url: string;
  constructor(url: string) { this.url = url; FakeSocket.last = this; }
  send(d: string) { this.sent.push(d); }
  close() {}
}

const status = (s: object) => vi.mocked(getAgentStatus).mockResolvedValue({ available: true, backend: "sdk", credentials: true, ...s });
const emit = (ev: object) => act(() => { FakeSocket.last.onmessage?.({ data: JSON.stringify(ev) }); });

beforeEach(() => {
  vi.stubGlobal("WebSocket", FakeSocket);
  useAgentStore.getState().reset();
  useAgentStore.setState({ status: null, statusError: null, bundle: null });
});

describe("AgentChatPanel status banners", () => {
  it("explains a missing SDK with the install hint", async () => {
    status({ available: false, reason: "sdk missing", install_hint: 'pip install "memdiver[agent]"' });
    render(<AgentChatPanel />);
    expect(await screen.findByText('pip install "memdiver[agent]"')).toBeInTheDocument();
    expect(screen.getByText("Start chat")).toBeDisabled();
  });

  it("explains missing credentials without asking for a key", async () => {
    status({ credentials: false });
    render(<AgentChatPanel />);
    expect(await screen.findByText(/ANTHROPIC_API_KEY/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/api key/i)).toBeNull();
  });

  it("badges the scripted backend", async () => {
    status({ backend: "scripted" });
    render(<AgentChatPanel />);
    expect(await screen.findByTestId("scripted-badge")).toHaveTextContent("Demo/test backend — no model");
  });
});

describe("AgentChatPanel conversation", () => {
  it("adds an editable context prompt without starting a chat", async () => {
    status({});
    render(<AgentChatPanel docked contextPrompts={[{ label: "Review finding", text: "Review aligned address 0x20" }]} />);
    const box = screen.getByRole("textbox", { name: "Message" });
    await waitFor(() => expect(box).toBeEnabled());
    fireEvent.change(box, { target: { value: "Existing notes" } });
    fireEvent.click(screen.getByRole("button", { name: "Review finding" }));
    expect(box).toHaveValue("Existing notes\n\nReview aligned address 0x20");
    expect(screen.queryByTestId("user-bubble")).toBeNull();
  });

  it("reviews the exact draft version only after a successful write result", async () => {
    status({});
    vi.mocked(getIsfDraft).mockResolvedValue({
      name: "header", capture_id: "capture", version: "version-1", applied: 1,
      metadata: {}, size_bounds: {}, counts: { symbols: 0, user_types: 1, base_types: 0, enums: 0 },
    });
    render(<AgentChatPanel />);
    const start = await screen.findByText("Start chat");
    await waitFor(() => expect(start).toBeEnabled());
    fireEvent.click(start);
    await waitFor(() => expect(useAgentStore.getState().state).toBe("starting"));
    emit({ type: "status", state: "ready" });
    emit({ type: "approval_request", id: "approve", tool: "isf_draft_set", access: "write" });
    emit({ type: "approval_resolved", id: "approve", allowed: true, message: "Allowed once" });
    const draft = { case_dir: "/case", capture_id: "capture", name: "header", version: "version-1" };
    emit({ type: "tool_call", id: "write", name: "isf_draft_set", access: "write" });
    emit({ type: "tool_result", id: "write", ok: false, case_draft: draft });
    expect(screen.queryByRole("button", { name: "Review case draft" })).toBeNull();
    emit({ type: "tool_result", id: "write", ok: true, case_draft: draft });
    fireEvent.click(screen.getByRole("button", { name: "Review case draft" }));
    expect(await screen.findByRole("dialog", { name: "Case draft" })).toBeVisible();
    expect(await screen.findByText("Structures")).toBeVisible();
    expect(getIsfDraft).toHaveBeenCalledWith({ caseDir: "/case", captureId: "capture" }, "header",
      { version: "version-1", only: { user_types: [] }, limit: 20 });
  });

  it("starts, sends with Enter, streams, and answers an approval over the socket", async () => {
    status({});
    render(<AgentChatPanel />);
    const start = await screen.findByText("Start chat");
    await waitFor(() => expect(start).not.toBeDisabled());
    fireEvent.click(start);
    await waitFor(() => expect(FakeSocket.last).toBeDefined());
    expect(FakeSocket.last.url).toContain("/ws/agent/c1");
    await emit({ type: "status", state: "ready" });

    const box = screen.getByLabelText("Message");
    fireEvent.change(box, { target: { value: "hi" } });
    fireEvent.keyDown(box, { key: "Enter", shiftKey: true });
    expect(FakeSocket.last.sent).toEqual([]);
    fireEvent.keyDown(box, { key: "Enter" });
    expect(JSON.parse(FakeSocket.last.sent[0])).toEqual({ type: "user_message", text: "hi" });
    expect(screen.getByTestId("user-bubble")).toHaveTextContent("hi");

    await emit({ type: "text_delta", text: "Found [seen] it" });
    expect(screen.getByTestId("evidence-seen")).toBeInTheDocument();
    await emit({ type: "approval_request", id: "p", tool: "export", input: {}, access: "write", scopes: ["once", "chat"] });
    fireEvent.click(screen.getByText("Allow for this chat"));
    expect(JSON.parse(FakeSocket.last.sent[1])).toEqual({ type: "approval", id: "p", allow: true, scope: "chat" });

    await emit({ type: "usage", turns: 1, max_turns: 8, cost_estimate_usd: 0.02, max_budget_usd: 0.5 });
    expect(screen.getByTestId("usage-meter")).toHaveTextContent("Turns 1/8");
    fireEvent.click(screen.getByText("Interrupt"));
    expect(JSON.parse(FakeSocket.last.sent[2])).toEqual({ type: "interrupt" });
  });
});

describe("AgentChatPanel status follows saved settings", () => {
  const anthropicNoKey: AgentStatus = { available: true, backend: "sdk", credentials: false, provider: "anthropic", providers: PROVIDERS };

  beforeEach(() => {
    vi.mocked(getAgentStatus).mockReset();
    vi.mocked(getAgentSettings).mockResolvedValue(bundle);
  });

  it("refetches the status after Save so the banner reflects the new provider", async () => {
    vi.mocked(getAgentStatus)
      .mockResolvedValueOnce(anthropicNoKey)
      .mockResolvedValueOnce({ ...anthropicNoKey, credentials: true, provider: "ollama" });
    vi.mocked(putAgentSettings).mockResolvedValue({ ...bundle, settings: { ...bundle.settings, provider: "ollama" } });
    render(<AgentChatPanel />);
    expect(await screen.findByText(/ANTHROPIC_API_KEY/)).toBeInTheDocument();

    fireEvent.click(await screen.findByText("Save settings"));
    await waitFor(() => expect(screen.queryByText(/ANTHROPIC_API_KEY/)).toBeNull());
    expect(getAgentStatus).toHaveBeenCalledTimes(2);
    expect(screen.getByText("Start chat")).not.toBeDisabled();
  });

  it("refetches the status after Reset and disables Start for an unavailable provider", async () => {
    vi.mocked(getAgentStatus)
      .mockResolvedValueOnce({ ...anthropicNoKey, credentials: true })
      .mockResolvedValueOnce({ ...anthropicNoKey, available: false, provider: "openai", reason: "set OPENAI_API_KEY" });
    vi.mocked(putAgentSettings).mockResolvedValue(bundle);
    render(<AgentChatPanel />);
    const start = await screen.findByText("Start chat");
    await waitFor(() => expect(start).not.toBeDisabled());

    fireEvent.click(await screen.findByText("Reset to defaults"));
    expect(await screen.findByText("set OPENAI_API_KEY")).toBeInTheDocument();
    expect(screen.getByTestId("agent-provider")).toHaveTextContent("openai");
    expect(screen.getByText("Start chat")).toBeDisabled();
    expect(getAgentStatus).toHaveBeenCalledTimes(2);
  });
});
