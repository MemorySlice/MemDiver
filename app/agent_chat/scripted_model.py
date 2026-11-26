"""Replay a model script without a network connection.

:class:`ScriptedChatModel` uses the same JSON format as
:mod:`scripted_transport`. Each list in ``turns`` supplies steps for one user
message. The compatibility backend still runs its usual tool loop and gate.

A model turn joins consecutive text steps with blank lines and includes the
next tool step, if present. A turn with no tool call ends the loop. If no
steps remain for the current user message, the model returns an empty turn.
If the message has no entry in the script, the model returns
``(script exhausted)``.

The model counts user messages and subsequent assistant messages to locate
the next step. It also keeps a counter for generated tool-call IDs. The
compatibility model accepts a step's optional ``id`` and ``arguments`` fields
as supplied when they are strings.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping, Optional, Tuple

from memdiver.app.agent_chat.chat_model import (
    CHARS_PER_TOKEN, ModelTurn, OnText, ToolCallRequest, Usage, request_chars)

__all__ = ["EXHAUSTED_TEXT", "ScriptedChatModel", "group_steps"]

EXHAUSTED_TEXT = "(script exhausted)"
_CHUNK = 12  # characters per scripted text delta (same as the scripted transport)

Step = Mapping[str, Any]
#: ``(text, tool step or None)`` of one model turn.
TurnPlan = Tuple[str, Optional[Step]]


def group_steps(steps: List[Step]) -> List[TurnPlan]:
    """Group text and tool steps into the model turns for one user message."""
    plans: List[TurnPlan] = []
    texts: List[str] = []
    for step in steps:
        if "tool" in step:
            plans.append(("\n\n".join(texts), step))
            texts = []
        elif "text" in step:
            texts.append(str(step["text"]))
    if texts:
        plans.append(("\n\n".join(texts), None))
    return plans


def _position(messages: List[Dict[str, Any]]) -> Tuple[int, int]:
    """Return the zero-based user message index and the subsequent assistant turn count."""
    users = 0
    since = 0
    for message in messages:
        if message.get("role") == "user":
            users, since = users + 1, 0
        elif message.get("role") == "assistant":
            since += 1
    return users - 1, since


def _tool_call(step: Step, index: int) -> ToolCallRequest:
    arguments = step.get("arguments")
    if not isinstance(arguments, str):
        arguments = json.dumps(step.get("input") or {})
    provider_id = step.get("id")
    if not isinstance(provider_id, str):
        provider_id = f"call_scripted_{index}"
    return ToolCallRequest(provider_id, str(step["tool"]), arguments)


class ScriptedChatModel:
    """Replay a script and estimate token usage from character counts."""

    def __init__(self, script: Mapping[str, Any]) -> None:
        self._turns: List[List[Step]] = [list(t) for t in script.get("turns", [])]
        self._calls = 0

    def _plan(self, messages: List[Dict[str, Any]]) -> Optional[TurnPlan]:
        user_index, since = _position(messages)
        if 0 <= user_index < len(self._turns):
            plans = group_steps(self._turns[user_index])
        else:
            plans = [(EXHAUSTED_TEXT, None)]
        return plans[since] if since < len(plans) else None

    async def complete(self, messages: List[Dict[str, Any]], tools: List[Dict[str, Any]],
                       on_text: OnText) -> ModelTurn:
        text, step = self._plan(messages) or ("", None)
        for start in range(0, len(text), _CHUNK):
            await on_text(text[start:start + _CHUNK])
        calls: Tuple[ToolCallRequest, ...] = ()
        if step is not None:
            self._calls += 1
            calls = (_tool_call(step, self._calls),)
        produced = len(text) + sum(len(c.name) + len(c.arguments) for c in calls)
        usage = Usage(request_chars(messages, tools) // CHARS_PER_TOKEN,
                      produced // CHARS_PER_TOKEN, estimated=True)
        return ModelTurn(text, calls, "", usage, "tool_calls" if calls else "stop")

    async def aclose(self) -> None:
        return None
