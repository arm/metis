# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

"""Request-local OpenAI Responses history, separate from LangChain's traced messages."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from functools import partial
import math
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.messages import BaseMessage
from langchain_core.messages import ToolMessage
from langchain_core.outputs import ChatResult
from langchain_core.runnables import RunnableBinding
from langchain_core.utils.function_calling import convert_to_openai_tool
from langchain_openai import ChatOpenAI
from langchain_openai.chat_models.base import _construct_lc_result_from_responses_api
from openai import APIStatusError
from openai.types.responses import Response
from openai.types.responses import ResponseError
from openai.types.responses import ResponseFunctionToolCall
from openai.types.responses import ResponseOutputMessage
from openai.types.responses import ResponseReasoningItem

from metis.utils import positive_int

CONTINUE_INSTRUCTION = (
    "Continue the remaining work from where you stopped. Do not repeat completed "
    "analysis or give progress updates. Finish using the requested response format."
)


class ResponsesError(ValueError):
    """An API error returned in an HTTP 200 response."""

    def __init__(self, error: ResponseError, response: object) -> None:
        super().__init__(error)
        self.response = response


class ReplayUnavailable(ValueError):
    """The response cannot be replayed without changing its meaning."""


def _replay_items(response: Response, *, tools: bool) -> list[dict[str, Any]]:
    if not response.output:
        raise ReplayUnavailable("empty output")
    items = []
    for item in response.output:
        if isinstance(item, ResponseReasoningItem):
            if (
                not isinstance(item.encrypted_content, str)
                or not item.encrypted_content.strip()
            ):
                raise ReplayUnavailable("missing encrypted reasoning")
        elif isinstance(item, ResponseOutputMessage):
            if (
                item.role != "assistant"
                or item.phase not in (None, "commentary", "final_answer")
                or any(part.type != "output_text" for part in item.content)
            ):
                raise ReplayUnavailable("refused or invalid assistant message")
        elif isinstance(item, ResponseFunctionToolCall):
            if (
                not tools
                or item.status != "completed"
                or not isinstance(item.call_id, str)
                or not item.call_id
            ):
                raise ReplayUnavailable("unresolved function call")
        else:
            raise ReplayUnavailable("unsupported output item")
        # Keep native item boundaries, aliases, IDs, phases and opaque ciphertext.
        items.append(item.to_dict())
    return items


class ResponsesChat(BaseChatModel):
    """One synchronous prompt attempt. Each physical send gets normal callbacks."""

    input_tokens: int = 0
    _chat: ChatOpenAI
    _invoke_turn: Callable[[ResponsesChat, Callable[[], AIMessage]], AIMessage]
    _payload: dict[str, Any] | None = None
    _response: Response | None = None
    _failure: ResponsesError | None = None
    _history: list[dict[str, Any]] | None = None
    _timeout: float | None = None
    _has_replay: bool = False

    def __init__(self, chat: ChatOpenAI, invoke_turn: Callable) -> None:
        super().__init__(callbacks=chat.callbacks, cache=False, disable_streaming=True)
        self._chat = chat
        self._invoke_turn = invoke_turn

    @property
    def _llm_type(self) -> str:
        return "openai-responses"

    def bind_tools(self, tools, *, tool_choice=None, **kwargs):
        # BaseChatModel.with_structured_output binds one schema with choice 'any'.
        # Match ChatOpenAI's named function and single-call constraint instead.
        if tool_choice == "any":
            tool_choice = convert_to_openai_tool(tools[0])["function"]["name"]
            kwargs["parallel_tool_calls"] = False
        bound = self._chat.bind_tools(tools, tool_choice=tool_choice, **kwargs)
        assert isinstance(bound, RunnableBinding)
        return self.bind(**bound.kwargs)

    def invoke(self, input, config=None, *, stop=None, **kwargs) -> AIMessage:
        send = partial(self._send, input, config, stop=stop, **kwargs)
        try:
            return self._invoke_turn(self, send)
        finally:
            self._response = self._payload = self._timeout = self._failure = None

    def _send(self, *args, **kwargs) -> AIMessage:
        message = super().invoke(*args, **kwargs)
        if self._failure is not None:
            failure, self._failure = self._failure, None
            raise failure
        return message

    @property
    def request_timeout(self) -> float:
        timeout = self._chat.request_timeout
        if isinstance(timeout, tuple):
            timeout = timeout[1]
        timeout = getattr(timeout, "read", timeout)
        return timeout if timeout is not None and math.isfinite(timeout) else 600.0

    @property
    def has_pending_tools(self) -> bool:
        # At the forced final round the runner has already retained the evidence.
        return bool(
            self._payload
            and self._payload.get("tool_choice") != "none"
            and self._payload["input"][-1].get("type") == "function_call_output"
        )

    def set_remaining_timeout(self, seconds: float) -> None:
        self._timeout = seconds

    def resume(self) -> None:
        assert self._response is not None and self._payload is not None
        items = _replay_items(self._response, tools=False)
        history = self._payload["input"]
        history.extend(items)
        history.append({"role": "developer", "content": CONTINUE_INSTRUCTION})
        self._has_replay = True

    def _generate(
        self, messages: list[BaseMessage], stop=None, run_manager=None, **kwargs: Any
    ) -> ChatResult:
        if self._payload is None:
            # Never reserialize the assistant prefix from AIMessage. A new prompt
            # (e.g. structured fallback) starts a separate conversation.
            offset = len(messages)
            while offset and isinstance(messages[offset - 1], ToolMessage):
                offset -= 1
            followup = offset < len(messages) and self._history is not None
            self._payload = self._chat._get_request_payload(
                messages[offset:] if followup else messages,
                stop=stop,
                store=False,
                include=["reasoning.encrypted_content"],
                **kwargs,
            )
            if followup and self._history is not None:
                self._history.extend(self._payload["input"])
                self._payload["input"] = self._history
            else:
                self._has_replay = False
            self._history = None
        if self._timeout is not None:
            self._payload["timeout"] = self._timeout
        try:
            raw = self._chat.root_client.responses.with_raw_response.create(
                **self._payload
            )
        except APIStatusError as exc:
            if not self._has_replay:
                raise
            # Providers can echo rejected replay input in the error body.
            raise APIStatusError(
                f"OpenAI continuation failed (HTTP {exc.status_code})",
                response=exc.response,
                body={"code": exc.code} if exc.code == "insufficient_quota" else None,
            ) from None
        response: Response = raw.parse()
        self._response = response
        if response.error:
            error = response.error
            if self._has_replay:
                error = ResponseError(
                    code=error.code, message="OpenAI continuation failed"
                )
            failure = ResponsesError(error, raw.http_response)
            if not response.usage:
                raise failure
            # Report billed tokens through the normal callbacks before raising the
            # API error. No failed output reaches the structured parser or tools.
            self._failure = failure
            response = response.model_copy(
                update={"status": "failed", "error": None, "output": []}
            )

        output = response.output
        request_id = raw.headers.get("x-request-id")
        metadata: dict[str, Any] = {
            "output_items": len(output),
            "request_id": request_id[:256] if request_id else None,
            "max_output_tokens": self._payload.get("max_output_tokens"),
        }
        if response.status == "incomplete" or self._has_replay:
            metadata["reasoning_items"] = sum(
                isinstance(item, ResponseReasoningItem) for item in output
            )
            metadata["commentary_items"] = sum(
                isinstance(item, ResponseOutputMessage) and item.phase == "commentary"
                for item in output
            )
        if response.input_transformations:
            metadata["reasoning_removed"] = dict(
                Counter(
                    item.reason
                    if item.reason
                    in (
                        "prefix_mismatch",
                        "turn_boundary",
                        "model_mismatch",
                        "organization_mismatch",
                        "end_user_mismatch",
                    )
                    else "other"
                    for item in response.input_transformations
                )
            )
        calls = [item for item in output if isinstance(item, ResponseFunctionToolCall)]
        choice = self._payload.get("tool_choice")
        if response.status is None or any(
            isinstance(item, ResponseOutputMessage) and item.status != "completed"
            for item in output
        ):
            metadata["invalid_response"] = "unfinished assistant message"
        if response.status == "completed" and calls:
            if isinstance(choice, dict):
                if (
                    len(calls) != 1
                    or calls[0].name != choice.get("name")
                    or calls[0].status != "completed"
                ):
                    metadata["invalid_response"] = "invalid structured function call"
            elif choice != "none":
                try:
                    items = _replay_items(response, tools=True)
                except ReplayUnavailable as exc:
                    metadata["invalid_response"] = str(exc)
                else:
                    self._history = self._payload["input"]
                    self._history.extend(items)
                    # Traced messages account for the visible tool request only.
                    details = getattr(response.usage, "output_tokens_details", None)
                    self.input_tokens += positive_int(
                        getattr(details, "reasoning_tokens", 0)
                    )
                    self._has_replay |= any(
                        item["type"] == "reasoning" for item in items
                    )

        # The pinned adapter does not preserve native messages or transformations.
        # Do not expose any reasoning to parsers, callback traces or model caches.
        if response.status != "completed" or "invalid_response" in metadata:
            response = response.model_copy(update={"output": []})
        elif any(isinstance(item, ResponseReasoningItem) for item in output):
            visible = [item for item in output if item.type != "reasoning"]
            response = response.model_copy(update={"output": visible})
        return _construct_lc_result_from_responses_api(response, metadata=metadata)
