# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

"""Recovery budget shared by all OpenAI turns of one logical prompt."""

from collections.abc import Callable
import time
from typing import Any

from langchain_core.messages import AIMessage
from openai import APIError

from metis import runlog
from metis.engine.concurrency import _cancellation_checkpoint
from metis.engine.model_tool_runner import ModelInputLimitError
from metis.engine.model_tool_runner import ModelMessageLimitError
from metis.engine.model_tool_runner import model_incomplete_reason
from metis.engine.prompt_request import JsonPromptRequest
from metis.providers.openai_responses import CONTINUE_INSTRUCTION
from metis.providers.openai_responses import ReplayUnavailable
from metis.providers.openai_responses import ResponsesChat
from metis.providers.openai_responses import ResponsesError
from metis.utils import positive_int

_MAX_CONTINUATIONS = 2


class ResponseRecovery:
    def __init__(self, request: JsonPromptRequest) -> None:
        self.request = request
        self.count = 0
        self._last: dict[str, Any] = {}

    def _failure(self, reason: str) -> ModelMessageLimitError:
        return ModelMessageLimitError(
            f"{self.request.label} ({self.request.model}): model response incomplete: "
            f"max_messages; {reason}; output items: {self._last['output_items']}; "
            f"output tokens: {self._last['output_tokens']} / "
            f"{self._last['max_output_tokens'] or 'unknown'}; "
            f"continuations: {self.count}/{_MAX_CONTINUATIONS}"
        )

    def invoke(
        self,
        chat: ResponsesChat,
        send: Callable[[], AIMessage],
        *,
        retry: Callable[[Exception, str, float | None], None],
        token_counter: Callable[[str], int] | None,
    ) -> AIMessage:
        deadline = time.monotonic() + chat.request_timeout
        resuming = False
        while True:
            _cancellation_checkpoint()
            if resuming:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise self._failure("request deadline reached")
                chat.set_remaining_timeout(remaining)
            try:
                message = send()
            except (APIError, ResponsesError) as exc:
                # Re-entering the outer attempt here would lose the pending input.
                if not resuming and not chat.has_pending_tools:
                    raise
                retry(exc, str(exc), deadline if resuming else None)
                continue
            _cancellation_checkpoint()
            limited = model_incomplete_reason(message) == "max_messages"
            if not limited and not resuming:
                return message

            metadata = message.response_metadata
            usage = message.usage_metadata or {}
            self._last = {
                "label": self.request.label,
                "model": self.request.model,
                "reason": "max_messages",
                "response_id": metadata.get("id"),
                "request_id": metadata.get("request_id"),
                "output_items": metadata["output_items"],
                "reasoning_items": metadata["reasoning_items"],
                "commentary_items": metadata["commentary_items"],
                "input_tokens": positive_int(usage.get("input_tokens")),
                "output_tokens": positive_int(usage.get("output_tokens")),
                "max_output_tokens": metadata.get("max_output_tokens"),
                "reasoning_removed": metadata.get("reasoning_removed", {}),
            }
            if not limited:
                return message
            if self.count >= _MAX_CONTINUATIONS:
                raise self._failure("continuations exhausted")
            limit = self.request.max_input_tokens
            if limit is not None and token_counter is not None:
                # Tokenizing opaque ciphertext measures its encoding, not reasoning.
                # If usage is absent, reserve the entire configured output allowance.
                added = self._last["output_tokens"] or self._last["max_output_tokens"]
                if not added:
                    raise self._failure("cannot bound replay without token usage")
                chat.input_tokens = (
                    max(chat.input_tokens, self._last["input_tokens"])
                    + added
                    + token_counter(CONTINUE_INSTRUCTION)
                )
                if chat.input_tokens > limit:
                    raise ModelInputLimitError(
                        f"max_messages continuation exceeds max_input_tokens={limit}"
                    )
            if time.monotonic() >= deadline:
                raise self._failure("request deadline reached")
            try:
                chat.resume()
            except ReplayUnavailable as exc:
                raise self._failure(str(exc)) from None
            self.count += 1
            resuming = True
            runlog.event(
                "model.continuation",
                {**self._last, "continuations": self.count, "outcome": "scheduled"},
            )

    def finish(self, recovered: bool) -> None:
        if self._last:
            runlog.event(
                "model.continuation",
                {
                    **self._last,
                    "continuations": self.count,
                    "outcome": "recovered" if recovered else "failed",
                },
            )
