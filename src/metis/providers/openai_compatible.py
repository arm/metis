# SPDX-FileCopyrightText: Copyright 2025-2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from collections.abc import Mapping
import os
from typing import Any, Required, TypedDict, cast

from langchain_core.callbacks import Callbacks
from langchain_openai import ChatOpenAI
from langchain_openai import OpenAIEmbeddings
from llama_index.core.callbacks import CallbackManager
from pydantic import SecretStr

from metis.providers.base import ChatProvider
from metis.providers.base import EmbeddingProvider
from metis.providers.embedding_adapter import EmbeddingTemplates
from metis.providers.embedding_adapter import LangChainEmbeddingAdapter
from metis.utils import tiktoken_token_count


class OpenAICompatibleChatConfig(TypedDict, total=False):
    api_key: str
    base_url: str
    default_headers: Mapping[str, str]
    model: Required[str]
    max_retries: int
    access_programs: Mapping[str, str]


class OpenAICompatibleEmbeddingConfig(TypedDict, total=False):
    api_key: str
    base_url: str
    default_headers: Mapping[str, str]
    code_embedding_model: Required[str]
    docs_embedding_model: Required[str]
    code_extra_kwargs: Mapping[str, object]
    docs_extra_kwargs: Mapping[str, object]
    code_embedding_templates: Mapping[str, str]
    docs_embedding_templates: Mapping[str, str]


OPENAI_COMPATIBLE_EMBEDDING_COPY_KEYS = (
    "base_url",
    "default_headers",
    "code_embedding_model",
    "docs_embedding_model",
    "code_extra_kwargs",
    "docs_extra_kwargs",
    "code_embedding_templates",
    "docs_embedding_templates",
)


def _rejects_temperature(model_name: object) -> bool:
    # GPT-6 models (sol, luna, astra) reject the temperature parameter for every
    # value, including 0, so it must be omitted from the request.
    return str(model_name).lower().startswith("gpt-6")


class OpenAICompatibleChatProvider(ChatProvider):
    DEFAULT_BASE_URL: str | None = None
    DEFAULT_API_KEY: str | None = None

    def __init__(self, config: OpenAICompatibleChatConfig) -> None:
        self.config = config
        self.api_key = config.get("api_key") or self.DEFAULT_API_KEY
        self.base_url = config.get("base_url") or self.DEFAULT_BASE_URL
        self.default_headers = dict(config.get("default_headers") or {})
        self.default_model = config.get("model")
        self.max_retries = int(config.get("max_retries", 5))
        access_programs = config.get("access_programs", {})
        if not isinstance(access_programs, Mapping) or any(
            not isinstance(name, str)
            or not name.strip()
            or not isinstance(program, str)
            or not program.strip()
            for name, program in access_programs.items()
        ):
            raise ValueError(
                "access_programs must map non-empty strings to non-empty strings"
            )
        self.access_programs = dict(access_programs)

        if not self.default_model:
            raise ValueError("Missing chat model configuration")

    def count_tokens(self, text: str, model: str | None = None) -> int:
        return tiktoken_token_count(text, model or self.default_model)

    def cache_identity(self) -> Mapping[str, object]:
        identity = dict(super().cache_identity())
        identity["base_url"] = self.base_url
        if not self.base_url:
            identity["base_url_environment"] = {
                name: os.getenv(name) for name in ("OPENAI_API_BASE", "OPENAI_BASE_URL")
            }
        return identity

    def get_chat_model(
        self,
        *args: str,
        callbacks: Callbacks = None,
        **kwargs: object,
    ) -> ChatOpenAI:
        model_name = self._resolve_model_name(args, kwargs)
        if not model_name:
            raise ValueError("Missing chat model configuration")

        params: dict[str, object] = {
            "model": model_name,
            "max_retries": self.max_retries,
            "request_timeout": 600.0,
            "use_responses_api": True,
        }
        temperature = kwargs.get("temperature")
        if temperature is not None and not _rejects_temperature(model_name):
            params["temperature"] = float(temperature)
        max_tokens = kwargs.get("max_tokens")
        if max_tokens is not None:
            params["max_tokens"] = int(max_tokens)
        if self.api_key:
            params["api_key"] = self.api_key
        if self.base_url:
            params["openai_api_base"] = self.base_url
        if self.default_headers:
            params["default_headers"] = self.default_headers
        if self.access_programs:
            params["extra_body"] = {"access_programs": dict(self.access_programs)}
        if callbacks is not None:
            params["callbacks"] = callbacks

        for optional_key in (
            "timeout",
            "request_timeout",
            "max_retries",
            "frequency_penalty",
            "presence_penalty",
            "seed",
            "logit_bias",
            "reasoning_effort",
            "verbosity",
        ):
            if optional_key in kwargs:
                params[optional_key] = kwargs[optional_key]

        return ChatOpenAI(**cast(dict[str, Any], params))


class OpenAICompatibleEmbeddingProvider(EmbeddingProvider):
    DEFAULT_BASE_URL: str | None = None
    DEFAULT_API_KEY: str | None = None
    DEFAULT_CHECK_EMBEDDING_CTX_LENGTH: bool | None = None

    def __init__(self, config: OpenAICompatibleEmbeddingConfig) -> None:
        self.config = config
        self.api_key = config.get("api_key") or self.DEFAULT_API_KEY
        self.base_url = config.get("base_url") or self.DEFAULT_BASE_URL
        self.default_headers = dict(config.get("default_headers") or {})
        self.code_embedding_model = config.get("code_embedding_model")
        self.docs_embedding_model = config.get("docs_embedding_model")
        self.code_extra_kwargs = dict(config.get("code_extra_kwargs", {}))
        self.docs_extra_kwargs = dict(config.get("docs_extra_kwargs", {}))
        self.code_embedding_templates = EmbeddingTemplates.from_config(
            config.get("code_embedding_templates"), key="code_embedding_templates"
        )
        self.docs_embedding_templates = EmbeddingTemplates.from_config(
            config.get("docs_embedding_templates"), key="docs_embedding_templates"
        )

        if not self.code_embedding_model or not self.docs_embedding_model:
            raise ValueError(
                "Missing embedding model configuration "
                "(set 'code_embedding_model' and 'docs_embedding_model')"
            )

    def get_embed_model_code(
        self, *, callback_manager: CallbackManager | None = None
    ) -> LangChainEmbeddingAdapter:
        return self._build_embedding_model(
            self.code_embedding_model,
            self.code_extra_kwargs,
            callback_manager=callback_manager,
            templates=self.code_embedding_templates,
        )

    def get_embed_model_docs(
        self, *, callback_manager: CallbackManager | None = None
    ) -> LangChainEmbeddingAdapter:
        return self._build_embedding_model(
            self.docs_embedding_model,
            self.docs_extra_kwargs,
            callback_manager=callback_manager,
            templates=self.docs_embedding_templates,
        )

    def _build_embedding_model(
        self,
        model_name: str,
        extra_kwargs: dict[str, object],
        callback_manager: CallbackManager | None = None,
        *,
        templates: EmbeddingTemplates | None = None,
    ) -> LangChainEmbeddingAdapter:
        params: dict[str, object] = {"model": model_name}
        if self.api_key:
            params["api_key"] = SecretStr(self.api_key)
        if self.base_url:
            params["base_url"] = self.base_url
        if self.default_headers:
            params["default_headers"] = self.default_headers
        if self.DEFAULT_CHECK_EMBEDDING_CTX_LENGTH is not None:
            params["check_embedding_ctx_length"] = (
                self.DEFAULT_CHECK_EMBEDDING_CTX_LENGTH
            )
        if extra_kwargs:
            params.update(extra_kwargs)

        client = OpenAIEmbeddings(**cast(dict[str, Any], params))
        return LangChainEmbeddingAdapter(
            client,
            model_name=model_name,
            callback_manager=callback_manager,
            templates=templates,
        )
