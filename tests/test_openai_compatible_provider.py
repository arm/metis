# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

import asyncio
import logging
from typing import Any, cast
from unittest.mock import Mock

import pytest

from langchain_core.embeddings import Embeddings
from langchain_core.messages import AIMessage
from langchain_core.messages import HumanMessage
from langchain_core.runnables import RunnableLambda
from langchain_openai import ChatOpenAI

from metis.engine.llm_runner import JsonPromptRequest
from metis.engine.llm_runner import JsonPromptRunner

from metis.providers.embedding_adapter import EmbeddingTemplates
from metis.providers.embedding_adapter import LangChainEmbeddingAdapter
from metis.providers.llamacpp import LlamaCppEmbeddingProvider
from metis.providers.llamacpp import LlamaCppProvider
from metis.providers.ollama import OllamaEmbeddingProvider
from metis.providers.ollama import OllamaProvider
from metis.providers.vllm import VLLMProvider, VLLMEmbeddingProvider
from metis.providers.openai_compatible import OpenAICompatibleChatConfig
from metis.providers.openai_compatible import OpenAICompatibleChatProvider
from metis.providers.openai_compatible import OpenAICompatibleEmbeddingConfig
from metis.providers.openai_compatible import OpenAICompatibleEmbeddingProvider


def _chat_config(**overrides: object) -> OpenAICompatibleChatConfig:
    config: dict[str, object] = {
        "api_key": "test-key",
        "model": "gpt-test",
    }
    config.update(overrides)
    return cast(OpenAICompatibleChatConfig, config)


def _embedding_config(**overrides: object) -> OpenAICompatibleEmbeddingConfig:
    config: dict[str, object] = {
        "api_key": "test-key",
        "code_embedding_model": "text-embedding-3-large",
        "docs_embedding_model": "text-embedding-3-small",
    }
    config.update(overrides)
    return cast(OpenAICompatibleEmbeddingConfig, config)


@pytest.mark.parametrize("alias", ["OPENAI_API_BASE", "OPENAI_BASE_URL"])
def test_chat_cache_identity_tracks_endpoint_inputs(monkeypatch, alias):
    monkeypatch.delenv("OPENAI_API_BASE", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    provider = OpenAICompatibleChatProvider(_chat_config())
    default_identity = provider.cache_identity()
    assert default_identity["base_url"] is None
    identities = []
    for port in (18001, 18002):
        monkeypatch.setenv(alias, f"http://localhost:{port}/v1")
        model = provider.get_chat_model()
        try:
            identity = provider.cache_identity()
            assert model.root_client.base_url.port == port
            identities.append(identity)
        finally:
            model.root_client.close()
            asyncio.run(model.root_async_client.close())
    assert default_identity not in identities
    assert identities[0] != identities[1]


@pytest.mark.parametrize("configured", [False, True])
def test_chat_cache_identity_preserves_endpoint_precedence(monkeypatch, configured):
    monkeypatch.setenv("OPENAI_API_BASE", "https://primary.invalid/v1")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://secondary.invalid/v1")
    config = _chat_config(
        **({"base_url": "https://configured.invalid/v1"} if configured else {})
    )
    provider = OpenAICompatibleChatProvider(config)
    model = provider.get_chat_model()
    try:
        assert model.root_client.base_url.host == (
            "configured.invalid" if configured else "primary.invalid"
        )
        identity = provider.cache_identity()
        monkeypatch.setenv("OPENAI_API_BASE", "https://changed.invalid/v1")
        assert (provider.cache_identity() == identity) is configured
    finally:
        model.root_client.close()
        asyncio.run(model.root_async_client.close())


def test_chat_model_forwards_supported_runtime_options() -> None:
    provider = OpenAICompatibleChatProvider(_chat_config())

    llm = provider.get_chat_model(
        temperature=0.0, reasoning_effort="high", max_tokens=256
    )

    assert isinstance(llm, ChatOpenAI)
    assert llm.reasoning_effort == "high"
    assert llm.max_tokens == 256
    assert llm.use_responses_api is True
    payload = llm._get_request_payload([HumanMessage(content="Review this code.")])
    assert payload["temperature"] == 0.0


@pytest.mark.parametrize(
    "model",
    [
        "gpt-6-astra",
        "gpt-6-astra-2026-09-03",
        "gpt-6-sol",
        "gpt-6-luna",
        "GPT-6-Sol",
    ],
)
@pytest.mark.parametrize("temperature", [0.0, 0.1, 1.0])
def test_chat_model_omits_temperature_for_gpt6(model: str, temperature: float) -> None:
    provider = OpenAICompatibleChatProvider(_chat_config(model=model))

    llm = provider.get_chat_model(
        temperature=temperature, reasoning_effort="medium", max_tokens=256
    )
    payload = llm._get_request_payload([HumanMessage(content="Review this code.")])

    assert "temperature" not in payload
    assert payload["model"] == model
    assert payload["reasoning"] == {"effort": "medium"}
    assert payload["max_output_tokens"] == 256


@pytest.mark.parametrize(
    ("provider_class", "model"),
    [
        (OpenAICompatibleChatProvider, "gpt-4.1"),
        (OpenAICompatibleChatProvider, "gpt-4o-mini"),
        (OllamaProvider, "local-model"),
        (LlamaCppProvider, "local-model"),
        (VLLMProvider, "local-model"),
    ],
)
@pytest.mark.parametrize(
    "options", [{}, {"temperature": None}, {"temperature": 0.0}, {"temperature": 0.7}]
)
def test_chat_model_forwards_optional_temperature(provider_class, model, options):
    provider = provider_class(
        _chat_config(model=model, base_url="http://localhost:18001/v1")
    )
    llm = provider.get_chat_model(**options)
    try:
        payload = llm._get_request_payload([HumanMessage(content="Review this code.")])
        if options.get("temperature") is None:
            assert "temperature" not in payload
        else:
            assert payload["temperature"] == options["temperature"]
    finally:
        llm.root_client.close()
        asyncio.run(llm.root_async_client.close())


@pytest.mark.parametrize(
    ("configured_model", "requested_model", "supports_temperature"),
    [
        ("gpt-4.1", "gpt-6-sol", False),
        ("gpt-6-luna", "gpt-4.1", True),
    ],
)
@pytest.mark.parametrize("positional", [False, True])
def test_chat_model_temperature_uses_resolved_model(
    configured_model: str,
    requested_model: str,
    supports_temperature: bool,
    positional: bool,
) -> None:
    provider = OpenAICompatibleChatProvider(_chat_config(model=configured_model))

    if positional:
        llm = provider.get_chat_model(requested_model, temperature=0.0)
    else:
        llm = provider.get_chat_model(model=requested_model, temperature=0.0)
    payload = llm._get_request_payload([HumanMessage(content="Review this code.")])

    assert payload["model"] == requested_model
    if supports_temperature:
        assert payload["temperature"] == 0.0
    else:
        assert "temperature" not in payload


@pytest.mark.parametrize(
    ("args", "kwargs"),
    [(("explicit-model",), {}), (("positional-model",), {"model": "explicit-model"})],
)
def test_chat_model_override_skips_default_lookup(monkeypatch, args, kwargs):
    provider = OpenAICompatibleChatProvider(_chat_config())
    read_default = Mock(side_effect=RuntimeError("Default model unavailable"))
    monkeypatch.setattr(
        OpenAICompatibleChatProvider,
        "default_model",
        property(read_default),
        raising=False,
    )
    chat_model = Mock()
    monkeypatch.setattr("metis.providers.openai_compatible.ChatOpenAI", chat_model)

    provider.get_chat_model(*args, **kwargs)

    assert chat_model.call_args.kwargs["model"] == "explicit-model"
    read_default.assert_not_called()


class _PayloadRecordingProvider(OpenAICompatibleChatProvider):
    def __init__(self, config: OpenAICompatibleChatConfig) -> None:
        super().__init__(config)
        self.payloads: list[dict[str, Any]] = []

    def get_chat_model(self, *args: str, **kwargs: object) -> Any:
        llm = super().get_chat_model(*args, **kwargs)
        self.payloads.append(
            llm._get_request_payload([HumanMessage(content="Review this code.")])
        )
        return RunnableLambda(lambda _messages: AIMessage(content="{}"))


@pytest.mark.parametrize(
    ("model", "expect_temperature"),
    [("gpt-6-sol", False), ("gpt-6-luna", False), ("gpt-4.1", True)],
)
def test_prompt_runner_temperature_reaches_request_payload(
    model: str, expect_temperature: bool
) -> None:
    provider = _PayloadRecordingProvider(_chat_config(model=model))

    JsonPromptRunner(provider).invoke(
        JsonPromptRequest(
            model=model,
            system_prompt="system",
            user_prompt="user",
            variables={},
            parse=lambda _raw: None,
            logger=logging.getLogger("metis.test.gpt6_temperature"),
            label="Test prompt",
            batch_size=1,
            invalid_message="bad payload",
            final_keep_message="giving up",
            temperature=0.0,
            chat_model_kwargs={"temperature": 0.1},
        )
    )

    assert provider.payloads
    for payload in provider.payloads:
        assert payload["model"] == model
        assert ("temperature" in payload) is expect_temperature


def test_chat_model_applies_configured_max_retries() -> None:
    provider = OpenAICompatibleChatProvider(_chat_config(max_retries=7))

    llm = provider.get_chat_model()

    assert llm.max_retries == 7


def test_chat_model_caller_can_override_max_retries() -> None:
    provider = OpenAICompatibleChatProvider(_chat_config(max_retries=7))

    llm = provider.get_chat_model(max_retries=1)

    assert llm.max_retries == 1


def test_chat_model_default_max_retries() -> None:
    provider = OpenAICompatibleChatProvider(_chat_config())

    llm = provider.get_chat_model()

    assert llm.max_retries == 5


@pytest.mark.parametrize(
    ("options", "expected_timeout"),
    [
        ({}, 600.0),
        ({"timeout": 12.0}, 12.0),
        ({"request_timeout": 12.0}, 12.0),
    ],
)
def test_chat_model_uses_finite_timeout_with_runtime_override(
    options: dict[str, float], expected_timeout: float
) -> None:
    provider = OpenAICompatibleChatProvider(_chat_config())

    llm = provider.get_chat_model(**options)

    assert llm.request_timeout == expected_timeout
    assert llm.root_client.timeout == expected_timeout
    assert llm.root_async_client.timeout == expected_timeout


def test_chat_model_uses_custom_base_and_headers() -> None:
    provider = OpenAICompatibleChatProvider(
        _chat_config(
            base_url="https://example.test/v1",
            default_headers={"X-Test-Header": "test"},
        )
    )

    llm = provider.get_chat_model()

    assert llm.openai_api_base == "https://example.test/v1"
    assert llm.default_headers == {"X-Test-Header": "test"}


def test_embedding_provider_builds_separate_code_and_docs_models() -> None:
    provider = OpenAICompatibleEmbeddingProvider(
        _embedding_config(
            base_url="https://example.test/v1",
            default_headers={"X-Test-Header": "test"},
            code_extra_kwargs={"dimensions": 1536},
        )
    )

    code_embeddings = provider.get_embed_model_code()
    docs_embeddings = provider.get_embed_model_docs()
    code_client = cast(Any, code_embeddings._client)
    docs_client = cast(Any, docs_embeddings._client)

    assert isinstance(code_embeddings, LangChainEmbeddingAdapter)
    assert isinstance(docs_embeddings, LangChainEmbeddingAdapter)
    assert code_embeddings.model_name == "text-embedding-3-large"
    assert docs_embeddings.model_name == "text-embedding-3-small"
    assert code_client.model == "text-embedding-3-large"
    assert docs_client.model == "text-embedding-3-small"
    assert code_client.openai_api_base == "https://example.test/v1"
    assert code_client.default_headers == {"X-Test-Header": "test"}
    assert code_client.dimensions == 1536
    assert code_client.check_embedding_ctx_length is True
    llama_provider = LlamaCppEmbeddingProvider(_embedding_config())
    for embedding in (
        llama_provider.get_embed_model_code(),
        llama_provider.get_embed_model_docs(),
    ):
        assert cast(Any, embedding._client).check_embedding_ctx_length is False


@pytest.mark.parametrize(
    "provider_cls", [OllamaEmbeddingProvider, VLLMEmbeddingProvider]
)
def test_local_embeddings_allow_overriding_raw_text_default(provider_cls) -> None:
    provider = provider_cls(
        _embedding_config(
            base_url="http://localhost:8000/v1",
            code_extra_kwargs={"check_embedding_ctx_length": True},
        )
    )
    assert provider.get_embed_model_code()._client.check_embedding_ctx_length is True
    assert provider.get_embed_model_docs()._client.check_embedding_ctx_length is False


def test_vllm_accepts_missing_api_key(monkeypatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    chat = VLLMProvider(
        _chat_config(api_key=None, base_url="http://localhost:8000/v1")
    ).get_chat_model()
    embedding = VLLMEmbeddingProvider(
        _embedding_config(api_key=None, base_url="http://localhost:8000/v1")
    ).get_embed_model_code()
    assert chat.openai_api_key.get_secret_value() == "sk-no-key-required"
    assert embedding._client.openai_api_key.get_secret_value() == "sk-no-key-required"


def test_single_text_embeddings_use_document_mode() -> None:
    client = Mock(spec=Embeddings)
    client.embed_documents.return_value = [[2.0]]
    client.aembed_documents.return_value = [[2.0]]
    adapter = LangChainEmbeddingAdapter(client, model_name="test-model")

    assert adapter.get_text_embedding("text") == [2.0]
    assert asyncio.run(adapter.aget_text_embedding("text")) == [2.0]
    client.embed_documents.assert_called_once_with(["text"])
    client.aembed_documents.assert_awaited_once_with(["text"])


def test_embedding_provider_applies_role_specific_templates() -> None:
    code_templates = {
        "query": "task: code retrieval | query: {text}",
        "document": "title: none | text: {text}",
    }
    provider = OpenAICompatibleEmbeddingProvider(
        _embedding_config(
            code_embedding_templates=code_templates,
            docs_embedding_templates={
                "query": "task: question answering | query: {text}"
            },
        )
    )

    assert provider.get_embed_model_code().templates == EmbeddingTemplates(
        **code_templates
    )
    assert provider.get_embed_model_docs().templates == EmbeddingTemplates(
        query="task: question answering | query: {text}"
    )


def test_embedding_provider_rejects_invalid_templates() -> None:
    with pytest.raises(
        ValueError,
        match=r"^docs_embedding_templates\.document must contain the \{text\}",
    ):
        OpenAICompatibleEmbeddingProvider(
            _embedding_config(docs_embedding_templates={"document": "passage:"})
        )


@pytest.mark.parametrize("provider_name", ["openai", "vllm"])
@pytest.mark.parametrize("programs", [None, {}, {"cyber": "daybreak_blue"}])
def test_access_programs_reach_the_top_level_responses_body(
    monkeypatch, provider_name, programs
) -> None:
    from functools import partial
    import json

    import httpx2

    from metis.providers import openai_compatible
    from metis.providers.config import build_provider_config
    from metis.providers.openai import OpenAIProvider

    requests = []

    def respond(request):
        payload = json.loads(request.content)
        requests.append(payload)
        assert request.url.path == "/v1/responses"
        assert "access_programs" not in request.headers
        return httpx2.Response(
            200,
            json={
                "id": "resp_test",
                "object": "response",
                "created_at": 1,
                "status": "completed",
                "model": payload["model"],
                "error": None,
                "output": [
                    {
                        "id": "msg_test",
                        "type": "message",
                        "role": "assistant",
                        "status": "completed",
                        "content": [
                            {"type": "output_text", "text": "OK", "annotations": []}
                        ],
                    }
                ],
                "usage": {
                    "input_tokens": 1,
                    "output_tokens": 1,
                    "total_tokens": 2,
                    "input_tokens_details": {"cached_tokens": 0},
                    "output_tokens_details": {"reasoning_tokens": 0},
                },
            },
        )

    provider_cls = OpenAIProvider if provider_name == "openai" else VLLMProvider
    raw_config = {
        "model": "gpt-6-sol",
        "base_url": "https://provider.test/v1",
        "api_key": "test-key",
    }
    if programs is not None:
        raw_config["access_programs"] = programs
    config = build_provider_config(
        provider_name=provider_name,
        provider_cls=provider_cls,
        raw_config=raw_config,
        section="llm_provider",
    )
    with httpx2.Client(transport=httpx2.MockTransport(respond)) as client:
        monkeypatch.setattr(
            openai_compatible, "ChatOpenAI", partial(ChatOpenAI, http_client=client)
        )
        model = provider_cls(config).get_chat_model(max_retries=0)
        try:
            model.invoke("Reply with OK.")
        finally:
            model.root_client.close()
            asyncio.run(model.root_async_client.close())

    assert len(requests) == 1
    assert requests[0]["model"] == "gpt-6-sol"
    assert "extra_body" not in requests[0]
    if programs:
        assert requests[0]["access_programs"] == programs
    else:
        assert "access_programs" not in requests[0]


@pytest.mark.parametrize(
    "programs",
    [
        "invalid",
        ["cyber"],
        {1: "approved-program"},
        {"cyber": 1},
        {"cyber": " "},
        {" ": "approved-program"},
    ],
)
def test_access_programs_reject_invalid_configuration(programs) -> None:
    with pytest.raises(ValueError, match="access_programs"):
        OpenAICompatibleChatProvider(_chat_config(access_programs=programs))
