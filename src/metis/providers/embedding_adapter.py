# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from langchain_core.embeddings import Embeddings
from llama_index.core.base.embeddings.base import BaseEmbedding, Embedding
from llama_index.core.callbacks import CallbackManager

TEXT_PLACEHOLDER = "{text}"
_TEMPLATE_KINDS = ("query", "document")


@dataclass(frozen=True)
class EmbeddingTemplates:
    """Model-specific input formats for retrieval queries and indexed documents."""

    query: str | None = None
    document: str | None = None

    def __post_init__(self) -> None:
        for kind in _TEMPLATE_KINDS:
            _validate_template(getattr(self, kind), kind)

    @classmethod
    def from_config(cls, value: object, *, key: str) -> EmbeddingTemplates:
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise ValueError(
                f"{key} must be a mapping with optional 'query' and 'document' templates"
            )
        unknown = sorted(str(name) for name in value if name not in _TEMPLATE_KINDS)
        if unknown:
            raise ValueError(
                f"{key} has unsupported keys {unknown}; "
                "expected 'query' and/or 'document'"
            )
        try:
            return cls(query=value.get("query"), document=value.get("document"))
        except ValueError as exc:
            raise ValueError(f"{key}.{exc}") from None

    def format_query(self, text: str) -> str:
        return _apply_template(self.query, text)

    def format_document(self, text: str) -> str:
        return _apply_template(self.document, text)


def _validate_template(template: object, kind: str) -> None:
    if template is None:
        return
    if not isinstance(template, str):
        raise ValueError(f"{kind} must be a string")
    if template.count(TEXT_PLACEHOLDER) != 1:
        raise ValueError(
            f"{kind} must contain the {TEXT_PLACEHOLDER} placeholder exactly once"
        )


def _apply_template(template: str | None, text: str) -> str:
    if template is None:
        return text
    before, _, after = template.partition(TEXT_PLACEHOLDER)
    return f"{before}{text}{after}"


class LangChainEmbeddingAdapter(BaseEmbedding):
    """Expose a LangChain embeddings client through LlamaIndex's embedding API."""

    _client: Embeddings
    _templates: EmbeddingTemplates

    def __init__(
        self,
        client: Embeddings,
        *,
        model_name: str,
        callback_manager: CallbackManager | None = None,
        templates: EmbeddingTemplates | None = None,
    ) -> None:
        if callback_manager is None:
            super().__init__(model_name=model_name)
        else:
            super().__init__(model_name=model_name, callback_manager=callback_manager)
        self._client = client
        self._templates = templates or EmbeddingTemplates()

    @property
    def templates(self) -> EmbeddingTemplates:
        return self._templates

    # LlamaIndex keys its cache and reports usage from these public inputs.
    def get_query_embedding(self, query: str) -> Embedding:
        return super().get_query_embedding(self._templates.format_query(query))

    async def aget_query_embedding(self, query: str) -> Embedding:
        return await super().aget_query_embedding(self._templates.format_query(query))

    def get_text_embedding(self, text: str) -> Embedding:
        return super().get_text_embedding(self._templates.format_document(text))

    async def aget_text_embedding(self, text: str) -> Embedding:
        return await super().aget_text_embedding(self._templates.format_document(text))

    def get_text_embedding_batch(
        self, texts: list[str], show_progress: bool = False, **kwargs: object
    ) -> list[Embedding]:
        return super().get_text_embedding_batch(
            self._format_documents(texts), show_progress=show_progress, **kwargs
        )

    async def aget_text_embedding_batch(
        self, texts: list[str], show_progress: bool = False, **kwargs: object
    ) -> list[Embedding]:
        return await super().aget_text_embedding_batch(
            self._format_documents(texts), show_progress=show_progress, **kwargs
        )

    def _format_documents(self, texts: list[str]) -> list[str]:
        if self._templates.document is None:
            return texts
        return [self._templates.format_document(text) for text in texts]

    def _get_query_embedding(self, query: str) -> Embedding:
        return self._client.embed_query(query)

    async def _aget_query_embedding(self, query: str) -> Embedding:
        return await self._client.aembed_query(query)

    def _get_text_embedding(self, text: str) -> Embedding:
        return self._client.embed_documents([text])[0]

    async def _aget_text_embedding(self, text: str) -> Embedding:
        return (await self._client.aembed_documents([text]))[0]

    def _get_text_embeddings(self, texts: list[str]) -> list[Embedding]:
        return self._client.embed_documents(texts)

    async def _aget_text_embeddings(self, texts: list[str]) -> list[Embedding]:
        return await self._client.aembed_documents(texts)
