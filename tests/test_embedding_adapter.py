# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

import asyncio
import re

import pytest

from langchain_core.embeddings import Embeddings
from llama_index.core import VectorStoreIndex
from llama_index.core.schema import TextNode
from llama_index.core.storage.kvstore.simple_kvstore import SimpleKVStore

from metis.providers.embedding_adapter import EmbeddingTemplates
from metis.providers.embedding_adapter import LangChainEmbeddingAdapter

QUERY_TEMPLATE = "task: code retrieval | query: {text}"
DOCUMENT_TEMPLATE = "title: none | text: {text}"


class RecordingEmbeddings(Embeddings):
    def __init__(self) -> None:
        self.documents: list[str] = []
        self.queries: list[str] = []

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        self.documents.extend(texts)
        return [[1.0, float(len(text))] for text in texts]

    def embed_query(self, text: str) -> list[float]:
        self.queries.append(text)
        return [1.0, float(len(text))]

    async def aembed_documents(self, texts: list[str]) -> list[list[float]]:
        return self.embed_documents(texts)

    async def aembed_query(self, text: str) -> list[float]:
        return self.embed_query(text)


def _adapter(
    client: Embeddings, templates: EmbeddingTemplates | None = None
) -> LangChainEmbeddingAdapter:
    return LangChainEmbeddingAdapter(
        client, model_name="test-embedding-model", templates=templates
    )


def test_templates_format_queries_and_documents_separately() -> None:
    client = RecordingEmbeddings()
    adapter = _adapter(
        client, EmbeddingTemplates(query=QUERY_TEMPLATE, document=DOCUMENT_TEMPLATE)
    )

    adapter.get_query_embedding("Where is input parsed?")
    asyncio.run(adapter.aget_query_embedding("Who owns the config?"))
    adapter.get_text_embedding("one")
    asyncio.run(adapter.aget_text_embedding("two"))
    adapter.get_text_embedding_batch(["three", "four"])
    asyncio.run(adapter.aget_text_embedding_batch(["five"]))

    assert client.queries == [
        "task: code retrieval | query: Where is input parsed?",
        "task: code retrieval | query: Who owns the config?",
    ]
    assert client.documents == [
        f"title: none | text: {text}"
        for text in ("one", "two", "three", "four", "five")
    ]


def test_inputs_are_unchanged_without_templates() -> None:
    client = RecordingEmbeddings()
    adapter = _adapter(client)

    adapter.get_query_embedding("question")
    adapter.get_text_embedding_batch(["first", "second"])

    assert adapter.templates == EmbeddingTemplates()
    assert client.queries == ["question"]
    assert client.documents == ["first", "second"]


def test_one_template_does_not_format_the_other_input_kind() -> None:
    client = RecordingEmbeddings()
    adapter = _adapter(client, EmbeddingTemplates(query="search_query: {text}"))

    adapter.get_query_embedding("question")
    adapter.get_text_embedding("chunk")

    assert client.queries == ["search_query: question"]
    assert client.documents == ["chunk"]


def test_cached_vectors_follow_the_formatted_input() -> None:
    client = RecordingEmbeddings()
    adapter = _adapter(
        client, EmbeddingTemplates(query=QUERY_TEMPLATE, document=DOCUMENT_TEMPLATE)
    )
    adapter.embeddings_cache = SimpleKVStore()

    [document] = adapter.get_text_embedding_batch(["same"])
    query = asyncio.run(adapter.aget_query_embedding("same"))

    assert query != document
    assert adapter.get_query_embedding("same") == query
    assert adapter.get_text_embedding("same") == document
    assert asyncio.run(adapter.aget_text_embedding("same")) == document
    assert asyncio.run(adapter.aget_text_embedding_batch(["same"])) == [document]
    assert client.documents == ["title: none | text: same"]
    assert client.queries == ["task: code retrieval | query: same"]


def test_templates_substitute_only_the_text_placeholder() -> None:
    templates = EmbeddingTemplates(
        query='Instruct: {task} {"scope": 1}\nQuery: {text}',
        document="passage: {text}",
    )

    assert templates.format_query("q") == 'Instruct: {task} {"scope": 1}\nQuery: q'
    assert templates.format_document("literal {text}") == "passage: literal {text}"


def test_llama_index_indexing_and_retrieval_use_templates() -> None:
    client = RecordingEmbeddings()
    adapter = _adapter(
        client, EmbeddingTemplates(query=QUERY_TEMPLATE, document=DOCUMENT_TEMPLATE)
    )
    node = TextNode(text="def parse(): ...", metadata={"file_path": "src/parse.py"})

    index = VectorStoreIndex([node], embed_model=adapter)
    results = index.as_retriever(similarity_top_k=1).retrieve("How is input parsed?")

    assert [result.node.node_id for result in results] == [node.node_id]
    assert client.documents == [
        "title: none | text: file_path: src/parse.py\n\ndef parse(): ..."
    ]
    assert client.queries == ["task: code retrieval | query: How is input parsed?"]


def test_from_config_accepts_missing_and_partial_templates() -> None:
    assert EmbeddingTemplates.from_config(None, key="code_embedding_templates") == (
        EmbeddingTemplates()
    )
    assert EmbeddingTemplates.from_config(
        {"query": QUERY_TEMPLATE, "document": None}, key="code_embedding_templates"
    ) == EmbeddingTemplates(query=QUERY_TEMPLATE)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (
            "task: {text}",
            "code_embedding_templates must be a mapping with optional 'query' "
            "and 'document' templates",
        ),
        (
            {"queries": QUERY_TEMPLATE},
            "code_embedding_templates has unsupported keys ['queries']; "
            "expected 'query' and/or 'document'",
        ),
        ({"query": 1}, "code_embedding_templates.query must be a string"),
        (
            {"document": "title: none | text:"},
            "code_embedding_templates.document must contain the {text} "
            "placeholder exactly once",
        ),
        (
            {"query": "{text} {text}"},
            "code_embedding_templates.query must contain the {text} "
            "placeholder exactly once",
        ),
    ],
)
def test_from_config_rejects_invalid_templates(value: object, message: str) -> None:
    with pytest.raises(ValueError, match=f"^{re.escape(message)}$"):
        EmbeddingTemplates.from_config(value, key="code_embedding_templates")
