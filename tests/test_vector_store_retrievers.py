# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from types import SimpleNamespace

import pytest
from langchain_core.documents import Document
from langchain_core.runnables import RunnableLambda

from metis.vector_store.retrievers import ChromaCollectionRetriever
from metis.vector_store.retrievers import LlamaIndexNodeRetriever
from metis.vector_store.retrievers import QueryAnswerRetriever
from metis.vector_store.retrievers import retrieve_documents


class _FakeProvider:
    def __init__(self):
        self.kwargs = None

    def get_chat_model(self, **kwargs):
        self.kwargs = kwargs
        return RunnableLambda(lambda _prompt: "synthesized answer")


def test_query_answer_retriever_returns_synthesized_single_document():
    class _RawRetriever:
        def get_relevant_documents(self, query):
            assert query == "what is this?"
            return [
                Document(page_content="chunk one"),
                Document(page_content="chunk two"),
            ]

    provider = _FakeProvider()
    retriever = QueryAnswerRetriever(
        _RawRetriever(),
        provider,
        chat_model_kwargs={"callbacks": ["cb"]},
    )

    docs = retriever.get_relevant_documents("what is this?")

    assert [doc.page_content for doc in docs] == ["synthesized answer"]
    assert provider.kwargs == {"callbacks": ["cb"]}


def test_query_answer_retriever_returns_no_document_without_context():
    class _RawRetriever:
        def get_relevant_documents(self, _query):
            return []

    retriever = QueryAnswerRetriever(_RawRetriever(), _FakeProvider())

    assert retriever.get_relevant_documents("missing") == []


def test_chroma_collection_retriever_queries_collection_with_embedding():
    class _Embedding:
        def get_query_embedding(self, query):
            assert query == "lookup"
            return [1.0, 2.0]

    class _Collection:
        def __init__(self):
            self.query_kwargs = None

        def query(self, **kwargs):
            self.query_kwargs = kwargs
            return {
                "documents": [["code chunk"]],
                "metadatas": [[{"file_name": "a.py"}]],
            }

    collection = _Collection()
    retriever = ChromaCollectionRetriever(collection, _Embedding(), k=3)

    docs = retriever.get_relevant_documents("lookup")

    assert docs == [Document(page_content="code chunk", metadata={"file_name": "a.py"})]
    assert collection.query_kwargs == {
        "query_embeddings": [[1.0, 2.0]],
        "n_results": 3,
        "include": ["documents", "metadatas"],
    }


def test_chroma_keeps_unpaired_documents_and_metadata():
    metadata = {"_node_content": '{"text_resource": {"text": "from metadata"}}'}
    result = {"documents": ["one", "two"], "metadatas": [{}]}
    retriever = ChromaCollectionRetriever(
        SimpleNamespace(query=lambda **kwargs: result),
        SimpleNamespace(embed_query=lambda query: (1.0,)),
        k=2,
    )
    assert retriever.invoke("lookup") == [
        Document(page_content="one"),
        Document(page_content="two"),
    ]
    result.update(documents=None, metadatas=[[{}, metadata]])
    assert retriever.invoke("lookup") == [
        Document(page_content="from metadata", metadata=metadata)
    ]


def test_retriever_dispatch_preserves_priority_and_node_metadata():
    node = SimpleNamespace(text="found", metadata={"file": "file.c"})
    backend = SimpleNamespace(retrieve=lambda query: [SimpleNamespace(node=node)])
    assert retrieve_documents(backend, "query")[0].node is node
    retriever = LlamaIndexNodeRetriever(backend)
    expected = [Document(page_content="found", metadata=node.metadata)]
    assert retriever.invoke("query") == expected
    backend.invoke = lambda query: expected
    assert retrieve_documents(backend, "query") == expected
    backend.get_relevant_documents = lambda query: []
    assert retrieve_documents(backend, "query") == []


def test_missing_embedding_method_fails_before_query():
    retriever = ChromaCollectionRetriever(None, object(), k=1)
    with pytest.raises(TypeError, match="query embeddings"):
        retriever.invoke("lookup")
