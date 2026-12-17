# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import logging
import os
from collections.abc import Callable
from collections.abc import Generator
from collections.abc import Iterator
from concurrent.futures import CancelledError
from contextlib import contextmanager
from functools import cached_property
from pathlib import Path
from typing import Any

import unidiff
from llama_index.core import SimpleDirectoryReader
from llama_index.core.node_parser import SentenceSplitter
from llama_index.core.readers.base import BaseReader
from llama_index.core.schema import Document

from metis.engine.diff_utils import extract_content_from_diff
from metis.engine.helpers import annotate_chunk_anchors
from metis.engine.repository import EngineRepository
from metis.engine.runtime import EngineConfig
from metis.engine.runtime import EngineState
from metis.exceptions import ParsingError
from metis.utils import read_file_content
from metis.vector_store.node_projection import project_index_node
from metis.vector_store.node_projection import project_index_nodes

logger = logging.getLogger("metis")


class _NotebookJsonReader(BaseReader):
    def __init__(self) -> None:
        self.read_error: OSError | None = None

    def load_data(
        self,
        file: Path,
        extra_info: dict[str, Any] | None = None,
    ) -> list[Document]:
        try:
            text = file.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            # SimpleDirectoryReader skips files whose reader raises.
            if self.read_error is None:
                self.read_error = exc
            return []
        return [Document(text=text, metadata=extra_info or {})]


class IndexingService:
    def __init__(
        self,
        config: EngineConfig,
        state: EngineState,
        repository: EngineRepository,
        *,
        get_embedding_models: Callable[[], tuple[Any, Any]],
        clear_retriever_cache: Callable[[], None] | None = None,
    ):
        self._config = config
        self._state = state
        self._repository = repository
        self._code_splitters: dict[str, Any] = {}
        self._get_embedding_models = get_embedding_models
        self._clear_retriever_cache = clear_retriever_cache
        # Share publication/mutation ordering, including same-thread callbacks.
        self._mutation_lock = state.retriever_lock
        self._active_mutations = 0
        self._closed = False

    @contextmanager
    def _mutation(self) -> Iterator[None]:
        with self._mutation_lock:
            if self._closed:
                raise RuntimeError("Index capability is closed")
            self._active_mutations += 1
            failure: BaseException | None = None
            try:
                yield
            except BaseException as exc:
                failure = exc
                raise
            finally:
                self._active_mutations -= 1
                # A close requested from this backend call cannot wait for itself.
                if self._closed and not self._active_mutations:
                    try:
                        self._close_backend()
                    except BaseException as exc:
                        if failure is None:
                            raise
                        failure.add_note(f"Index cleanup also failed: {exc}")

    def close(self) -> None:
        with self._mutation_lock:
            if self._closed:
                return
            self._closed = True
            if self._active_mutations:
                raise RuntimeError(
                    "Cannot close the active index from its backend call"
                )
            self._close_backend()

    def _close_backend(self) -> None:
        close = getattr(self._config.vector_backend, "close", None)
        if callable(close):
            close()

    def _get_supported_input_files(
        self,
        docs_supported_exts: list[str],
        input_files: list[str] | None = None,
    ) -> list[str]:
        base_path = os.path.abspath(self._config.codebase_path)
        docs_supported = {ext.lower() for ext in docs_supported_exts}
        if input_files is not None:
            return self._get_explicit_input_files(
                base_path, docs_supported, input_files
            )
        metisignore_spec = self._repository.load_metisignore()
        selected = []

        for root, _, files in os.walk(base_path):
            for file_name in files:
                full_path = os.path.join(root, file_name)
                if os.path.islink(full_path) and not os.path.exists(full_path):
                    continue
                if self._repository.is_metisignored(full_path, spec=metisignore_spec):
                    continue
                ext = os.path.splitext(file_name)[1].lower()
                if (
                    ext in docs_supported
                    or self._repository.get_language_name_for_path(full_path)
                    is not None
                ):
                    selected.append(full_path)

        return selected

    def _get_explicit_input_files(
        self, base_path: str, docs_supported: set[str], input_files: list[str]
    ) -> list[str]:
        if not isinstance(input_files, list):
            raise ValueError("Index inputs must be a list of relative paths")
        selected = []
        seen = set()
        directory_entries: dict[Path, set[str]] = {}
        for relative in input_files:
            if (
                not isinstance(relative, str)
                or not relative
                or "\x00" in relative
                or os.path.isabs(relative)
                or os.path.splitdrive(relative)[0]
            ):
                raise ValueError("Index input must be a safe relative file path")
            parts = relative.replace(os.sep, "/").split("/")
            if any(part in {"", ".", ".."} for part in parts):
                raise ValueError("Index input must be a safe relative file path")
            path = Path(base_path)
            for part in parts:
                parent = path
                path /= part
                if parent not in directory_entries:
                    try:
                        directory_entries[parent] = set(os.listdir(parent))
                    except OSError as exc:
                        raise ValueError(
                            "Index input must be an existing regular file"
                        ) from exc
                if part not in directory_entries[parent]:
                    raise ValueError(
                        "Index input must use the existing on-disk path spelling"
                    )
                if path.is_symlink() or path.is_junction():
                    raise ValueError("Index input must not contain symlink components")
            key = os.path.normcase(relative)
            if key in seen:
                raise ValueError("Index input inventory contains a duplicate path")
            seen.add(key)
            if not path.is_file():
                raise ValueError("Index input must be an existing regular file")
            ext = path.suffix.lower()
            if (
                ext not in docs_supported
                and self._repository.get_language_name_for_path(str(path)) is None
            ):
                raise ValueError("Index input has an unsupported file type")
            selected.append(str(path))
        return selected

    def index_codebase(self) -> None:
        pending_before = self._state.pending_nodes
        try:
            self.index_prepare_nodes()
            self.index_finalize_embeddings()
        finally:
            if self._state.pending_nodes is not pending_before:
                self._state.pending_nodes = None

    def count_index_items(self, *, input_files: list[str] | None = None) -> int:
        return len(
            self._get_supported_input_files(
                self._docs_supported_extensions(), input_files
            )
        )

    def _docs_supported_extensions(self) -> list[str]:
        return [
            ext.lower()
            for ext in self._config.plugin_config.get("docs", {}).get(
                "supported_extensions", [".md"]
            )
        ]

    def index_prepare_nodes_iter(self, *, input_files: list[str] | None = None):
        """Prepare nodes for this thread's next finalize call without changing the index."""
        if self._closed:
            raise RuntimeError("Index capability is closed")
        if self._state.pending_nodes is not None:
            raise RuntimeError(
                "Finish the pending index preparation before preparing again"
            )
        if input_files is None:
            self._get_embedding_models()
        docs_supported_exts = self._docs_supported_extensions()

        logger.info(f"Indexing codebase at: {self._config.codebase_path}")
        selected_files = self._get_supported_input_files(
            docs_supported_exts, input_files
        )
        if not selected_files:
            self._state.pending_nodes = ([], [])
            return
        if input_files is not None:
            self._get_embedding_models()
        reader = SimpleDirectoryReader(
            input_files=selected_files,
            filename_as_id=True,
            file_extractor={".ipynb": (notebook_reader := _NotebookJsonReader())},
        )
        documents = reader.load_data()
        if notebook_reader.read_error is not None:
            raise notebook_reader.read_error
        logger.info(
            f"Loaded {len(documents)} documents from {self._config.codebase_path}"
        )

        base_path = os.path.abspath(self._config.codebase_path)
        parent_dir = os.path.dirname(base_path)
        code_docs = []
        doc_docs = []
        for doc in documents:
            file_path = doc.metadata.get("file_path") or doc.id_
            ext = os.path.splitext(file_path)[1].lower()
            source_id = file_path if ext == ".ipynb" else doc.id_
            new_id = os.path.relpath(source_id, parent_dir)
            doc.doc_id = new_id
            doc.id_ = new_id

            language_name = self._repository.get_language_name_for_path(file_path)
            if ext in docs_supported_exts:
                doc_docs.append(doc)
            elif language_name is not None:
                code_docs.append(doc)

        self._state.pending_nodes = yield from self._prepare_nodes_iter(
            code_docs, doc_docs
        )

    def _code_splitter(self, plugin):
        name = plugin.get_name()
        if name not in self._code_splitters:
            self._code_splitters[name] = plugin.get_splitter()
        return self._code_splitters[name]

    @cached_property
    def _doc_splitter(self) -> SentenceSplitter:
        return SentenceSplitter(
            chunk_size=self._config.doc_chunk_size,
            chunk_overlap=self._config.doc_chunk_overlap,
        )

    def _prepare_nodes_iter(
        self, code_docs: list[Document], doc_docs: list[Document]
    ) -> Generator[None, None, tuple[list[Any], list[Any]]]:
        nodes_code = []
        nodes_docs = []
        for doc in code_docs:
            file_path = doc.metadata.get("file_path") or doc.id_
            plugin = self._repository.get_plugin_for_path(file_path)
            if plugin:
                try:
                    splitter = self._code_splitter(plugin)
                    parsed_nodes = splitter.get_nodes_from_documents([doc])
                    annotate_chunk_anchors(doc, parsed_nodes)
                    nodes_code.extend(parsed_nodes)
                except CancelledError:
                    raise
                except Exception as exc:
                    name = (
                        plugin.get_name() if hasattr(plugin, "get_name") else "unknown"
                    )
                    logger.warning(
                        "Could not parse code with language %s for file %s (ext %s): %s",
                        name,
                        doc.id_,
                        os.path.splitext(file_path)[1].lower(),
                        exc,
                    )
            yield None

        if doc_docs:
            doc_splitter = self._doc_splitter
            for doc in doc_docs:
                try:
                    nodes_docs.extend(doc_splitter.get_nodes_from_documents([doc]))
                except CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("Could not parse docs for file %s: %s", doc.id_, exc)
                yield None

        return nodes_code, nodes_docs

    def index_prepare_nodes(self):
        for _ in self.index_prepare_nodes_iter():
            pass

    def index_finalize_embeddings(self):
        pending = self._state.pending_nodes
        if pending is None:
            raise RuntimeError("No pending index preparation for this thread")
        self._state.pending_nodes = None
        with self._mutation():
            # Input errors must preserve the existing readable index.
            nodes_code, nodes_docs = (project_index_nodes(nodes) for nodes in pending)
            embed_model_code, embed_model_docs = self._get_embedding_models()
            self._config.vector_backend.init()
            reset_index = getattr(self._config.vector_backend, "reset_index", None)
            if callable(reset_index):
                if self._clear_retriever_cache is not None:
                    self._clear_retriever_cache()
                try:
                    reset_index()
                finally:
                    if self._clear_retriever_cache is not None:
                        self._clear_retriever_cache()
            self._config.vector_backend.index_nodes(
                nodes_code,
                nodes_docs,
                embed_model_code=embed_model_code,
                embed_model_docs=embed_model_docs,
                **self._config.usage_runtime.hooks.embed_model_kwargs(),
            )

    def update_index(self, patch_text):
        with self._mutation():
            embed_model_code, embed_model_docs = self._get_embedding_models()
            try:
                patch_set = unidiff.PatchSet.from_string(patch_text)
                logger.info("Parsed the provided patch string successfully.")
            except Exception as e:
                raise ParsingError(f"Error parsing patch string: {e}")
            self._config.vector_backend.init()

            index_code, index_docs = self._config.vector_backend.get_index_handles(
                embed_model_code=embed_model_code,
                embed_model_docs=embed_model_docs,
                **self._config.usage_runtime.hooks.embed_model_kwargs(),
            )

            # Finish splitter setup before a patch can delete an existing entry.
            doc_splitter = self._doc_splitter
            for diff_file in patch_set:
                if diff_file.is_binary_file:
                    continue
                doc_id = os.path.join(
                    os.path.basename(os.path.abspath(self._config.codebase_path)),
                    diff_file.path,
                )
                language_name = self._repository.get_language_name_for_path(doc_id)
                target_index = index_code if language_name is not None else index_docs

                if diff_file.is_removed_file:
                    target_index.delete_ref_doc(doc_id, delete_from_docstore=True)
                else:
                    file_path = os.path.join(self._config.codebase_path, diff_file.path)
                    file_content = read_file_content(file_path)
                    if not file_content and diff_file.is_added_file:
                        file_content = extract_content_from_diff(diff_file)
                    if not file_content:
                        logger.warning("No content available for %s", diff_file.path)
                        continue
                    doc = Document(
                        text=file_content,
                        metadata={"file_name": diff_file.path},
                        id_=doc_id,
                    )

                    if diff_file.is_added_file:
                        if language_name is not None:
                            plugin = self._repository.get_plugin_for_path(doc_id)
                            if not plugin:
                                continue
                            splitter = self._code_splitter(plugin)
                            try:
                                nodes = splitter.get_nodes_from_documents([doc])
                            except CancelledError:
                                raise
                            except Exception as e:
                                logger.warning(
                                    "Could not parse code with language %s for file %s: %s",
                                    plugin.get_name(),
                                    doc.id_,
                                    e,
                                )
                                continue
                        else:
                            nodes = doc_splitter.get_nodes_from_documents([doc])
                        target_index.insert_nodes(project_index_nodes(nodes))
                    else:
                        # LlamaIndex deletes the old document before inserting it.
                        target_index.update_ref_doc(project_index_node(doc))
                    target_index.docstore.set_document_hash(doc.id_, doc.hash)
            logger.info("Index update complete based on the provided patch diff.")
