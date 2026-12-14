# SPDX-FileCopyrightText: Copyright 2025-2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Collection
import contextlib
import logging
from dataclasses import replace
from pathlib import Path
from threading import RLock
from typing import Any
from typing import Literal
from typing import cast

from metis import runlog
from metis.chat_model_options import merge_chat_model_kwargs
from metis.configuration import _packaged_engine_config
from metis.configuration import _required_positive_int
from metis.configuration import load_execution_config
from metis.configuration import load_plugin_config
from metis.configuration import normalize_shared_engine_settings
from metis.plugins.c_family.codegraph import CFamilyCodeGraphProvider
from metis.plugins.c_family.semantics import CFamilyCodeGraphSemantics
from metis.plugins.registry import LanguagePluginRegistry
from metis.runlog import RunLogSession
from metis.runlog import bind_runlog
from metis.runtime_settings import CapabilityRuntimeSettings
from metis.runtime_settings import TriageOptions
from metis.sarif.models import SarifPayload
from metis.usage import UsageRuntime
from metis.vector_store.base import BaseVectorStore

from .ask import AskGraph
from .capabilities.builtins import builtin_capability_registrations
from .capabilities.catalog import CapabilityCatalog
from .capabilities.contracts import CapabilityContext
from .capabilities.engine import build_engine_capabilities
from .capabilities.index import IndexCapability
from .capabilities.indexing import IndexingService
from .capabilities.navigation import NavigationCapability
from .codegraph import CodeGraphReference
from .execution import ExecutionResult
from .execution import ExecutionStatus
from .nodes.builtins import build_builtin_execution
from .nodes.builtins import streaming_stages
from .stages.output import StreamingOutput
from .nodes.codegraph import CodeGraphConfiguration
from .nodes.codegraph import CodeGraphService
from .nodes.codegraph.provider import discover_provider_factories
from .nodes.codegraph.semantics import CodeGraphSemanticsCatalog
from .nodes.reachability.options import ReachabilityConfiguration
from .nodes.simple_llm_review.graph import ReviewGraph
from .repository import EngineRepository
from .runtime import EngineConfig
from .runtime import EngineState
from .stages.configuration import ExecutionConfiguration
from .stages.review.models import REVIEW_FAILURE_CODES
from .stages.review.models import ReviewCommand
from .stages.triage.models import TRIAGE_FINDING_FAILED
from .tools.index import index_model_tools
from .tools.navigation import navigation_model_tools

logger = logging.getLogger("metis")


class ExecutionGraphError(RuntimeError):
    """A failed execution, including validated outputs and structured diagnostics."""

    def __init__(self, result: ExecutionResult) -> None:
        self.result = ExecutionResult(
            status=result.status,
            outputs={
                name: _execution_value(value, strict=False)
                for name, value in result.outputs.items()
            },
            diagnostics=result.diagnostics,
        )
        details = "; ".join(diagnostic.message for diagnostic in result.diagnostics)
        super().__init__(f"Execution graph failed: {details or result.status.value}")


class MetisEngine:
    def __init__(
        self,
        codebase_path: str = ".",
        vector_backend: Any = BaseVectorStore,
        llm_provider: Any = None,
        embedding_provider: Any = None,
        runlog: RunLogSession | None = None,
        **kwargs: Any,
    ) -> None:
        codebase_root = Path(codebase_path)
        if str(codebase_path).startswith("~"):
            codebase_root = codebase_root.expanduser()
        elif str(codebase_root).startswith("~"):
            codebase_root = codebase_root.absolute()
        if not codebase_root.is_dir():
            raise NotADirectoryError(
                f"Codebase path is not a directory: {codebase_path}"
            )
        if ".." in codebase_root.parts:
            codebase_root = codebase_root.resolve()
        self.codebase_path = str(codebase_root)
        self._runlog = runlog
        self._close_lock = RLock()
        self._closed = False
        self._triage_classifier = None

        required_keys = [
            "max_workers",
            "max_token_length",
            "llama_query_model",
            "similarity_top_k",
            "capability_settings",
        ]
        missing = [k for k in required_keys if k not in kwargs or kwargs[k] is None]
        if missing:
            raise ValueError(f"Missing required config: {', '.join(missing)}")

        engine_defaults = _packaged_engine_config()
        settings = normalize_shared_engine_settings(
            kwargs,
            defaults=engine_defaults,
            section="MetisEngine",
        )
        max_workers = settings["max_workers"]
        metisignore_file = kwargs.get("metisignore_file")
        if metisignore_file is not None and not isinstance(
            metisignore_file, (str, Path)
        ):
            raise ValueError(
                "MetisEngine.metisignore_file must be a string, Path, or null"
            )
        max_token_length = settings["max_token_length"]
        llama_query_model = cast(str, kwargs["llama_query_model"])
        similarity_top_k = _required_positive_int(
            kwargs, "similarity_top_k", section="MetisEngine"
        )
        capability_settings = cast(
            CapabilityRuntimeSettings, kwargs["capability_settings"]
        )
        usage_runtime = cast(
            UsageRuntime,
            kwargs.get("usage_runtime") or UsageRuntime(self.codebase_path),
        )
        chat_model_kwargs = dict(kwargs.get("chat_model_kwargs") or {})
        self._triage_options = cast(
            TriageOptions, kwargs.get("triage_options") or TriageOptions()
        )
        memory_config = dict(kwargs.get("memory_config") or kwargs.get("memory") or {})
        execution_config_value = kwargs.get("execution_config")
        execution_config = ExecutionConfiguration.model_validate(
            load_execution_config(engine_defaults["execution"])
            if execution_config_value is None
            else execution_config_value
        )
        codegraph_config = CodeGraphConfiguration.model_validate(
            kwargs.get("codegraph_config") or {}
        )
        reachability_config = ReachabilityConfiguration.model_validate(
            kwargs.get("reachability_config") or {}
        )
        reachability_settings = reachability_config.as_review_settings()
        reasoning_effort = chat_model_kwargs.get("reasoning_effort")
        if reasoning_effort is not None:
            reachability_settings["reasoning_effort"] = reasoning_effort

        plugin_config = dict(kwargs.get("plugin_config") or load_plugin_config())
        custom_guidance_precedence = plugin_config.get("general_prompts", {}).get(
            "custom_guidance_precedence", ""
        )
        language_registry = LanguagePluginRegistry.from_config(plugin_config)

        self._config = EngineConfig(
            codebase_path=self.codebase_path,
            vector_backend=vector_backend,
            llm_provider=llm_provider,
            embedding_provider=embedding_provider,
            usage_runtime=usage_runtime,
            plugin_config=plugin_config,
            custom_prompt_text=kwargs.get("custom_prompt_text"),
            custom_guidance_precedence=custom_guidance_precedence,
            max_workers=max_workers,
            max_active_nodes=settings["max_active_nodes"],
            max_concurrent_executions=settings["max_concurrent_executions"],
            max_token_length=max_token_length,
            llama_query_model=llama_query_model,
            chat_model_kwargs=chat_model_kwargs,
            similarity_top_k=similarity_top_k,
            doc_chunk_size=settings["doc_chunk_size"],
            doc_chunk_overlap=settings["doc_chunk_overlap"],
            metisignore_file=kwargs.get("metisignore_file") or ".metisignore",
            review_code_include_paths=settings["review_code_include_paths"],
            review_code_exclude_paths=settings["review_code_exclude_paths"],
            capability_settings=capability_settings,
            memory_config=memory_config,
            threat_model_config=dict(kwargs.get("threat_model_config") or {}),
            language_registry=language_registry,
            code_exts=set(language_registry.supported_code_extensions()),
        )
        self._state = EngineState()
        self.repository = EngineRepository(
            self._config,
            self._state,
            load_repository_prompt=kwargs.get("load_repository_prompt", False),
        )
        selected_capabilities = execution_config.selected_capabilities()
        capability_configurations = dict(capability_settings.configurations)
        capability_configurations["memory"] = memory_config
        self.capabilities = build_engine_capabilities(
            selected_capabilities,
            capability_configurations,
            CapabilityCatalog(
                builtin_capability_registrations(
                    self._config,
                    self._state,
                    self.repository,
                )
            ),
            CapabilityContext(
                codebase_path=Path(self.codebase_path).expanduser().resolve(),
                repository=self.repository,
                max_workers=max_workers,
                max_token_length=max_token_length,
            ),
        )
        self._config.memory_service = None
        try:
            codegraphs = CodeGraphService(
                self._config,
                self.repository,
                discover_provider_factories(
                    {
                        "c": CFamilyCodeGraphProvider,
                        "cpp": CFamilyCodeGraphProvider,
                    },
                ),
                annotation_settings=codegraph_config,
                semantics=CodeGraphSemanticsCatalog(
                    providers={
                        "c": CFamilyCodeGraphSemantics(),
                        "cpp": CFamilyCodeGraphSemantics(),
                    },
                ),
            )
            builtin_execution = build_builtin_execution(
                execution_config,
                engine_config=self._config,
                repository=self.repository,
                capabilities=self.capabilities,
                codegraphs=codegraphs,
                triage_options=self._triage_options,
                reachability_settings=reachability_settings,
                review_graph_factory=self._get_review_graph,
            )
            self.execution = builtin_execution.execution
            self._triage_service = builtin_execution.triage_service
            self._triage_classifier = builtin_execution.triage_classifier
            self._config.memory_service = self.capabilities.get("memory")
        except BaseException as exc:
            try:
                self.close()
            except BaseException as cleanup_error:
                exc.add_note(f"Engine cleanup also failed: {cleanup_error}")
            raise

    @contextlib.contextmanager
    def _execution_span(self, name: str, attributes: dict[str, object] | None = None):
        with (
            bind_runlog(self._runlog),
            runlog.span("execution", name, attributes) as span,
        ):
            yield span

    def init_codebase(self) -> dict[str, object]:
        with self._execution_span("initialize") as span:
            result = self.execution.execute_initialize()
            initialization = _require_execution_outputs(result)["initialize"]
            span.end(
                status=result.status.value,
                attributes={
                    "outputs": initialization,
                    "diagnostics": result.diagnostics,
                },
            )
            return _execution_value(initialization)

    def execute_review(
        self,
        mode: Literal["code", "dir", "file", "patch"],
        *,
        target: str | None = None,
        callbacks: dict[str, object] | None = None,
        output_path: str | Path | None = None,
    ) -> dict[str, object]:
        return self._execute_streaming(
            "review",
            {"mode": mode, "target": target},
            streaming_stages(self.execution.stages, "review"),
            run=lambda output: self.execution.execute_review(
                ReviewCommand(mode=mode, target=target),
                callbacks=output.callbacks(callbacks),
                output=output,
            ),
            finish=lambda _result, review: _execution_value(review),
            failure_codes=REVIEW_FAILURE_CODES,
            output_key="review",
            review_path=output_path,
        )

    def execute_graph(
        self,
        *,
        include_triaged: bool | None = None,
        callbacks: dict[str, object] | None = None,
        output_path: str | Path | None = None,
        triage_output_path: str | Path | None = None,
    ) -> ExecutionResult:
        callbacks = dict(callbacks or {})
        stage_completed = callbacks.get("stage_completed_callback")
        if callable(stage_completed):

            def publish_stage(result):
                stage_completed(
                    replace(result, outputs=_execution_value(dict(result.outputs)))
                )

            callbacks["stage_completed_callback"] = publish_stage
        return self._execute_streaming(
            "configured_graph",
            {"include_triaged": include_triaged},
            streaming_stages(self.execution.stages),
            run=lambda output: self.execution.execute_graph(
                include_triaged=include_triaged,
                callbacks=output.callbacks(callbacks),
                output=output,
            ),
            finish=lambda result, outputs: replace(
                result, outputs=_execution_value(dict(outputs))
            ),
            review_path=output_path,
            triage_path=triage_output_path,
        )

    def usage_command(
        self,
        command_name: str,
        target: str | None = None,
        display_name: str | None = None,
    ):
        return self._config.usage_runtime.command(
            command_name,
            target=target,
            display_name=display_name,
        )

    def finalize_usage_command(self, command) -> dict:
        return self._config.usage_runtime.finalize_command(command)

    def usage_totals(self) -> dict:
        return self._config.usage_runtime.snapshot_total()

    def has_usage(self) -> bool:
        return self._config.usage_runtime.has_usage()

    def save_usage_summary(self, output_path: str | None = None) -> str:
        return self._config.usage_runtime.save_run_summary(output_path)

    @property
    def indexing(self) -> IndexingService:
        return self._index_capability().indexing

    def _index_capability(self) -> IndexCapability:
        return cast(IndexCapability, self.capabilities.require("index"))

    def _get_review_graph(
        self,
        index: IndexCapability | None = None,
        model: str | None = None,
        *,
        navigation: NavigationCapability | None = None,
    ):
        model = model or self._config.llama_query_model
        prompt = self.repository.custom_prompt_text
        cache_key = (index is not None, navigation is not None, model)
        cached = self._state.review_graphs.get(cache_key)
        if cached is not None and cached.custom_prompt_text == prompt:
            return cached
        with self._state.review_graph_lock:
            cached = self._state.review_graphs.get(cache_key)
            if cached is not None and cached.custom_prompt_text == prompt:
                return cached
            model_tools = (
                index_model_tools(
                    index,
                    self.capabilities.manifest("index"),
                    max_contract_chars=(
                        self._config.capability_settings.model_tools.max_contract_chars
                    ),
                )
                if index is not None
                else ()
            )
            if navigation is not None:
                model_tools += navigation_model_tools(
                    navigation,
                    self.capabilities.manifest("navigation"),
                    max_contract_chars=(
                        self._config.capability_settings.model_tools.max_contract_chars
                    ),
                )
            self._state.review_graphs[cache_key] = ReviewGraph(
                llm_provider=self._config.llm_provider,
                plugin_config=self._config.plugin_config,
                custom_prompt_text=prompt,
                custom_guidance_precedence=self._config.custom_guidance_precedence,
                llama_query_model=model,
                max_token_length=self._config.max_token_length,
                chat_model_kwargs=self._chat_model_kwargs(),
                model_tools=model_tools,
                model_tool_max_rounds=(
                    self._config.capability_settings.model_tools.max_rounds
                    if model_tools
                    else None
                ),
            )
            return self._state.review_graphs[cache_key]

    def _chat_model_kwargs(self) -> dict:
        return merge_chat_model_kwargs(
            self._config.chat_model_kwargs,
            self._config.usage_runtime.hooks.chat_model_kwargs(),
        )

    def _get_ask_graph(self):
        if self._state.ask_graph is None:
            self._state.ask_graph = AskGraph(
                llm_provider=self._config.llm_provider,
                llama_query_model=self._config.llama_query_model,
            )
        return self._state.ask_graph

    def ask_question(self, question):
        with self._execution_span("ask", {"question": question}) as span:
            retriever_code, retriever_docs = self._index_capability().get_retrievers()
            logger.info("Querying codebase for your question...")
            req = {
                "question": question,
                "retriever_code": retriever_code,
                "retriever_docs": retriever_docs,
            }
            result = self._get_ask_graph().ask(req)
            span.end(attributes={"outputs": result})
            return result

    def execute_triage(
        self,
        payload: dict,
        codegraph: CodeGraphReference | None = None,
        progress_callback=None,
        debug_callback=None,
        checkpoint_callback=None,
        options: TriageOptions | None = None,
    ) -> dict:
        options = options or self._triage_options
        return self._execute_streaming(
            "triage",
            {"include_triaged": options.include_triaged},
            streaming_stages(self.execution.stages, "triage"),
            run=lambda output: self.execution.execute_triage(
                payload,
                codegraph=codegraph,
                include_triaged=options.include_triaged,
                callbacks=output.callbacks(
                    _triage_callbacks(
                        progress_callback, debug_callback, checkpoint_callback
                    )
                ),
                output=output,
            ),
            finish=lambda _result, triage: _execution_value(triage),
            failure_codes=(TRIAGE_FINDING_FAILED,),
            output_key="triage",
            span_diagnostics=False,
        )

    @property
    def supports_file_triage(self) -> bool:
        return "triage" in streaming_stages(self.execution.stages, "triage")

    def execute_triage_file(
        self,
        source: str | Path,
        destination: str | Path,
        *,
        codegraph: CodeGraphReference | None = None,
        progress_callback=None,
        debug_callback=None,
        checkpoint_callback=None,
        options: TriageOptions | None = None,
    ) -> dict[str, object]:
        """Triage a JSON report with the built-in classifier and return its path."""
        if self._triage_service is None:
            raise RuntimeError("Triage stage is not configured")
        if not self.supports_file_triage:
            raise RuntimeError(
                "File triage requires a compatible built-in triage stage"
            )
        options = options or self._triage_options
        return self._execute_streaming(
            "triage_file",
            None,
            {"triage"},
            run=lambda output: self.execution._execute_stages(
                ("triage",),
                overrides={
                    "triage": {
                        "sarif": SarifPayload(version="2.1.0", runs=()),
                        "codegraph": codegraph,
                    }
                },
                include_triaged=options.include_triaged,
                callbacks=output.callbacks(
                    _triage_callbacks(
                        progress_callback, debug_callback, checkpoint_callback
                    )
                ),
                output=output,
            ),
            finish=lambda _result, triage: {
                name: value
                for name, value in triage.items()
                if name not in {"formats", "filename"}
            },
            failure_codes=(TRIAGE_FINDING_FAILED,),
            output_key="triage",
            triage_path=destination,
            source=source,
        )

    def _execute_streaming[T](
        self,
        span_name: str,
        span_attributes: dict[str, object] | None,
        stages,
        *,
        run: Callable[[StreamingOutput], ExecutionResult],
        finish: Callable[[ExecutionResult, Any], T],
        failure_codes: Collection[str] = (),
        output_key: str | None = None,
        span_diagnostics: bool = True,
        **output_kwargs,
    ) -> T:
        """Run one streamed execution inside its run-log span and output scope.

        ``run`` receives the opened ``StreamingOutput``; ``finish`` converts the
        validated result and the selected outputs into the caller's return value
        while the span and output are still open.
        """
        with (
            self._execution_span(span_name, span_attributes) as span,
            StreamingOutput(self.codebase_path, stages, **output_kwargs) as output,
        ):
            result = output.export(run(output))
            if any(item.code in failure_codes for item in result.diagnostics):
                raise ExecutionGraphError(result)
            outputs = _require_execution_outputs(result)
            selected = outputs if output_key is None else outputs[output_key]
            attributes: dict[str, object] = {"outputs": selected}
            if span_diagnostics:
                attributes["diagnostics"] = result.diagnostics
            span.end(status=result.status.value, attributes=attributes)
            return finish(result, selected)

    def close(self):
        execution = getattr(self, "execution", None)
        first_error: BaseException | None = None
        if execution is not None:
            execution.check_can_close()
            try:
                execution.close()
            except BaseException as exc:
                first_error = exc
        with self._close_lock:
            resources = (
                ()
                if self._closed
                else (self._triage_classifier, self.capabilities, self.repository)
            )
            self._closed = True
        for resource in resources:
            if resource is None:
                continue
            try:
                resource.close()
            except BaseException as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise first_error


def _triage_callbacks(
    progress_callback, debug_callback, checkpoint_callback
) -> dict[str, object]:
    return {
        "progress_callback": progress_callback,
        "debug_callback": debug_callback,
        "checkpoint_callback": checkpoint_callback,
    }


def _execution_value(value, *, strict: bool = True):
    try:
        model_dump = getattr(value, "model_dump", None)
        if callable(model_dump):
            return model_dump(mode="json", by_alias=True)
        if isinstance(value, dict):
            return {
                key: _execution_value(item, strict=strict)
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [_execution_value(item, strict=strict) for item in value]
    except Exception:
        if strict:
            raise
    return value


def _require_execution_outputs(result):
    if result.status in {ExecutionStatus.OK, ExecutionStatus.INCONCLUSIVE}:
        for diagnostic in result.diagnostics:
            log = logger.warning if diagnostic.severity == "warning" else logger.error
            log(diagnostic.message)
        return result.outputs
    raise ExecutionGraphError(result)
