# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from metis.runtime_settings import TriageOptions

from ..capabilities.engine import EngineCapabilities
from ..llm_runner import JsonPromptRunner
from ..repository import EngineRepository
from ..runtime import EngineConfig
from ..stages.configuration import ExecutionConfiguration
from ..stages.service import ExecutionGraphService
from ..stages.triage.service import TriageService
from .codegraph import CodeGraphService
from .codegraph import registration as codegraph_node
from .compilation_profile import registration as compilation_profile_node
from .finding_dedup import registration as finding_dedup_node
from .index import registration as index_node
from .reachability import review as reachability_node
from .reachability.review import ReachabilityReviewService
from .reachability.service import ReachabilityService
from .result import review as review_result_node
from .result import triage as triage_result_node
from .simple_llm_review import registration as simple_llm_review_node
from .simple_llm_review.service import SimpleLlmReviewService
from .threat_model import registration as threat_model_node
from .triage import registration as triage_node
from .triage.service import TriageClassifierService

if TYPE_CHECKING:
    from .simple_llm_review.graph import ReviewGraph


@dataclass(frozen=True, slots=True)
class BuiltinExecution:
    execution: ExecutionGraphService
    triage_service: TriageService | None
    triage_classifier: TriageClassifierService | None


def build_builtin_execution(
    configuration: ExecutionConfiguration,
    *,
    engine_config: EngineConfig,
    repository: EngineRepository,
    capabilities: EngineCapabilities,
    codegraphs: CodeGraphService,
    reachability_settings: dict[str, object],
    triage_options: TriageOptions,
    review_graph_factory: Callable[..., ReviewGraph],
) -> BuiltinExecution:
    selected_nodes = configuration.selected_nodes()
    static_registrations = (
        index_node.registration,
        codegraph_node.create_node(codegraphs),
        finding_dedup_node,
        review_result_node.registration,
        triage_result_node.registration,
    )
    registrations = [
        registration
        for registration in static_registrations
        if (registration.stage, registration.name) in selected_nodes
    ]

    if ("initialize", "threat_model") in selected_nodes:
        registrations.append(threat_model_node.create_node(engine_config, repository))
    source_initializer = None
    if ("initialize", "compilation_profile") in selected_nodes:
        source_initializer = compilation_profile_node.create_node(
            repository,
            full_profile=(
                ("initialize", "codegraph") in selected_nodes
                or ("review", "reachability") in selected_nodes
                or "navigation" in configuration.selected_capabilities()
            ),
        )
        registrations.append(source_initializer)

    simple_llm_review = None
    simple_review_selected = ("review", "simple_llm_review") in selected_nodes
    reachability_selected = ("review", "reachability") in selected_nodes
    if simple_review_selected or reachability_selected:
        simple_llm_review = SimpleLlmReviewService(
            engine_config,
            repository,
            review_graph_factory=review_graph_factory,
        )
        if simple_review_selected:
            registrations.append(simple_llm_review_node.create_node(simple_llm_review))

    if reachability_selected:
        reachability = ReachabilityService(
            config=engine_config,
            repository=repository,
            llm_provider=engine_config.llm_provider,
            usage_runtime=engine_config.usage_runtime,
            navigation_manifest=capabilities.manifest("navigation"),
        )
        reachability_review = ReachabilityReviewService(
            engine_config,
            repository,
            reachability,
            None if simple_review_selected else simple_llm_review,
            reachability_settings,
            supports_file=lambda path: (
                codegraphs.supports_file(path) and codegraphs.supports_semantics(path)
            ),
        )
        registrations.append(reachability_node.create_node(reachability_review))

    triage_service = (
        TriageService() if configuration.stages.triage is not None else None
    )
    triage_classifier = None
    try:
        if ("triage", "triage") in selected_nodes:
            triage_classifier = TriageClassifierService(
                llm_provider=engine_config.llm_provider,
                model=engine_config.llama_query_model,
                chat_model_kwargs=engine_config.chat_model_kwargs,
                plugin_config=engine_config.plugin_config,
                get_plugin_for_path=repository.get_plugin_for_path,
                get_language_name_for_path=repository.get_language_name_for_path,
                normalize_path=repository.normalize_match_path,
                usage_hooks=engine_config.usage_runtime.hooks,
                model_tool_max_contract_chars=(
                    engine_config.capability_settings.model_tools.max_contract_chars
                ),
                navigation_manifest=capabilities.manifest("navigation"),
                max_input_tokens=engine_config.max_token_length,
            )
            registrations.append(triage_node.create_node(triage_classifier))

        execution = ExecutionGraphService(
            configuration,
            engine_config=engine_config,
            repository=repository,
            capabilities=capabilities,
            prompt_runner=JsonPromptRunner(
                engine_config.llm_provider,
                engine_config.usage_runtime,
            ),
            codegraphs=codegraphs,
            triage_adjudicator=triage_service,
            triage_options=triage_options,
            registrations=registrations,
            source_initializer=source_initializer,
        )
    except BaseException as exc:
        if triage_classifier is not None:
            try:
                triage_classifier.close()
            except BaseException as cleanup_error:
                exc.add_note(f"Triage classifier cleanup also failed: {cleanup_error}")
        raise
    return BuiltinExecution(execution, triage_service, triage_classifier)


def streaming_stages(stages, target=None):
    supported = set()
    for name, nodes in (
        ("review", {"simple_llm_review", "finding_dedup", "result"}),
        ("triage", {"triage", "result"}),
    ):
        stage = stages.get(name)
        if stage is not None and set(stage.nodes) == nodes and not stage.outputs:
            supported.add(name)
    if target is not None:
        return supported.intersection({target})
    if any(
        binding.startswith("triage.")
        for stage in stages.values()
        for binding in stage.inputs.values()
    ):
        return set()
    if "review" not in stages:
        return supported
    if "review" not in supported:
        return set()
    if "triage" in stages and (
        "triage" not in supported
        or stages["triage"].inputs.get("sarif") != "review.sarif"
    ):
        return set()
    if any(
        binding.startswith("review.")
        and (name != "triage" or binding != "review.sarif")
        for name, stage in stages.items()
        for binding in stage.inputs.values()
    ):
        return set()
    return supported
