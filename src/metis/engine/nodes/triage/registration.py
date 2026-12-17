# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from dataclasses import replace
from functools import partial
from typing import Any
from typing import cast
from typing import TYPE_CHECKING

from metis.engine.codegraph import CodeGraphReference
from metis.engine.execution.contracts import CapabilityRequirement
from metis.engine.execution.contracts import EmptyNodeConfiguration
from metis.engine.execution.contracts import NodeInvocation
from metis.engine.execution.contracts import NodeRegistration
from metis.engine.execution.contracts import NodeResult
from metis.engine.stages.triage.models import TriageRun

if TYPE_CHECKING:
    from .service import TriageClassifierService
    from metis.engine.capabilities.navigation import NavigationCapability
    from metis.engine.stages.triage.service import TriageService
    from metis.memory import MemoryService


def create_node(classifier_service: TriageClassifierService) -> NodeRegistration:
    def execute(invocation: NodeInvocation) -> NodeResult:
        adjudicator = invocation.context.triage
        if adjudicator is None:
            raise RuntimeError("Triage adjudication is unavailable")
        memory = cast(
            "MemoryService | None", invocation.context.capabilities.get("memory")
        )
        navigation = cast(
            "NavigationCapability",
            invocation.context.capabilities["navigation"],
        )
        reference = cast(CodeGraphReference | None, invocation.inputs["codegraph"])
        run = cast(TriageRun, invocation.inputs["request"])
        stream = invocation.context.output
        store = stream.triage if stream is not None else None
        include_triaged = stream.include_triaged if stream is not None else False
        remaining = run.total if store is not None else len(run.remaining)
        codegraph_context = None
        if reference is not None:
            graph = invocation.context.codegraphs.load(reference)
            if remaining:
                codegraph_context = classifier_service.prepare_codegraph(
                    graph, reference.failed_files
                )
        options: dict[str, Any] = {
            "jobs": invocation.context.jobs,
            "classifier": partial(
                classifier_service.classify,
                navigation=navigation,
                profiled=invocation.context.repository.profiled_source_fingerprint
                is not None,
                codegraph_context=codegraph_context,
                model=invocation.context.runtime.model,
                model_tool_max_rounds=(
                    invocation.context.runtime.model_tool_max_rounds
                ),
            ),
            "memory_service": memory,
            "progress_callback": invocation.context.callbacks.progress,
            "debug_callback": invocation.context.callbacks.debug,
            "checkpoint_callback": invocation.context.callbacks.checkpoint,
        }
        if store is None:
            triaged = adjudicator.triage_run(run, **options)
        else:
            processed = cast("TriageService", adjudicator).triage_file(
                store,
                workers=invocation.context.runtime.max_workers,
                include_triaged=include_triaged,
                **options,
            )
            triaged = replace(run, processed=processed)
        return NodeResult({"run": triaged})

    return NodeRegistration(
        name="triage",
        stage="triage",
        configuration=EmptyNodeConfiguration,
        inputs={
            "request": TriageRun,
            "codegraph": CodeGraphReference | None,
        },
        outputs={"run": TriageRun},
        execute=execute,
        capabilities={
            "memory": CapabilityRequirement.OPTIONAL,
            "navigation": CapabilityRequirement.REQUIRED,
        },
    )
