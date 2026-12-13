# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from pathlib import Path
from typing import cast

from pydantic import BaseModel
from pydantic import ConfigDict
from pydantic import Field

from metis import runlog
from metis.engine.execution.contracts import ExecutionDiagnostic
from metis.engine.execution.contracts import NodeInvocation
from metis.engine.execution.contracts import NodeRegistration
from metis.engine.execution.contracts import NodeResult
from metis.engine.repository import EngineRepository
from metis.engine.source import ProfiledSourceReference

from .selection import review_database
from .service import build_profiled_source


class CompilationProfileConfiguration(BaseModel):
    compile_commands_path: str = Field(min_length=1)
    timeout_seconds: int = Field(default=60, ge=1)

    model_config = ConfigDict(extra="forbid", frozen=True)


def create_node(
    repository: EngineRepository, *, full_profile: bool = True
) -> NodeRegistration:
    def execute(invocation: NodeInvocation) -> NodeResult:
        configuration = cast(CompilationProfileConfiguration, invocation.configuration)
        database, targets = review_database(
            repository,
            Path(invocation.context.codebase_path).expanduser().resolve(),
            configuration.compile_commands_path,
            full_profile=full_profile,
        )
        artifact = build_profiled_source(
            codebase_path=invocation.context.codebase_path,
            database=database,
            targets=targets,
            timeout_seconds=configuration.timeout_seconds,
            jobs=invocation.context.jobs,
            progress_callback=invocation.context.report_progress,
        )
        try:
            repository.install_profiled_source(artifact)
        except BaseException:
            artifact.close()
            raise
        runlog.event(
            "artifact",
            {
                "kind": "profiled_source_snapshot",
                "payload": artifact.reference,
            },
        )
        diagnostics: tuple[ExecutionDiagnostic, ...] = ()
        if count := artifact.reference.ambiguous_files:
            noun = "file" if count == 1 else "files"
            diagnostics = (
                ExecutionDiagnostic(
                    "compilation_profile.ambiguous_files",
                    f"Skipped {count} {noun} with conflicting build variants. "
                    "Review each variant separately to cover them.",
                    "warning",
                ),
            )
        return NodeResult(
            {"profiled_source": artifact.reference}, diagnostics=diagnostics
        )

    return NodeRegistration(
        name="compilation_profile",
        stage="initialize",
        configuration=CompilationProfileConfiguration,
        inputs={},
        outputs={"profiled_source": ProfiledSourceReference},
        execute=execute,
    )
