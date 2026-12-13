# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from typing import cast

from metis.engine.codegraph import CodeGraphReference
from metis.engine.execution.contracts import EmptyNodeConfiguration
from metis.engine.execution.contracts import ExecutionStatus
from metis.engine.execution.contracts import NodeInvocation
from metis.engine.execution.contracts import NodeRegistration
from metis.engine.execution.contracts import NodeResult
from metis.engine.execution.contracts import ResultFormat
from metis.engine.nodes.result import _emit_result_artifact
from metis.engine.stages.review.models import FinalReviewRun
from metis.engine.stages.review.models import ReviewResult
from metis.engine.stages.review.models import ReviewStatus
from metis.sarif.models import SarifPayload
from metis.sarif.writer import generate_sarif


def execute(invocation: NodeInvocation) -> NodeResult:
    finalized = cast(FinalReviewRun, invocation.inputs["review"])
    combined = finalized.review
    if combined.result is None:
        raise ValueError("Review produced no result")
    codegraph = cast(CodeGraphReference | None, invocation.inputs["codegraph"])
    findings = combined.result
    payload = findings.model_dump(mode="python")
    profile = invocation.context.repository.profiled_source_fingerprint
    if profile is not None:
        for group in payload["reviews"]:
            group["profiled_source_fingerprint"] = profile
    sarif = SarifPayload.model_validate(generate_sarif(payload))
    result = NodeResult(
        {
            "formats": invocation.formats or (),
            "filename": invocation.filename,
            "findings": type(findings).model_validate(payload),
            "sarif": sarif,
            "codegraph": codegraph,
        },
        status=(
            ExecutionStatus.INCONCLUSIVE
            if combined.status is ReviewStatus.INCONCLUSIVE
            else ExecutionStatus.OK
        ),
    )
    _emit_result_artifact("review_result", "review", invocation, result)
    return result


registration = NodeRegistration(
    name="result",
    stage="review",
    configuration=EmptyNodeConfiguration,
    inputs={"review": FinalReviewRun, "codegraph": CodeGraphReference | None},
    outputs={
        "formats": tuple[ResultFormat, ...],
        "filename": str | None,
        "findings": ReviewResult,
        "sarif": SarifPayload,
        "codegraph": CodeGraphReference | None,
    },
    execute=execute,
)
