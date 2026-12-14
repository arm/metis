# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from dataclasses import asdict
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any
from typing import Literal
from uuid import uuid4

from metis.engine.execution.contracts import _sorted_names
from metis.generated_artifacts import default_results_dir
from metis.sarif.triage import apply_triage_result
from metis.json_io import load_json_object_file
from metis.sarif.validation import load_metis_sarif_file
from metis.sarif.validation import save_metis_sarif_file
from metis.sarif.validation import validate_metis_sarif as validate_metis_sarif
from metis.utils import resolve_path_within_root

from .runner import ExternalStageProcessResult
from .runner import ExternalStageExecutionError
from .runner import ExternalStageRunner
from .runner import command_placeholders
from .schemas import AnalysisRequestModel
from .schemas import ExternalStageCommandModel
from .schemas import ExternalStagesConfigModel
from .schemas import ValidationRequestModel
from .schemas import ValidationResultModel


@dataclass(frozen=True, slots=True)
class ExternalAnalysisResult:
    run_dir: Path
    request_path: Path
    output_sarif: Path
    process: ExternalStageProcessResult


@dataclass(frozen=True, slots=True)
class ExternalValidationResult:
    run_dir: Path
    request_path: Path
    input_sarif: Path
    output_decision: Path
    validated_sarif: Path
    process: ExternalStageProcessResult


@dataclass(frozen=True, slots=True)
class ExternalPipelineResult:
    run_dir: Path
    analysis: ExternalAnalysisResult
    validation: ExternalValidationResult | None

    @property
    def final_sarif(self) -> Path:
        if self.validation is not None:
            return self.validation.validated_sarif
        return self.analysis.output_sarif


class ExternalStageService:
    def __init__(
        self,
        *,
        codebase_path: str,
        config: dict[str, Any] | None,
        runner: ExternalStageRunner | None = None,
    ):
        self.codebase_path = codebase_path
        self.config = ExternalStagesConfigModel.model_validate(config or {})
        self.runner = runner or ExternalStageRunner()

    def run_pipeline(
        self,
        *,
        analysis: str,
        validation: str | None = None,
        prompt: str,
        codebase_path: str | Path | None = None,
        scope: list[str] | None = None,
        run_dir: str | Path | None = None,
    ) -> ExternalPipelineResult:
        analysis_result = self.run_analysis(
            analysis,
            prompt=prompt,
            codebase_path=codebase_path,
            scope=scope,
            run_dir=run_dir,
        )
        resolved_run_dir = analysis_result.run_dir
        validation_result = None
        if validation:
            validation_result = self.run_validation(
                validation,
                input_sarif=analysis_result.output_sarif,
                codebase_path=codebase_path,
                run_dir=resolved_run_dir,
            )
        return ExternalPipelineResult(
            run_dir=resolved_run_dir,
            analysis=analysis_result,
            validation=validation_result,
        )

    def run_analysis(
        self,
        name: str,
        *,
        prompt: str,
        codebase_path: str | Path | None = None,
        scope: list[str] | None = None,
        run_dir: str | Path | None = None,
    ) -> ExternalAnalysisResult:
        stage = self._stage("analysis", name)
        _validate_bindings(
            name, stage, label="analysis", required={"codebase_path", "output_sarif"}
        )
        resolved_run_dir, codebase = self._prepare_run(run_dir, codebase_path)
        output_sarif = resolved_run_dir / "analysis.sarif"
        request_path = _reserve_outputs("analysis", resolved_run_dir, output_sarif)
        request = AnalysisRequestModel(
            run_id=resolved_run_dir.name,
            codebase_path=str(codebase),
            commit=None,
            scope=list(scope or []),
            prompt=prompt,
            output_sarif=str(output_sarif),
        )
        _write_json(request_path, request.model_dump(mode="json"), exclusive=True)
        bindings = {
            "codebase_path": codebase,
            "request_path": request_path,
            "output_sarif": output_sarif,
            "run_dir": resolved_run_dir,
            "prompt": prompt,
        }
        process = _run_stage_and_log(
            self.runner,
            stage,
            bindings=bindings,
            log_path=resolved_run_dir / "analysis-process.json",
        )
        _require_file(output_sarif, "analysis SARIF")
        load_metis_sarif_file(output_sarif)
        return ExternalAnalysisResult(
            run_dir=resolved_run_dir,
            request_path=request_path,
            output_sarif=output_sarif,
            process=process,
        )

    def run_validation(
        self,
        name: str,
        *,
        input_sarif: str | Path,
        codebase_path: str | Path | None = None,
        run_dir: str | Path | None = None,
    ) -> ExternalValidationResult:
        stage = self._stage("validation", name)
        _validate_bindings(
            name,
            stage,
            label="validation",
            required={"codebase_path", "input_sarif", "output_decision"},
        )
        resolved_run_dir, codebase = self._prepare_run(run_dir, codebase_path)
        input_sarif_path = Path(input_sarif).resolve()
        load_metis_sarif_file(input_sarif_path)
        output_decision = resolved_run_dir / "validation-decision.json"
        validated_sarif = resolved_run_dir / "validated.sarif"
        request_path = _reserve_outputs(
            "validation", resolved_run_dir, output_decision, validated_sarif
        )
        request = ValidationRequestModel(
            run_id=resolved_run_dir.name,
            codebase_path=str(codebase),
            input_sarif=str(input_sarif_path),
            commit=None,
            output_decision=str(output_decision),
        )
        _write_json(request_path, request.model_dump(mode="json"), exclusive=True)
        bindings = {
            "codebase_path": codebase,
            "input_sarif": input_sarif_path,
            "request_path": request_path,
            "output_decision": output_decision,
            "run_dir": resolved_run_dir,
        }
        process = _run_stage_and_log(
            self.runner,
            stage,
            bindings=bindings,
            log_path=resolved_run_dir / "validation-process.json",
        )
        _require_file(output_decision, "validation decision")
        decisions = ValidationResultModel.model_validate(
            load_json_object_file(output_decision)
        )
        payload = load_metis_sarif_file(input_sarif_path)
        for decision in decisions.decisions:
            applied = apply_triage_result(
                payload,
                run_index=decision.run_index,
                result_index=decision.result_index,
                status=decision.status,
                reason=decision.reason,
                metadata=decision.triage_decision_metadata(),
            )
            if not applied:
                raise ValueError(
                    "Validation decision references missing SARIF result: "
                    f"run={decision.run_index} result={decision.result_index}"
                )
        save_metis_sarif_file(validated_sarif, payload)
        return ExternalValidationResult(
            run_dir=resolved_run_dir,
            request_path=request_path,
            input_sarif=input_sarif_path,
            output_decision=output_decision,
            validated_sarif=validated_sarif,
            process=process,
        )

    def _stage(
        self, kind: Literal["analysis", "validation"], name: str
    ) -> ExternalStageCommandModel:
        stages = getattr(self.config, kind)
        try:
            return stages[name]
        except KeyError as exc:
            available = _sorted_names(stages) or "<none>"
            raise ValueError(
                f"Unknown external {kind} stage {name!r}; available: {available}"
            ) from exc

    def _prepare_run(
        self, run_dir: str | Path | None, codebase_path: str | Path | None
    ) -> tuple[Path, Path]:
        codebase = _resolve_codebase_path(codebase_path or self.codebase_path)
        resolved_run_dir = _resolve_run_dir(run_dir, codebase)
        resolved_run_dir.mkdir(parents=True, exist_ok=True)
        return resolved_run_dir, codebase


def _reserve_outputs(
    kind: Literal["analysis", "validation"], run_dir: Path, *outputs: Path
) -> Path:
    """Reject pre-existing stage outputs and return the stage request path."""
    for output in outputs:
        if output.exists():
            raise FileExistsError(f"External stage output already exists: {output}")
    return run_dir / f"{kind}-request.json"


def _validate_bindings(
    name: str,
    stage: ExternalStageCommandModel,
    *,
    label: str,
    required: set[str],
) -> None:
    placeholders = command_placeholders(stage.command)
    if "request_path" in placeholders:
        return
    missing = sorted(required - placeholders)
    if missing:
        raise ValueError(
            f"External {label} stage {name!r} must reference {{request_path}} "
            "or placeholders: "
            + ", ".join(f"{{{item}}}" for item in sorted(required))
            + f"; missing {', '.join(missing)}"
        )


def _run_stage_and_log(
    runner: ExternalStageRunner,
    stage: ExternalStageCommandModel,
    *,
    bindings: dict[str, object],
    log_path: Path,
) -> ExternalStageProcessResult:
    try:
        result = runner.run_sync(stage, bindings=bindings)
    except ExternalStageExecutionError as exc:
        if exc.result is not None:
            _write_json(log_path, asdict(exc.result))
        raise
    _write_json(log_path, asdict(result))
    return result


def _resolve_codebase_path(path: str | Path) -> Path:
    resolved = Path(path).resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Codebase path does not exist: {resolved}")
    return resolved


def _resolve_run_dir(
    run_dir: str | Path | None, codebase_path: Path | None = None
) -> Path:
    if run_dir is not None:
        return Path(run_dir).resolve()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return resolve_path_within_root(
        default_results_dir(codebase_path), f"external_stages/{stamp}_{uuid4().hex}"
    )


def _write_json(
    path: Path, payload: dict[str, Any], *, exclusive: bool = False
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x" if exclusive else "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)


def _require_file(path: Path, label: str) -> None:
    if not path.is_file():
        raise FileNotFoundError(f"External stage did not write {label}: {path}")
