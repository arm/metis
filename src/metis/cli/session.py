# SPDX-FileCopyrightText: Copyright 2025-2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

import argparse
import logging
import shlex
import sys
from concurrent.futures import CancelledError
from contextlib import nullcontext
from copy import copy
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from rich.markup import escape
from yaml import YAMLError

from metis import runlog
from metis.configuration import build_embedding_provider_config
from metis.configuration import load_execution_config
from metis.configuration import load_runtime_config
from metis.engine import MetisEngine
from metis.engine.execution import ExecutionResult
from metis.engine.execution import ExecutionStatus
from metis.engine.stages.configuration import ExecutionConfiguration
from metis.engine.stages.review.models import REVIEW_FAILURE_CODES
from metis.engine.stages.triage.models import TRIAGE_FINDING_FAILED
from metis.providers.registry import get_chat_provider
from metis.providers.registry import get_embedding_provider
from metis.usage import UsageRuntime
from metis.utils import read_file_content

from . import utils
from .command_registry import COMMANDS
from .console import print_console
from .console import print_error
from .console import print_final_usage_summary
from .console import print_usage_summary
from .output import generated_results_base
from .output import graph_output_files
from .output import save_graph_outputs
from .output import streaming_output_files
from .review_checkpoints import stage_checkpoint_callback
from .review_progress import ExecutionGraphProgressReporter
from .utils import build_chroma_backend
from .utils import build_pg_backend
from .utils import build_qdrant_backend
from .utils import build_standard_progress
from .utils import check_dir_exists
from .utils import configure_logger
from .utils import execution_callbacks
from .utils import workflow_debug_context

logger = logging.getLogger("metis")
EXIT_REQUESTED = object()
_EXECUTION_STATUS_MESSAGES = {
    ExecutionStatus.OK: "[green]Execution graph complete.[/green]",
    ExecutionStatus.INCONCLUSIVE: (
        "[yellow]Execution graph finished with inconclusive results.[/yellow]"
    ),
}


def determine_output_file(cmd, args, cmd_args):
    """Apply command-local output overrides and leave only positional arguments."""
    positional = []
    overrides: list[str] = []
    tokens = iter(cmd_args)
    for token in tokens:
        if token != "--output-file":
            positional.append(token)
            continue
        path = next(tokens, None)
        if not path or path == "--output-file":
            raise ValueError("--output-file requires a filename")
        overrides.append(path)
    cmd_args[:] = positional

    args.output_file = overrides or list(args.output_file or ())
    args._metis_generated_output = cmd != "triage" and not args.output_file
    if args._metis_generated_output and cmd not in {"graph", "index", "update"}:
        path = generated_results_base(
            cmd, ".json", codebase_path=getattr(args, "codebase_path", None)
        )
        args.output_file = [str(path)]


def resolve_custom_prompt(args):
    if args.custom_prompt:
        path = Path(args.custom_prompt)
        if path.is_file() and path.suffix.lower() in {".md", ".txt"}:
            return read_file_content(str(path))
        print_console(
            f"[yellow]Warning:[/yellow] Ignoring --custom-prompt '{escape(str(path))}'. "
            "It must exist and have .md or .txt extension.",
            args.quiet,
        )
    return None


def build_engine(args, runtime):
    engine_runtime = dict(runtime)
    llm_provider_name = engine_runtime.pop("llm_provider_name", None)
    if not llm_provider_name:
        raise RuntimeError("llm_provider configuration is required.")
    chat_provider_cls = get_chat_provider(str(llm_provider_name))

    embedding_provider = None
    execution = ExecutionConfiguration.model_validate(
        load_execution_config(runtime.get("execution_config"))
    )
    engine_runtime["execution_config"] = execution
    engine_runtime.pop("review_checkpoints_enabled", None)
    embedding_config = engine_runtime.pop("embedding_provider_raw_config", None)
    if "index" in execution.selected_capabilities():
        config = build_embedding_provider_config(embedding_config)
        if config is not None:
            provider_cls = get_embedding_provider(str(config["name"]))
            embedding_provider = provider_cls(config)
    llm_provider = chat_provider_cls(engine_runtime.pop("llm_provider"))

    usage_runtime = UsageRuntime(args.codebase_path)
    build_backend = {"postgres": build_pg_backend, "qdrant": build_qdrant_backend}.get(
        args.backend, build_chroma_backend
    )
    vector_backend = build_backend(args, runtime, None, None)

    engine = MetisEngine(
        codebase_path=args.codebase_path,
        llm_provider=llm_provider,
        embedding_provider=embedding_provider,
        vector_backend=vector_backend,
        custom_prompt_text=resolve_custom_prompt(args),
        load_repository_prompt=True,
        usage_runtime=usage_runtime,
        runlog=getattr(args, "_metis_runlog", None),
        **engine_runtime,
    )
    return engine, vector_backend


def finalize_cli_session(engine, args):
    if getattr(args, "_metis_usage_finalized", False):
        return None
    args._metis_usage_finalized = True
    if engine is None or not hasattr(engine, "has_usage") or not engine.has_usage():
        return None
    saved_path = engine.save_usage_summary()
    print_final_usage_summary(
        engine.usage_totals(),
        saved_path=saved_path,
        quiet=args.quiet,
    )
    return saved_path


def finalize_cli_session_and_close(engine, args, farewell):
    pending = sys.exception()
    try:
        finalize_cli_session(engine, args)
    except (OSError, ValueError) as exc:
        if not isinstance(pending, CancelledError):
            raise
        pending.add_note(f"Saving usage also failed: {exc}")
    finally:
        close_fn = getattr(engine, "close", None)
        if callable(close_fn):
            close_fn()
        if farewell:
            print_console(farewell, args.quiet)


def execute_command(engine, cmd, cmd_args, args):
    with runlog.span(
        "command", cmd, lambda: {"arguments": list(cmd_args), "interactive": True}
    ):
        return _execute_command(engine, cmd, cmd_args, args)


def _execute_command(engine, cmd, cmd_args, args):
    spec = COMMANDS.get(cmd)
    if spec is None:
        print_console(f"[red]Unknown command:[/red] {escape(cmd)}", args.quiet)
        return

    args = copy(args)
    cmd_args = list(cmd_args)

    if spec.mode != "meta":
        determine_output_file(cmd, args, cmd_args)

    if not spec.validate(cmd, cmd_args, args):
        return
    if cmd == "exit":
        return EXIT_REQUESTED

    usage_command = None
    if spec.tracked:
        target = cmd_args[0] if spec.mode == "path" else None
        usage_command = engine.usage_command(
            cmd,
            target=target,
            display_name=f"{cmd} {Path(target).name}" if target else cmd,
        )

    with usage_command if usage_command is not None else nullcontext() as command:
        spec.invoke(engine, cmd_args, args)
    if usage_command is None:
        return

    record = engine.finalize_usage_command(command)
    print_usage_summary(
        record["display_name"],
        record["summary"],
        record["cumulative"],
        quiet=args.quiet,
    )


def run_interactive_loop(engine, args, vector_backend):
    from prompt_toolkit import prompt
    from prompt_toolkit.completion import WordCompleter
    from prompt_toolkit.history import InMemoryHistory

    print_console(
        "[bold cyan]Metis CLI. Type 'help' for usage, 'exit' to quit.[/bold cyan]",
        args.quiet,
    )
    completer = WordCompleter(list(COMMANDS), ignore_case=True)
    history = InMemoryHistory()

    while True:
        try:
            user_input = prompt("> ", completer=completer, history=history).strip()
            if not user_input:
                continue
            cmd, *cmd_args = shlex.split(user_input)

            if utils.PG_SUPPORTED and isinstance(
                vector_backend, utils.PGVectorStoreImpl
            ):
                if cmd == "index" and vector_backend.check_project_schema_exists():
                    print_console(
                        "[red]Schema exists. Cannot re-index.[/red]", args.quiet
                    )
                    continue
                if cmd == "ask" and not vector_backend.check_project_schema_exists():
                    print_console(
                        "[red]Schema missing. Did you forget to index?[/red]",
                        args.quiet,
                    )
                    continue

            result = execute_command(engine, cmd, cmd_args, args)
            if result is EXIT_REQUESTED:
                return "[magenta]Goodbye![/magenta]"

        except (EOFError, KeyboardInterrupt):
            return "\n[magenta]Bye![/magenta]"
        except CancelledError:
            raise
        except Exception as e:
            print_error(e, args.quiet)


def _execute_graph_with_progress(
    engine: Any,
    args: argparse.Namespace,
    callbacks: dict[str, object],
    *,
    export_directory,
    generated_bases=None,
) -> ExecutionResult:
    stages = engine.execution.stages
    requested = {}
    for name in ("review", "triage"):
        stage = stages.get(name)
        if stage is None or "result" not in stage.nodes:
            continue
        node = stage.nodes["result"]
        requested[name] = {"formats": node.formats or (), "filename": node.filename}
    paths = graph_output_files(
        args.output_file if requested else None,
        requested,
        args.quiet,
        planned=True,
        generated_output=getattr(args, "_metis_generated_output", False),
        generated_bases=generated_bases,
        codebase_path=getattr(args, "codebase_path", None),
    )
    destinations = streaming_output_files(paths, export_directory)
    kwargs = {
        "include_triaged": True if args.include_triaged else None,
        "output_path": destinations["review"],
        "triage_output_path": destinations["triage"],
    }
    if not args.verbose:
        return engine.execute_graph(callbacks=callbacks, **kwargs)

    with build_standard_progress(transient=True) as progress:
        reporter = ExecutionGraphProgressReporter(progress)
        callbacks["progress_callback"] = reporter
        try:
            return engine.execute_graph(callbacks=callbacks, **kwargs)
        finally:
            reporter.finish()


def _execute_and_save_graph(engine, args, export_directory, triage_from_review):
    determine_output_file("graph", args, [])
    checkpoint = (
        stage_checkpoint_callback(codebase_path=args.codebase_path)
        if args._review_checkpoints_enabled
        else None
    )
    callbacks = execution_callbacks(
        args, codebase_path=args.codebase_path, stage_completed_callback=checkpoint
    )
    generated_bases: dict[str, str] = {}
    pending_error = None
    try:
        result = _execute_graph_with_progress(
            engine,
            args,
            callbacks,
            export_directory=export_directory,
            generated_bases=generated_bases,
        )
    except CancelledError:
        raise
    except Exception as exc:
        partial = getattr(exc, "result", None)
        if not isinstance(partial, ExecutionResult) or not partial.outputs:
            raise
        result = partial
        pending_error = exc

    save_graph_outputs(
        args.output_file,
        result.outputs,
        args.quiet,
        generated_output=getattr(args, "_metis_generated_output", False),
        triage_from_review=triage_from_review,
        generated_bases=generated_bases,
        codebase_path=args.codebase_path,
        partial=result.status is ExecutionStatus.ERROR,
        pending_error=pending_error,
    )
    if any(item.code in REVIEW_FAILURE_CODES for item in result.diagnostics):
        raise RuntimeError("Review failed for one or more files.")
    if any(item.code == TRIAGE_FINDING_FAILED for item in result.diagnostics):
        raise RuntimeError("Triage failed for one or more findings.")
    return result.status


def _run_graph(engine, args, runlog_session) -> int:
    triage = engine.execution.stages.get("triage")
    triage_from_review = (
        triage is not None and triage.inputs.get("sarif") == "review.sarif"
    )
    with (
        TemporaryDirectory(prefix="metis-export-") as directory,
        runlog.span(
            "command",
            "execution_graph",
            {"include_triaged": bool(args.include_triaged)},
        ) as span,
    ):
        try:
            status = _execute_and_save_graph(
                engine, args, directory, triage_from_review
            )
        except CancelledError:
            raise
        except Exception as exc:
            span.end(status="error", exc=exc)
            print_error(exc, args.quiet)
            return 1

        span.end(status=status.value)
        if runlog_session is not None:
            runlog_session.set_outcome(status.value)
        message = _EXECUTION_STATUS_MESSAGES.get(status)
        if message is None:
            print_console("[red]Execution graph failed.[/red]", args.quiet)
            return 1
        print_console(message, args.quiet)
        return 0


def _run_session(args):
    args.codebase_path = str(Path(args.codebase_path).absolute())
    with workflow_debug_context(args) as runlog_session:
        if runlog_session is not None:
            args._metis_runlog = runlog_session
            print_console(
                f"[blue]Workflow debug log:[/blue] {runlog_session.ndjson_path}",
                args.quiet,
            )
        runtime = load_runtime_config(
            config_path=args.config, enable_psql=args.backend == "postgres"
        )
        args._review_checkpoints_enabled = runtime.get(
            "review_checkpoints_enabled", True
        )
        engine, vector_backend = build_engine(args, runtime)
        farewell = None
        try:
            if args.interactive:
                farewell = run_interactive_loop(engine, args, vector_backend)
                return
            exit_code = _run_graph(engine, args, runlog_session)
        finally:
            if engine is not None:
                finalize_cli_session_and_close(engine, args, farewell)
        if exit_code:
            if runlog_session is not None:
                runlog_session.set_outcome("error")
            raise SystemExit(exit_code)


def run_cli(args):
    try:
        if not check_dir_exists(args.codebase_path):
            raise SystemExit(1)
        configure_logger(logger, args)
        _run_session(args)
    except (OSError, ValueError, YAMLError) as exc:
        print_error(exc, args.quiet)
        raise SystemExit(1) from None
