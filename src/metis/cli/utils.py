# SPDX-FileCopyrightText: Copyright 2025-2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

import contextlib
import logging
import os
import sys
import warnings
from pathlib import Path

from rich.markup import escape
from rich.progress import BarColumn
from rich.progress import Progress
from rich.progress import SpinnerColumn
from rich.progress import TaskProgressColumn
from rich.progress import TextColumn
from rich.progress import TimeElapsedColumn
from rich.progress import TimeRemainingColumn

from metis.runlog import RunLogConfig
from metis.runlog import build_run_metadata
from metis.runlog import open_runlog
from metis.vector_store.retrievers import retriever_query_config

from .console import console as console
from .console import pretty_print_reviews as pretty_print_reviews
from .console import print_console as print_console
from .console import print_error as print_error
from .console import print_execution_diagnostic as print_execution_diagnostic
from .console import print_final_usage_summary as print_final_usage_summary
from .console import print_usage_summary as print_usage_summary
from .output import METIS_VERSION as METIS_VERSION
from .output import REPORT_TEMPLATE as REPORT_TEMPLATE
from .output import export_csv as export_csv
from .output import export_html as export_html
from .output import export_sarif as export_sarif
from .output import graph_output_files as graph_output_files
from .output import output_files_for_formats as output_files_for_formats
from .output import output_format as output_format
from .output import output_path_identity as output_path_identity
from .output import save_output as save_output
from .review_checkpoints import review_checkpoint_callbacks

logger = logging.getLogger("metis")

try:
    from metis.vector_store.pgvector_store import PGVectorStoreImpl

    PG_SUPPORTED = True
except ImportError:
    PG_SUPPORTED = False


def execution_callbacks(args, *, codebase_path, stage_completed_callback=None):
    """Build the CLI callback mapping shared by graph and review execution."""
    callbacks: dict[str, object] = {
        "diagnostic_callback": lambda diagnostic: print_execution_diagnostic(
            diagnostic,
            args.quiet,
        )
    }
    if stage_completed_callback is not None:
        callbacks["stage_completed_callback"] = stage_completed_callback
    callbacks.update(
        review_checkpoint_callbacks(
            codebase_path=codebase_path,
            enabled=getattr(args, "_review_checkpoints_enabled", True),
        )
    )
    return callbacks


def configure_logger(logger, args):
    requested_level = getattr(args, "log_level", None)
    level = (
        requested_level.upper() if isinstance(requested_level, str) else logging.ERROR
    )
    formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")

    console_handler = logging.StreamHandler()
    console_handler.setLevel(level)
    console_handler.setFormatter(formatter)
    level = console_handler.level
    handlers: list[logging.Handler] = [console_handler]
    if getattr(args, "log_file", None):
        file_handler = logging.FileHandler(args.log_file)
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        handlers.append(file_handler)

    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()
    for handler in handlers:
        logger.addHandler(handler)
    logger.setLevel(level)
    root_logger = logging.getLogger()
    root_logger.setLevel(level)
    logging.captureWarnings(True)
    warnings.resetwarnings()
    if level <= logging.WARNING:
        warnings.filterwarnings("default")
    else:
        warnings.filterwarnings("ignore")

    for name in (
        "httpx",
        "httpcore",
        "openai",
        "openai._base_client",
        "azure",
        "urllib3",
    ):
        noisy = logging.getLogger(name)
        noisy.setLevel(level)
        noisy.propagate = False
    warnings_logger = logging.getLogger("py.warnings")
    warnings_logger.setLevel(level)
    warnings_logger.propagate = True


def workflow_debug_context(args):
    path_override = getattr(args, "log_workflow_debug_path", None)
    if not getattr(args, "log_workflow_debug", False) and not path_override:
        return contextlib.nullcontext(None)
    metadata = build_run_metadata(
        argv=list(sys.argv),
        metis_version=METIS_VERSION,
        codebase_path=getattr(args, "codebase_path", None),
        config={
            "backend": getattr(args, "backend", None),
            "config_path": getattr(args, "config", None),
            "log_level": getattr(args, "log_level", None),
            "interactive": getattr(args, "interactive", False),
        },
    )
    return open_runlog(
        RunLogConfig(path=path_override, content="full"),
        metadata=metadata,
    )


def with_spinner(task_description, fn, *args, quiet=False, **kwargs):
    """
    Run a function optionally displaying a spinner.
    When quiet=True, suppress any spinner.
    """
    if quiet:
        return fn(*args, **kwargs)

    with Progress(
        SpinnerColumn(), TextColumn("[bold cyan]{task.description}"), console=console
    ) as progress:
        task = progress.add_task(task_description, total=None)
        result = fn(*args, **kwargs)
        progress.update(task, completed=1)
        progress.stop()
    return result


def with_timer(task_description, fn, *args, quiet=False, **kwargs):
    """
    Run a function while showing an elapsed-time timer.
    Shown only when quiet=False (e.g., verbose mode). In quiet=True, runs silently.
    """
    if quiet:
        return fn(*args, **kwargs)

    with Progress(
        TextColumn("[bold cyan]{task.description}"),
        TextColumn("[bright_black]elapsed"),
        TimeElapsedColumn(),
        transient=True,
        console=console,
        redirect_stdout=True,
        redirect_stderr=True,
    ) as progress:
        task = progress.add_task(task_description, total=1)
        result = fn(*args, **kwargs)
        try:
            progress.update(task, completed=1)
        except Exception:
            pass
    return result


def iterate_with_progress(total, iterable):
    results: list[object] = []
    if total <= 0:
        return results
    with build_standard_progress(transient=True) as progress:
        task = progress.add_task("", total=total)
        for item in iterable:
            if item is not None:
                results.append(item)
            progress.advance(task, 1)
        try:
            progress.update(task, completed=progress.tasks[task].total)
        except Exception:
            pass
    return results


def build_standard_progress(*, transient: bool):
    return Progress(
        SpinnerColumn(style="cyan"),
        TextColumn("{task.description}"),
        BarColumn(bar_width=None, complete_style="green", finished_style="green"),
        TaskProgressColumn(),
        TextColumn("[bright_black]elapsed"),
        TimeElapsedColumn(),
        TextColumn("[bright_black]eta"),
        TimeRemainingColumn(),
        transient=transient,
        console=console,
        redirect_stdout=True,
        redirect_stderr=True,
    )


def count_index_items(engine):
    """Count total items to index via the indexing domain surface."""
    return engine.indexing.count_index_items()


def _check_path(path, exists, label, quiet):
    if not exists(Path(path)):
        print_console(f"[red]{label} not found:[/red] {escape(path)}", quiet)
        return False
    return True


def check_file_exists(file_path, quiet=False):
    return _check_path(file_path, Path.is_file, "File", quiet)


def check_dir_exists(dir_path, quiet=False):
    return _check_path(dir_path, Path.is_dir, "Directory", quiet)


def build_pg_backend(args, runtime, embed_model_code, embed_model_docs, quiet=False):
    if not PG_SUPPORTED:
        print_console(
            "[bold red]Postgres backend requested but not installed. Please install with:[/bold red]",
            quiet,
        )
        print_console("  uv pip install '.[postgres]'", quiet, markup=False)
        exit(1)

    connection_string = (
        f"postgresql://{runtime['pg_username']}:{runtime['pg_password']}"
        f"@{runtime['pg_host']}:{int(runtime['pg_port'])}/{runtime['pg_db_name']}"
    )
    return PGVectorStoreImpl(
        connection_string=connection_string,
        project_schema=args.project_schema,
        embed_model_code=embed_model_code,
        embed_model_docs=embed_model_docs,
        embed_dim=runtime["embed_dim"],
        query_config=retriever_query_config(runtime),
        hnsw_kwargs=runtime.get("hnsw_kwargs", {}),
        use_halfvec=bool(runtime.get("pgvector_use_halfvec", False)),
    )


def build_chroma_backend(args, runtime, embed_model_code, embed_model_docs):
    from metis.vector_store.chroma_store import ChromaStore

    return ChromaStore(
        persist_dir=args.chroma_dir,
        embed_model_code=embed_model_code,
        embed_model_docs=embed_model_docs,
        query_config=retriever_query_config(runtime),
    )


def build_qdrant_backend(
    args, runtime, embed_model_code, embed_model_docs, quiet=False
):
    try:
        from metis.vector_store.qdrant_store import QdrantStore
    except ImportError as exc:
        print_console(
            "[bold red]Qdrant backend requested but not installed. Install it with:[/bold red]",
            quiet,
        )
        print_console("  uv pip install '.[qdrant]'", quiet, markup=False)
        raise SystemExit(1) from exc

    return QdrantStore(
        url=args.qdrant_url or os.environ.get("QDRANT_URL") or "http://localhost:6333",
        api_key=os.environ.get("QDRANT_API_KEY"),
        collection_prefix=args.project_schema,
        embed_dim=runtime["embed_dim"],
        embed_model_code=embed_model_code,
        embed_model_docs=embed_model_docs,
        query_config=retriever_query_config(runtime),
    )
