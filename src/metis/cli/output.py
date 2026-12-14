# SPDX-FileCopyrightText: Copyright 2025-2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

import hashlib
import importlib.metadata
from concurrent.futures import CancelledError
from contextlib import ExitStack
from contextlib import nullcontext
from datetime import datetime
from importlib.resources import files
from pathlib import Path
from tempfile import NamedTemporaryFile
from unicodedata import normalize
from uuid import uuid4

from rich.markup import escape

from metis import runlog
from metis.generated_artifacts import default_results_dir
from metis.generated_artifacts import generated_artifact_publication
from metis.json_io import write_json_atomic
from metis.json_io import JsonSnapshot
from metis.json_io import load_json_object_file
from metis.engine.stages.triage.storage import TriageStore
from metis.sarif.triage import apply_triage_annotations

from .console import pretty_print_reviews
from .console import print_console
from .exporters import export_csv
from .exporters import export_html
from .exporters import export_sarif

try:
    METIS_VERSION = importlib.metadata.version("metis")
except importlib.metadata.PackageNotFoundError:
    METIS_VERSION = "unknown"

REPORT_TEMPLATE = (
    files("metis.cli").joinpath("report_template.html").read_text(encoding="utf-8")
)


def output_format(output_file: str | Path) -> str:
    suffix = Path(output_file).suffix.lower()
    return suffix.removeprefix(".") if suffix in {".html", ".csv", ".sarif"} else "json"


def streaming_output_files(
    paths: dict[str, list[str]], directory: str | Path
) -> dict[str, str]:
    review_needs_json = any(
        output_format(path) != "sarif"
        for stage_paths in paths.values()
        for path in stage_paths
    )
    destinations = {}
    for stage, stage_paths in paths.items():
        formats = (
            ("json",) if stage == "review" and review_needs_json else ("json", "sarif")
        )
        destinations[stage] = next(
            (
                path
                for format_name in formats
                for path in stage_paths
                if output_format(path) == format_name
            ),
            str(Path(directory) / f"{stage}.json"),
        )
    return destinations


def output_path_identity(output_file: str | Path) -> Path:
    """Compare destinations using their filesystem's case and Unicode rules."""
    path = Path(output_file).resolve()
    parent = path.parent
    while not parent.exists():
        parent = parent.parent
    # Volumes on the same host can have different case rules. Probe the actual
    # destination volume; the temporary file is removed before publication.
    with NamedTemporaryFile(prefix=".metis-é-", dir=parent) as probe:
        probe_path = Path(probe.name)
        case_insensitive = probe_path.with_name(probe_path.name.swapcase()).exists()
        normalizes_unicode = probe_path.with_name(
            normalize("NFD", probe_path.name)
        ).exists()
    identity = str(path).casefold() if case_insensitive else str(path)
    return Path(normalize("NFC", identity) if normalizes_unicode else identity)


def generated_results_base(
    prefix: str, suffix: str = "", *, codebase_path: str | Path | None = None
) -> Path:
    """Return a fresh path under the codebase's private results directory."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    name = f"{prefix}_{timestamp}_{uuid4().hex}{suffix}"
    if Path(name).name != name:
        raise ValueError("Generated report names must not contain directories")
    return default_results_dir(codebase_path) / name


def output_files_for_formats(
    output_files: list[str] | None,
    formats: tuple[str, ...],
    *,
    command: str,
    generated_output: bool = False,
    reserved_paths: set[Path] | None = None,
    fallback_base: Path | None = None,
    codebase_path: str | Path | None = None,
    generated_bases: dict[str, str] | None = None,
) -> list[str]:
    def generated_base() -> Path:
        # Planning and publication must agree on the same generated destination.
        if generated_bases is not None and command in generated_bases:
            return Path(generated_bases[command])
        path = generated_results_base(command, codebase_path=codebase_path)
        if generated_bases is not None:
            generated_bases[command] = str(path)
        return path

    configured = tuple(dict.fromkeys(formats))
    provided = list(output_files or ())
    base = Path(provided[0]) if provided else generated_base()

    selected = [] if generated_output else provided
    selected_paths = {output_path_identity(path) for path in selected}
    if len(selected_paths) != len(selected):
        raise ValueError("Output paths must be unique")
    reserved = {output_path_identity(path) for path in reserved_paths or set()}
    if selected_paths & reserved:
        raise ValueError("Output paths for graph stages must be distinct")
    selected_formats = set()
    for path in selected:
        format_name = output_format(path)
        if format_name not in configured:
            raise ValueError(f"Execution graph did not request {format_name} output")
        selected_formats.add(format_name)

    for format_name in configured:
        if format_name in selected_formats:
            continue
        candidate = base.with_suffix(f".{format_name}")
        identity = output_path_identity(candidate)
        if identity in reserved:
            if fallback_base is None:
                fallback_base = generated_base()
            candidate = fallback_base.with_suffix(f".{format_name}")
            identity = output_path_identity(candidate)
        if identity in reserved or identity in selected_paths:
            raise ValueError("Output paths for graph stages must be distinct")
        selected.append(str(candidate))
        selected_paths.add(identity)
    return selected


def graph_output_files(
    output_files,
    outputs,
    quiet=False,
    *,
    generated_output=False,
    partial=False,
    generated_bases=None,
    planned=False,
    codebase_path=None,
):
    """Plan declared destinations before execution or select validated reports afterwards."""
    review = outputs.get("review", {})
    triage_result = outputs.get("triage", {})
    if planned:
        triage_available = "triage" in outputs
    else:
        triage_path = triage_result.get("sarif_path", triage_result.get("json_path"))
        triage_available = triage_result.get("sarif", triage_path) is not None

    def review_available(name):
        if planned:
            return "review" in outputs
        if name == "sarif":
            return (
                review.get("sarif") is not None
                or review.get("sarif_path", review.get("json_path")) is not None
            )
        return review.get("findings", review.get("json_path")) is not None

    review_formats = tuple(review.get("formats", ()))
    triage_formats = tuple(triage_result.get("formats", ()))
    if partial:
        review_formats = tuple(
            name for name in review_formats if review_available(name)
        )
        if not triage_available:
            triage_formats = ()
    review_filename = review.get("filename")
    triage_filename = triage_result.get("filename")
    explicit_output = bool(output_files) and not generated_output
    if (
        not explicit_output
        and review_formats
        and triage_formats
        and review_filename is not None
        and triage_filename is not None
    ):
        review_paths = {
            output_path_identity(Path(review_filename).with_suffix(f".{fmt}"))
            for fmt in review_formats
        }
        triage_paths = {
            output_path_identity(Path(triage_filename).with_suffix(f".{fmt}"))
            for fmt in triage_formats
        }
        if review_paths & triage_paths:
            raise ValueError("Output paths for graph stages must be distinct")
    review_files: list[str] = []
    triage_files: list[str] = []
    explicit_files = output_files if explicit_output else ()
    for path in explicit_files:
        format_name = output_format(path)
        if format_name in triage_formats:
            triage_files.append(path)
        elif format_name in review_formats:
            review_files.append(path)
        elif triage_available:
            triage_formats = (*triage_formats, format_name)
            triage_files.append(path)
        elif review_available(format_name):
            review_formats = (*review_formats, format_name)
            review_files.append(path)
        elif partial:
            print_console(
                f"[yellow]No validated {format_name} output available for "
                f"{escape(str(path))}.[/yellow]",
                quiet,
            )
        else:
            raise ValueError(f"Execution graph did not produce {format_name} output")

    if triage_formats and not triage_available:
        raise ValueError("Execution graph did not produce triage results")
    if not all(review_available(name) for name in review_formats):
        raise ValueError("Execution graph did not produce review results")
    stage_files = {"review": review_files, "triage": triage_files}
    for stage, formats, filename, other in (
        ("triage", triage_formats, triage_filename, "review"),
        ("review", review_formats, review_filename, "triage"),
    ):
        if not formats:
            continue
        selected = stage_files[stage]
        generated = not selected
        if not explicit_output and filename is not None:
            selected = [filename]
        elif not explicit_output and output_files:
            base = Path(output_files[0])
            stem = base.stem.removeprefix("graph_")
            selected = [str(base.with_name(f"graph_{stage}_{stem}"))]
        stage_files[stage] = output_files_for_formats(
            selected,
            formats,
            command=f"graph_{stage}",
            generated_output=generated,
            reserved_paths={Path(path) for path in stage_files[other]},
            codebase_path=codebase_path,
            generated_bases=generated_bases,
        )
    return stage_files


def save_graph_outputs(
    output_files,
    outputs,
    quiet=False,
    *,
    generated_output=False,
    partial=False,
    triage_from_review=False,
    generated_bases=None,
    codebase_path=None,
    pending_error=None,
    command="graph",
):
    try:
        review = outputs.get("review", {})
        if command == "review":
            generated_output = generated_output or not output_files
            if generated_output and review.get("filename") is None and output_files:
                review = {**review, "filename": output_files[0]}
                outputs = {**outputs, "review": review}
        findings = review.get("findings")
        paths = graph_output_files(
            output_files,
            outputs,
            quiet,
            generated_output=generated_output,
            partial=partial or pending_error is not None,
            generated_bases=generated_bases,
            codebase_path=codebase_path,
        )
        if command == "review":
            display = findings
            if display is None:
                display = review.get("json_path", review.get("sarif_path"))
            if display is not None:
                pretty_print_reviews(display, quiet)
        for stage in ("review", "triage"):
            if not paths[stage]:
                continue
            values = outputs[stage]
            data = values.get("findings")
            if stage == "triage" and triage_from_review:
                data = findings
            save_output(
                paths[stage],
                data if data is not None else values.get("sarif"),
                quiet,
                sarif_payload=values.get("sarif"),
                codebase_path=codebase_path,
                sarif_path=values.get("sarif_path"),
                json_path=values.get("json_path"),
                read_source=not (stage == "triage" and "json_path" in values),
            )
    except CancelledError:
        raise
    except Exception as save_error:
        if pending_error is None:
            raise
        if command == "graph":
            print_console(
                f"[red]Unable to save partial outputs: {escape(str(save_error))}[/red]",
                quiet,
            )
        else:
            description = (
                "completed review" if command == "review" else "partial triage"
            )
            pending_error.add_note(
                f"Saving {description} output also failed: {save_error}"
            )
    if pending_error is not None:
        raise pending_error
    return paths


def _record_output_artifact(path: str | Path, format_name: str) -> None:
    output_path = Path(path).resolve()
    with output_path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    runlog.event(
        "artifact.written",
        {
            "kind": "output_file",
            "format": format_name,
            "path": str(output_path),
            "bytes": output_path.stat().st_size,
            "sha256": digest,
        },
    )


def save_output(
    output_files,
    data,
    quiet=False,
    sarif_payload=None,
    *,
    codebase_path: str | Path | None = None,
    sarif_path: str | Path | None = None,
    json_path: str | Path | None = None,
    read_source: bool = True,
):
    if not output_files:
        return

    files = (
        [output_files] if isinstance(output_files, (str, Path)) else list(output_files)
    )
    json_payload = apply_triage_annotations(data, sarif_payload)
    source_path = json_path if json_path is not None else sarif_path

    def report_data():
        return (
            load_json_object_file(source_path)
            if source_path is not None
            else json_payload
        )

    with ExitStack() as stack:
        snapshot = None
        for file_entry in files:
            output_path = Path(file_entry)
            format_name = output_format(output_path)
            with (
                generated_artifact_publication(codebase_path, output_path)
                if source_path is None or format_name in {"html", "csv"}
                else nullcontext()
            ):
                if format_name == "html":
                    export_html(
                        report_data(), output_path, REPORT_TEMPLATE, METIS_VERSION
                    )
                elif format_name == "csv":
                    export_csv(report_data(), output_path)
                elif json_path is not None and format_name == "sarif":
                    with TriageStore(json_path, codebase_path=codebase_path) as store:
                        store.publish(output_path, read_source=read_source)
                elif source_path is not None:
                    publication = generated_artifact_publication(
                        codebase_path, output_path
                    )
                    if Path(source_path).absolute() == output_path.absolute():
                        # The engine already wrote this destination. Register it without copying.
                        with publication:
                            pass
                    else:
                        if snapshot is None:
                            snapshot = stack.enter_context(JsonSnapshot(source_path))
                        snapshot.write(output_path, publication=publication)
                elif format_name == "sarif":
                    _, sarif_payload = export_sarif(data, output_path, sarif_payload)
                else:
                    output_path.parent.mkdir(parents=True, exist_ok=True)
                    write_json_atomic(output_path, json_payload, indent=4)
                _record_output_artifact(output_path, format_name)
                label = (
                    "Results"
                    if format_name == "json"
                    else f"{format_name.upper()} report"
                )
                print_console(
                    f"[blue]{label} saved to {escape(str(output_path))}[/blue]",
                    quiet,
                )
