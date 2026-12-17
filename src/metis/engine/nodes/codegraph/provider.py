# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Mapping
from concurrent.futures import CancelledError
from importlib import metadata

from metis.engine.codegraph import CodeGraph
from metis.engine.codegraph import CodeGraphDiagnostic
from metis.engine.codegraph import CodeGraphProvider
from metis.engine.codegraph import CodeGraphProviderContext
from metis.engine.codegraph import CodeGraphProviderFactory
from metis.engine.codegraph import CodeGraphResult
from metis.engine.codegraph.provider import DIAGNOSTIC_ADAPTER

CODEGRAPH_PROVIDER_ENTRY_POINT_GROUP = "metis.codegraph_providers"


def discover_provider_factories(
    builtins: Mapping[str, CodeGraphProviderFactory] | None = None,
) -> Mapping[str, CodeGraphProviderFactory]:
    factories = {
        normalize_provider_name(name): factory
        for name, factory in (builtins or {}).items()
    }
    entry_points = metadata.entry_points().select(
        group=CODEGRAPH_PROVIDER_ENTRY_POINT_GROUP
    )
    for entry_point in entry_points:
        key = normalize_provider_name(entry_point.name)
        if key in factories:
            raise ValueError(
                f"CodeGraph provider factory already registered for: {key}"
            )
        factories[key] = _lazy_entry_point_factory(key, entry_point)
    return factories


def normalize_provider_name(name: str) -> str:
    key = str(name).strip().lower()
    if not key:
        raise ValueError("CodeGraph provider name must not be empty")
    return key


def _lazy_entry_point_factory(
    name: str,
    entry_point: metadata.EntryPoint,
) -> CodeGraphProviderFactory:
    def create(context: CodeGraphProviderContext) -> CodeGraphProvider:
        factory = entry_point.load()
        if not callable(factory):
            raise TypeError(f"CodeGraph provider factory {name!r} is not callable")
        return factory(context)

    setattr(
        create,
        "__metis_cache_identity__",
        entry_point_cache_identity(entry_point),
    )
    return create


def entry_point_cache_identity(entry_point: metadata.EntryPoint) -> str:
    distribution = getattr(entry_point, "dist", None)
    version = str(getattr(distribution, "version", "") or "")
    value = str(getattr(entry_point, "value", "") or entry_point.name)
    return f"{value}@{version}"


def build_provider_graph(
    provider_name: str,
    provider: CodeGraphProvider,
    requested_files: tuple[str, ...],
    progress_callback: Callable[[dict[str, object]], None],
    *,
    codebase_path: str,
) -> CodeGraphResult:
    """Invoke one provider and validate its full result before merging it."""
    try:
        result = provider.build_graph(
            codebase_path=codebase_path,
            files=requested_files,
            progress_callback=progress_callback,
        )
    except CancelledError:
        raise
    except Exception as exc:
        raise RuntimeError(
            f"CodeGraph provider {provider_name!r} failed: {exc}"
        ) from exc
    if (
        not isinstance(result, CodeGraphResult)
        or not isinstance(result.graph, CodeGraph)
        or not isinstance(result.processed_files, tuple)
        or not all(isinstance(path, str) for path in result.processed_files)
        or not isinstance(result.diagnostics, tuple)
        or not isinstance(result.failed_files, tuple)
        or not all(isinstance(path, str) for path in result.failed_files)
    ):
        raise RuntimeError(
            f"CodeGraph provider {provider_name!r} returned an invalid result"
        )
    error_files: set[str] = set()
    for diagnostic in result.diagnostics:
        if not isinstance(diagnostic, CodeGraphDiagnostic):
            raise RuntimeError(
                f"CodeGraph provider {provider_name!r} returned an invalid diagnostic"
            )
        try:
            # Existing dataclass instances skip field checks; validate the stored shape.
            DIAGNOSTIC_ADAPTER.validate_json(
                DIAGNOSTIC_ADAPTER.dump_json(diagnostic, warnings="error"), strict=True
            )
        except ValueError as exc:
            raise RuntimeError(
                f"CodeGraph provider {provider_name!r} returned an invalid diagnostic: {exc}"
            ) from exc
        if diagnostic.severity == "error":
            error_files.add(diagnostic.file_path)
    processed = set(result.processed_files)
    failed = set(result.failed_files)
    requested = set(requested_files)
    if processed & failed or processed | failed != requested:
        raise RuntimeError(
            f"CodeGraph provider {provider_name!r} returned invalid file coverage"
        )
    if error_files != failed:
        raise RuntimeError(
            f"CodeGraph provider {provider_name!r} returned invalid failure diagnostics"
        )
    try:
        result.graph.validate_for_files(
            result.processed_files,
            codebase_path=codebase_path,
        )
    except ValueError as exc:
        raise RuntimeError(
            f"CodeGraph provider {provider_name!r} returned an invalid graph: {exc}"
        ) from exc
    return result
