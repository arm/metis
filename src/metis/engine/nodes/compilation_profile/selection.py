# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

"""Select the translation units needed for a focused review."""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import replace
from pathlib import Path

from metis.engine.concurrency import _cancellation_checkpoint
from metis.engine.repository import EngineRepository
from metis.engine.stages.review.scope import patch_entries
from metis.engine.stages.review.scope import select_review_targets

from .compiler import CompilerCommand
from .database import CompilationDatabase
from .database import CompilationUnit
from .database import load_compilation_database

_MAX_DEPENDENCY_BYTES = 8 * 1024 * 1024


def _dependencies(
    unit: CompilationUnit, path: Path, database_time: int
) -> set[Path] | None:
    """Trust only a current single Make rule, with optional -MP phony targets."""
    if not path.is_file() or path.is_symlink():
        return None
    stamp = path.stat().st_mtime_ns
    if stamp < database_time:
        return None
    with path.open("rb") as stream:
        raw = stream.read(_MAX_DEPENDENCY_BYTES + 1)
    if len(raw) > _MAX_DEPENDENCY_BYTES:
        return None
    text = os.fsdecode(raw).replace("\\\r\n", " ").replace("\\\n", " ")
    # Accept backslash-escaped spaces, but no Make expressions or shell quoting.
    if re.search(r"""[$#'"\x00]|\\(?![ \t])""", text):
        return None
    rules = text.strip().splitlines()
    if not rules or rules[0].count(":") != 1 or rules[0].startswith(":"):
        return None
    inputs = set(shlex.split(rules[0].partition(":")[2]))
    for row in rules[1:]:
        if not row.strip():
            continue
        name, separator, rest = row.partition(":")
        if not separator or rest.strip() or name.replace("\\ ", " ") not in inputs:
            return None
    dependencies = {(unit.directory / name).resolve() for name in inputs}
    if unit.source not in dependencies or any(
        not p.is_file() or p.stat().st_mtime_ns > stamp for p in dependencies
    ):
        return None
    return dependencies


def _select_owners(
    database: CompilationDatabase, targets: frozenset[Path]
) -> CompilationDatabase:
    # Missing owners could turn an ambiguous header into an apparently safe view.
    selected = []
    covered: set[Path] = set()
    seen: set[Path] = set()
    try:
        database_time = database.path.stat().st_mtime_ns
        for unit in database.units:
            _cancellation_checkpoint()
            path = CompilerCommand.from_unit(unit).dependency_path
            if path is None:
                return database
            resolved = path.resolve()
            if resolved in seen:
                return database
            seen.add(resolved)
            dependencies = _dependencies(unit, path, database_time)
            if dependencies is None:
                return database
            if matches := targets.intersection(dependencies):
                selected.append(unit)
                covered.update(matches)
    except (OSError, ValueError):
        return database
    if covered != targets:
        return database
    return replace(database, units=tuple(selected))


def review_database(
    repository: EngineRepository, root: Path, path: str, *, full_profile: bool
) -> tuple[CompilationDatabase, frozenset[Path] | None]:
    request = repository.review_request
    targets = None
    if not full_profile and request is not None and request.mode != "code":
        visibility = repository.source_visibility()
        if request.mode == "patch":
            targets = frozenset(
                target.resolve()
                for _, entry, name in patch_entries(str(request.target), visibility)
                if entry.added
                and (target := visibility.resolve(root / name)) is not None
                and repository.get_plugin_for_path(name) is not None
            )
        else:
            targets = frozenset(
                visibility.require(name).resolve()
                for name in select_review_targets(repository, request)
            )
    direct = targets is not None and all(
        repository.get_language_name_for_path(str(name)) in {"c", "cpp"}
        and repository.has_language_file_role(str(name), "source")
        for name in targets
    )
    database = load_compilation_database(
        codebase_path=str(root),
        compile_commands_path=path,
        include_source=lambda name: (
            repository.get_language_name_for_path(name) in {"c", "cpp"}
        ),
        selected_sources=targets if direct else None,
    )
    if not direct and not database.units:
        raise ValueError("Compilation database contains no C/C++ units")
    if targets is not None and not direct:
        database = _select_owners(database, targets)
    return database, targets
