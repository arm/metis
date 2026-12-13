# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

"""Read compile_commands.json and normalize its recorded compiler commands."""

from __future__ import annotations

import hashlib
import os
import shlex
import shutil
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from metis.engine.concurrency import _cancellation_checkpoint
from metis.json_io import JsonSnapshot


@dataclass(frozen=True, slots=True)
class CompilationUnit:
    directory: Path
    source: Path
    argv: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class CompilationDatabase:
    path: Path
    sha256: str
    units: tuple[CompilationUnit, ...]


def load_compilation_database(
    *,
    codebase_path: str,
    compile_commands_path: str,
    include_source: Callable[[str], bool] | None = None,
    selected_sources: frozenset[Path] | None = None,
) -> CompilationDatabase:
    root = Path(codebase_path).expanduser().resolve()
    path = (root / Path(compile_commands_path).expanduser()).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Compilation database does not exist: {path}")
    try:
        snapshot = JsonSnapshot(path)
    except ValueError as exc:
        raise ValueError(f"Invalid compilation database {path}: {exc}") from exc

    units = []
    has_entries = False
    with snapshot:
        # Hash exactly the validated bytes used for selection, even if a build restarts.
        with snapshot.path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        for (index,), item in snapshot.items((None,)):
            _cancellation_checkpoint()
            has_entries = True
            unit = _load_unit(
                item,
                index=index,
                database=path,
                include_source=include_source,
                selected_sources=selected_sources,
            )
            if unit is not None:
                units.append(unit)
    if not has_entries:
        raise ValueError("Compilation database must contain a non-empty JSON array")
    return CompilationDatabase(path, digest, tuple(units))


def _load_unit(
    raw: object,
    *,
    index: int,
    database: Path,
    include_source: Callable[[str], bool] | None,
    selected_sources: frozenset[Path] | None,
) -> CompilationUnit | None:
    if not isinstance(raw, dict):
        raise TypeError(f"Compilation database entry {index} must be an object")
    directory_value = raw.get("directory")
    file_value = raw.get("file")
    if not isinstance(file_value, str) or not file_value.strip():
        raise ValueError(f"Compilation database entry {index} has no file")
    if include_source is not None and not include_source(file_value):
        return None
    if not isinstance(directory_value, str) or not directory_value.strip():
        raise ValueError(f"Compilation database entry {index} has no directory")

    directory = (database.parent / Path(directory_value).expanduser()).resolve()
    source = (directory / Path(file_value).expanduser()).resolve()
    if selected_sources is not None and source not in selected_sources:
        return None
    if not directory.is_dir():
        raise FileNotFoundError(
            f"Compilation database entry {index} directory does not exist: {directory}"
        )
    if not source.is_file():
        raise FileNotFoundError(
            f"Compilation database entry {index} source does not exist: {source}"
        )

    argv = _entry_arguments(raw, index)
    return CompilationUnit(
        directory,
        source,
        (_resolve_executable(argv[0], directory), *argv[1:]),
    )


def _entry_arguments(entry: dict[str, object], index: int) -> tuple[str, ...]:
    arguments = entry.get("arguments")
    if "arguments" not in entry:
        command = entry.get("command")
        if not isinstance(command, str) or not command.strip():
            raise ValueError(
                f"Compilation database entry {index} requires arguments or command"
            )
        try:
            arguments = shlex.split(command, posix=os.name != "nt")
        except ValueError as exc:
            raise ValueError(
                f"Compilation database entry {index} has an invalid command"
            ) from exc
    if (
        not isinstance(arguments, list)
        or not arguments
        or not all(isinstance(arg, str) and "\0" not in arg for arg in arguments)
        or not arguments[0].strip()
    ):
        raise ValueError(f"Compilation database entry {index} has invalid arguments")
    return tuple(arguments)


def _resolve_executable(value: str, directory: Path) -> str:
    if os.path.dirname(value):
        # Drivers select their target and language from the invoked symlink name.
        candidate = directory / Path(value).expanduser()
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise FileNotFoundError(f"Compiler is not executable: {candidate}")
        return str(candidate)
    search_path = os.pathsep.join(str(directory / path) for path in os.get_exec_path())
    resolved = shutil.which(value, path=search_path)
    if resolved is None:
        raise FileNotFoundError(f"Compiler is not available on PATH: {value}")
    return resolved
