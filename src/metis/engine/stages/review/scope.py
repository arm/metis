# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

import os
from codecs import escape_decode
from pathlib import Path

import unidiff

from metis.engine.repository import EngineRepository

from .models import ReviewCommand


def patch_entries(patch_file: str):
    """Use the same changed-file inventory for initialization and patch review."""
    patch_text = Path(patch_file).read_text(encoding="utf-8")
    diff = unidiff.PatchSet.from_string(patch_text)
    if patch_text.strip() and not diff:
        raise ValueError("Patch file contains no file changes")
    for index, entry in enumerate(diff):
        if (
            entry.is_removed_file
            or entry.is_binary_file
            or not (entry.added or entry.removed)
        ):
            continue
        path = entry.path
        if path.startswith('"') and path.endswith('"'):
            path = os.fsdecode(escape_decode(os.fsencode(path[1:-1]))[0])
        yield index, entry, path


def select_review_targets(
    repository: EngineRepository,
    command: ReviewCommand,
) -> tuple[str, ...]:
    if command.mode == "code":
        return tuple(
            repository.get_code_files(
                include_suffixed_sources=True,
                dir_path=None,
            )
        )
    if command.mode == "dir":
        return tuple(
            repository.get_code_files(
                include_suffixed_sources=True,
                dir_path=command.target,
            )
        )
    if command.mode == "file":
        return (str(command.target),)
    raise ValueError(f"Review mode {command.mode!r} does not select source files")
