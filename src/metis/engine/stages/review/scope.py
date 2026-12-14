# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path

import unidiff

from metis.engine.diff_utils import patch_paths
from metis.engine.repository import EngineRepository
from metis.source_visibility import SourceVisibility

from .models import ReviewCommand


def patch_entries(patch_file: str, visibility: SourceVisibility):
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
        before, after = patch_paths(entry)
        if before != after and visibility.resolve(visibility.root / before) is None:
            continue
        yield index, entry, after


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
