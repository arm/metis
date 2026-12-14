# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

"""Repository source rules shared with the standalone navigation worker."""

import os
from pathlib import Path

import pathspec

from metis.generated_artifacts import generated_artifact_paths
from metis.utils import resolve_path_within_root


def file_identity(path: Path) -> tuple[int, int] | None:
    try:
        metadata = path.stat()
    except OSError:
        return None
    return metadata.st_dev, metadata.st_ino


class _ExcludedSource(ValueError):
    pass


class SourceVisibility:
    """One inventory's exclusions. Review path filters are applied separately."""

    def __init__(
        self,
        root: str | Path,
        patterns: tuple[str, ...] = (),
        *,
        spec: pathspec.GitIgnoreSpec | None = None,
        timeout_seconds: float = 5.0,
    ):
        self.root = Path(root).absolute()
        self._resolved_root = self.root.resolve()
        self._entries: dict[Path, set[str]] = {}
        self.patterns = patterns
        self.spec = spec
        if spec is None and patterns:
            self.spec = pathspec.GitIgnoreSpec.from_lines(patterns, backend="simple")
        self.artifacts = generated_artifact_paths(
            self.root, timeout_seconds=timeout_seconds
        )
        self.artifact_ids = {
            identity
            for path in self.artifacts
            if (identity := file_identity(path)) is not None
        }
        state = self.root / ".metis"
        self.state = state.resolve()
        self.state_id = file_identity(state) if state.is_symlink() else None

    def ignored(self, relative_name: str) -> bool:
        return bool(self.spec and self.spec.match_file(relative_name))

    def has_entry(self, path: Path) -> bool:
        parent = path.parent
        if parent not in self._entries:
            self._entries[parent] = set(os.listdir(parent))
        return path.name in self._entries[parent]

    def _check_spelling(self, relative: Path) -> None:
        # Case-insensitive filesystems preserve caller spelling in Path.resolve().
        candidate = self.root
        for part in relative.parts:
            candidate /= part
            if not self.has_entry(candidate):
                if candidate.exists():
                    raise ValueError("Use the on-disk path spelling for source files")
                break

    def resolve(self, path: str | Path) -> Path | None:
        """Skip excluded inventory entries but reject paths outside the root."""
        candidate = Path(path)
        if (
            self.spec
            and candidate.is_relative_to(self.root)
            and ".." not in candidate.parts
            and candidate != self.root
            and self.ignored(candidate.relative_to(self.root).as_posix())
        ):
            return None
        try:
            return self.require(path)
        except _ExcludedSource:
            return None

    def require(self, path: str | Path) -> Path:
        """Reject explicit requests for excluded sources."""
        logical = resolve_path_within_root(self.root, path, preserve_aliases=True)
        resolved = logical.resolve()
        relative = logical.relative_to(self.root)
        actual = resolved.relative_to(self._resolved_root)
        if (
            any(
                part.casefold() == ".metis" for part in (*relative.parts, *actual.parts)
            )
            or resolved.is_relative_to(self.state)
            or (
                self.state_id is not None
                and any(
                    file_identity(parent) == self.state_id
                    for parent in (resolved, *resolved.parents)
                )
            )
        ):
            raise _ExcludedSource("Metis state is not source evidence")
        if resolved in self.artifacts or (
            self.artifact_ids and file_identity(resolved) in self.artifact_ids
        ):
            raise _ExcludedSource("Generated Metis artifacts are not source evidence")
        if relative.parts and (
            self.ignored(relative.as_posix())
            or (relative != actual and self.ignored(actual.as_posix()))
        ):
            raise _ExcludedSource("Source excluded by .metisignore")
        if self.spec:
            self._check_spelling(relative)
            if actual != relative:
                self._check_spelling(actual)
        return logical
