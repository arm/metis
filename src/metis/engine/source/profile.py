# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from collections.abc import Iterator
from collections.abc import Mapping
from dataclasses import dataclass
from dataclasses import field
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType
from typing import Literal

from pydantic import BaseModel
from pydantic import ConfigDict
from pydantic import Field


class ProfiledSourceReference(BaseModel):
    schema_version: Literal[1] = 1
    fingerprint: str = Field(min_length=1)
    compile_commands_path: str = Field(min_length=1)
    compile_commands_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    translation_units: int = Field(ge=0)
    source_views: int = Field(ge=0)
    profiled_files: int = Field(ge=0)
    ambiguous_files: int = Field(ge=0)
    active_line_count: int = Field(ge=0)
    compiler_names: tuple[str, ...] = ()

    model_config = ConfigDict(extra="forbid", frozen=True)


@dataclass(frozen=True, slots=True)
class SourceView:
    raw: bytes
    canonical: bytes
    language: str | None = None


class ProfileFiles(Mapping[str, bytes]):
    """Read individual files on demand, checking both the path and snapshot hash."""

    def __init__(self, root: Path, hashes: Mapping[str, str]):
        self.root = root.resolve()
        self.hashes = MappingProxyType(dict(hashes))

    def __len__(self) -> int:
        return len(self.hashes)

    def __iter__(self) -> Iterator[str]:
        return iter(self.hashes)

    def __contains__(self, key: object) -> bool:
        return key in self.hashes

    def __getitem__(self, key: str) -> bytes:
        return self.read_verified(self.root, key, self.hashes[key])

    @staticmethod
    def write(root: Path, name: str, content: bytes) -> str:
        target = root / name
        if not target.is_relative_to(root) or target.resolve() != target:
            raise ValueError(f"Invalid profiled source path: {name!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(content)
        return sha256(content).hexdigest()

    @staticmethod
    def read_verified(root: Path, key: str, expected: str) -> bytes:
        path = root / key
        try:
            if (
                not path.is_relative_to(root)
                or path.resolve() != path
                or not path.is_file()
            ):
                raise OSError("Invalid profile path")
            content = path.read_bytes()
        except OSError:
            raise RuntimeError(f"Unable to verify profiled source {key!r}") from None
        if sha256(content).hexdigest() != expected:
            raise RuntimeError(f"Profiled source changed after initialization: {key}")
        return content


@dataclass(frozen=True, slots=True)
class ProfiledSourceArtifact:
    reference: ProfiledSourceReference
    languages: frozenset[str]
    raw_sources: Mapping[str, bytes]
    canonical_sources: Mapping[str, bytes]
    source_languages: Mapping[str, str] = field(default_factory=dict)
    temporary_tree: TemporaryDirectory[str] | None = field(
        default=None, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        languages = frozenset(language.strip().lower() for language in self.languages)
        if not languages or "" in languages:
            raise ValueError("Profiled source languages must be non-empty")
        raw_sources = self.raw_sources
        if not isinstance(raw_sources, ProfileFiles):
            raw_sources = MappingProxyType(
                {str(path): bytes(source) for path, source in raw_sources.items()}
            )
        if not self.canonical_sources.keys() <= raw_sources.keys():
            raise ValueError("Canonical source paths require raw snapshots")
        if bool(raw_sources) != bool(self.reference.source_views):
            raise ValueError("Profiled source artifact requires source views")
        source_languages = dict(self.source_languages)
        if (
            not source_languages.keys() <= raw_sources.keys()
            or not set(source_languages.values()) <= languages
        ):
            raise ValueError(
                "Profiled language requires a matching source and language"
            )
        object.__setattr__(self, "source_languages", MappingProxyType(source_languages))
        object.__setattr__(self, "languages", languages)
        object.__setattr__(self, "raw_sources", raw_sources)
        if not isinstance(self.canonical_sources, ProfileFiles):
            # Node-supplied byte mappings use the same verified tree as compiler output.
            folder = TemporaryDirectory(prefix="metis-profile-")
            try:
                tree = Path(folder.name).resolve(strict=True)
                hashes = {
                    name: ProfileFiles.write(tree, name, source)
                    for name, source in self.canonical_sources.items()
                }
                object.__setattr__(
                    self, "canonical_sources", ProfileFiles(tree, hashes)
                )
                object.__setattr__(self, "temporary_tree", folder)
            except BaseException:
                folder.cleanup()
                raise

    @property
    def files(self) -> ProfileFiles:
        assert isinstance(self.canonical_sources, ProfileFiles)
        return self.canonical_sources

    def raw_hash(self, name: str) -> str:
        if isinstance(self.raw_sources, ProfileFiles):
            return self.raw_sources.hashes[name]
        return sha256(self.raw_sources[name]).hexdigest()

    def close(self) -> None:
        if self.temporary_tree is not None:
            self.temporary_tree.cleanup()

    def view_for_path(self, codebase_path: str, path: str) -> SourceView | None:
        relative = self._relative_path(codebase_path, path)
        if relative is None or relative not in self.canonical_sources:
            return None
        return SourceView(
            ProfileFiles.read_verified(
                Path(codebase_path).expanduser().resolve(),
                relative,
                self.raw_hash(relative),
            ),
            self.canonical_sources[relative],
            self.source_languages.get(relative),
        )

    def language_for_path(self, codebase_path: str, path: str) -> str | None:
        relative = self._relative_path(codebase_path, path)
        return self.source_languages.get(relative) if relative is not None else None

    def _relative_path(self, codebase_path: str, path: str) -> str | None:
        root = Path(codebase_path).expanduser().absolute()
        candidate = Path(path)
        candidate = candidate if candidate.is_absolute() else root / candidate
        if candidate.is_relative_to(root):
            relative = candidate.relative_to(root).as_posix()
            # Verify the original key even if a symlink replaced the file.
            if relative in self.raw_sources:
                return relative
        try:
            return candidate.resolve().relative_to(root.resolve()).as_posix()
        except (OSError, ValueError):
            return None
