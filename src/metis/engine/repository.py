# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING

import pathspec
from llama_index.core.node_parser import SentenceSplitter

from metis.source_visibility import SourceVisibility
from metis.utils import read_file_content
from metis.utils import resolve_path_within_root

from .runtime import EngineConfig
from .runtime import EngineState
from .source import ProfiledSourceArtifact
from .source import SourceView
from .source.profile import ProfileFiles

if TYPE_CHECKING:
    from .stages.review.models import ReviewCommand


def _matches_suffix_pattern(name: str, pattern: str) -> bool:
    if "*" not in pattern:
        return name.endswith(pattern)
    if pattern.count("*") != 1 or not pattern.endswith("*"):
        return False
    return pattern[:-1] in name


@dataclass(slots=True)
class _SourceScope:
    request: ReviewCommand | None = None
    profile: ProfiledSourceArtifact | None = None
    rules: tuple[tuple[str, ...], pathspec.GitIgnoreSpec | None] | None = None
    guidance: str | None = None


class EngineRepository:
    def __init__(
        self,
        config: EngineConfig,
        state: EngineState,
        *,
        load_repository_prompt: bool = False,
    ):
        self._load_repository_prompt = load_repository_prompt
        self._config = config
        self._state = state
        self._metisignore_lock = Lock()
        self._review_path_specs: dict[
            str, tuple[tuple[str, ...], pathspec.GitIgnoreSpec]
        ] = {}
        self._review_path_lock = Lock()
        self._installed = _SourceScope()
        self._sources = ContextVar("metis_sources", default=self._installed)

    @contextmanager
    def source_scope(self, request: ReviewCommand | None) -> Iterator[None]:
        # Node and job threads inherit this execution's mutable slot via copy_context.
        scope = _SourceScope(request)
        token = self._sources.set(scope)
        try:
            if (
                request is not None
                and self._load_repository_prompt
                and self._config.custom_prompt_text is None
            ):
                prompt = self.source_visibility().resolve(".metis.md")
                if prompt is not None and prompt.is_file():
                    scope.guidance = read_file_content(str(prompt))
            yield
        finally:
            self._sources.reset(token)
            if scope.profile is not None:
                scope.profile.close()

    @property
    def custom_prompt_text(self) -> str | None:
        return self._sources.get().guidance or self._config.custom_prompt_text

    @property
    def review_request(self) -> ReviewCommand | None:
        return self._sources.get().request

    def install_profiled_source(self, artifact: ProfiledSourceArtifact) -> None:
        if (
            isinstance(artifact.raw_sources, ProfileFiles)
            and artifact.raw_sources.root != Path(self._config.codebase_path).resolve()
        ):
            raise ValueError("Profiled source belongs to a different codebase")
        scope = self._sources.get()
        previous, scope.profile = scope.profile, artifact
        if previous is not None and previous is not artifact:
            previous.close()

    def close(self) -> None:
        scope = self._sources.get()
        if scope.profile is not None:
            scope.profile.close()
            scope.profile = None

    @property
    def profiled_source(self) -> ProfiledSourceArtifact | None:
        return self._sources.get().profile or self._installed.profile

    @property
    def profiled_source_fingerprint(self) -> str | None:
        artifact = self.profiled_source
        return artifact.reference.fingerprint if artifact is not None else None

    def source_view_for_path(
        self, path: str, *, require_language_match: bool = True
    ) -> SourceView | None:
        """Only an absent profile permits callers to fall back to the filesystem."""
        artifact = self.profiled_source
        if artifact is None:
            return None
        view = artifact.view_for_path(self._config.codebase_path, path)
        if view is None or (
            require_language_match
            and self.get_language_name_for_path(path) not in artifact.languages
        ):
            return SourceView(b"", b"")
        return view

    def source_profile_applies_to_path(self, path: str) -> bool:
        artifact = self.profiled_source
        return (
            artifact is not None
            and self.get_language_name_for_path(path) in artifact.languages
        )

    def analysis_source_for_path(self, path: str) -> bytes | None:
        view = self.source_view_for_path(path)
        return view.canonical if view is not None else None

    def get_plugin_for_extension(self, extension):
        registry = self._config.language_registry
        if registry is not None:
            return registry.get_plugin_for_extension(extension)
        return self._config.ext_plugin_map.get(extension.lower())

    def get_plugin_for_path(self, path: str):
        registry = self._config.language_registry
        if registry is not None:
            return registry.get_plugin_for_path(path)
        ext = os.path.splitext(path)[1].lower()
        plugin = self.get_plugin_for_extension(ext)
        if plugin is not None:
            return plugin

        name = os.path.basename(path).lower()
        for pattern, plugin in self._config.ext_pattern_plugin_map:
            if _matches_suffix_pattern(name, pattern):
                return plugin
        return None

    def get_language_name_for_path(self, path: str) -> str | None:
        if (profile := self.profiled_source) is not None:
            language = profile.language_for_path(self._config.codebase_path, path)
            if language is not None:
                return language
        registry = self._config.language_registry
        if registry is not None:
            return registry.language_name_for_path(path)
        plugin = self.get_plugin_for_path(path)
        if plugin is None:
            return None
        return str(getattr(plugin, "get_name", lambda: "")() or "").lower() or None

    def has_language_file_role(self, path: str, role: str) -> bool:
        registry = self._config.language_registry
        if registry is None:
            return False
        manifest = registry.get_manifest_for_path(path)
        if manifest is None:
            return False
        extension = os.path.splitext(str(path or ""))[1].lower()
        role_extensions = getattr(manifest, f"{role}_extensions", ())
        return extension in role_extensions

    def get_codegraph_registration(self, path: str) -> str | None:
        registry = self._config.language_registry
        if registry is None:
            return None
        return registry.codegraph_registration_for_path(path)

    def get_all_supported_code_extensions(self):
        registry = self._config.language_registry
        if registry is not None:
            return registry.supported_code_extensions()
        return sorted(self._config.code_exts)

    def get_splitter_cached(self, plugin):
        key = plugin.get_name()
        if key in self._state.splitter_cache:
            return self._state.splitter_cache[key]
        splitter = plugin.get_splitter()
        self._state.splitter_cache[key] = splitter
        return splitter

    def get_doc_splitter(self):
        if self._state.doc_splitter is None:
            self._state.doc_splitter = SentenceSplitter(
                chunk_size=self._config.doc_chunk_size,
                chunk_overlap=self._config.doc_chunk_overlap,
            )
        return self._state.doc_splitter

    def rel_to_base(self, path):
        base_path = os.path.abspath(self._config.codebase_path)
        return base_path, os.path.relpath(path, base_path)

    def resolve_metisignore_path(self) -> str | None:
        metisignore_file = getattr(self._config, "metisignore_file", None)
        if not metisignore_file:
            return None
        if os.path.isabs(metisignore_file):
            return metisignore_file
        root = Path(self._config.codebase_path).absolute()
        return str(resolve_path_within_root(root, root / metisignore_file))

    def normalize_match_path(self, path: str) -> str:
        base_path = os.path.abspath(self._config.codebase_path)
        if os.path.isabs(path):
            abs_path = os.path.abspath(path)
            try:
                if os.path.commonpath([base_path, abs_path]) == base_path:
                    return os.path.relpath(abs_path, base_path)
            except ValueError:
                return os.path.normpath(path)
        return os.path.normpath(path)

    def is_metisignored(
        self, path: str, spec: pathspec.GitIgnoreSpec | None = None
    ) -> bool:
        if spec is None:
            spec = self.load_metisignore()
        return bool(spec and spec.match_file(self.normalize_match_path(path)))

    def load_metisignore(self) -> pathspec.GitIgnoreSpec | None:
        return self._ignore_rules()[1]

    def _ignore_patterns(self) -> tuple[str, ...] | None:
        path = self.resolve_metisignore_path()
        if path is None:
            return None
        try:
            if not os.path.isfile(path) and os.path.exists(path):
                raise ValueError("Metis ignore rules must be a regular file")
            with open(path, encoding="utf-8") as rules:
                return tuple(rules)
        except FileNotFoundError:
            return None

    def _ignore_rules(
        self, *, refresh: bool = False
    ) -> tuple[tuple[str, ...], pathspec.GitIgnoreSpec | None]:
        scope = self._sources.get()
        if refresh or scope.rules is None:
            with self._metisignore_lock:
                if refresh or scope.rules is None:
                    patterns = self._ignore_patterns()
                    spec = (
                        self._review_path_spec("ignore", patterns)
                        if patterns is not None
                        else None
                    )
                    scope.rules = (patterns or (), spec)
        return scope.rules

    def source_visibility(self, *, timeout_seconds: float = 5.0) -> SourceVisibility:
        # A previous stage may have published a report or created source files.
        patterns, spec = self._ignore_rules(
            refresh=self._sources.get() is self._installed
        )
        return SourceVisibility(
            self._config.codebase_path,
            patterns,
            spec=spec,
            timeout_seconds=timeout_seconds,
        )

    def handle_discovery_error(
        self, error: OSError, *, discovery_root: str | None = None
    ) -> None:
        metisignore_spec = self.load_metisignore()
        path = error.filename
        if path and discovery_root is not None:
            path = os.path.relpath(path, discovery_root)
        if (
            metisignore_spec
            and path
            and metisignore_spec.match_file(self.normalize_match_path(path) + "/")
            and not any(
                pattern.include is False for pattern in metisignore_spec.patterns
            )
        ):
            return
        raise error

    def get_code_files(
        self,
        *,
        include_suffixed_sources: bool = False,
        dir_path: str | None = None,
        apply_review_filters: bool = True,
    ):
        base_path = os.path.abspath(self._config.codebase_path)
        if dir_path:
            base_path = str(
                resolve_path_within_root(
                    self._config.codebase_path, dir_path, preserve_aliases=True
                )
            )
            if not os.path.isdir(base_path):
                raise NotADirectoryError(f"Review directory not found: {base_path}")
        relative_base = (
            Path(base_path)
            .resolve()
            .relative_to(Path(self._config.codebase_path).resolve())
        )
        if any(part.casefold() == ".metis" for part in relative_base.parts):
            return []
        visibility = self.source_visibility()
        return [
            path
            for path in self._source_paths(base_path, relative_base)
            if self.is_code_file_selected(
                path,
                include_suffixed_sources=include_suffixed_sources,
                visibility=visibility,
                apply_review_filters=apply_review_filters,
            )
        ]

    def _source_paths(self, base_path: str, relative_base: Path) -> Iterator[str]:
        profile = self.profiled_source
        if profile is not None:
            checkout = Path(self._config.codebase_path).absolute()
            for name in sorted(profile.canonical_sources):
                relative = Path(name)
                if relative.is_relative_to(relative_base) and not any(
                    part.casefold() == ".metis" for part in relative.parts
                ):
                    yield str(checkout / relative)
            return
        for root, directories, files in os.walk(
            base_path, onerror=self.handle_discovery_error
        ):
            directories[:] = [
                name for name in directories if name.casefold() != ".metis"
            ]
            for file in files:
                yield os.path.join(root, file)

    def is_code_file_selected(
        self,
        path: str,
        *,
        include_suffixed_sources: bool = False,
        metisignore_spec: pathspec.GitIgnoreSpec | None = None,
        visibility: SourceVisibility | None = None,
        apply_review_filters: bool = True,
    ) -> bool:
        base_path = os.path.abspath(self._config.codebase_path)
        full_path = (
            os.path.abspath(path)
            if os.path.isabs(path)
            else os.path.abspath(os.path.join(base_path, path))
        )
        try:
            if os.path.commonpath((base_path, full_path)) != base_path:
                return False
        except ValueError:
            return False
        rel_path = self.normalize_match_path(full_path)
        profile = self.profiled_source
        if (
            profile is not None
            and Path(rel_path).as_posix() not in profile.canonical_sources
        ):
            return False
        if not os.path.isfile(full_path):
            if profile is not None:
                raise FileNotFoundError(f"Profiled source disappeared: {rel_path}")
            return False
        if include_suffixed_sources:
            registry = self._config.language_registry
            match = (
                registry.get_manifest_for_path(full_path)
                if registry is not None
                else self.get_language_name_for_path(full_path)
            )
            if match is None:
                return False
        elif (
            os.path.splitext(full_path)[1].lower()
            not in self.get_all_supported_code_extensions()
        ):
            return False
        if metisignore_spec and metisignore_spec.match_file(rel_path):
            return False
        if apply_review_filters:
            include_paths = self._config.review_code_include_paths
            if include_paths and not self._review_path_spec(
                "include", include_paths
            ).match_file(rel_path):
                return False
            exclude_paths = self._config.review_code_exclude_paths
            if exclude_paths and self._review_path_spec(
                "exclude", exclude_paths
            ).match_file(rel_path):
                return False
        return (visibility or self.source_visibility()).resolve(full_path) is not None

    def _review_path_spec(
        self, kind: str, paths: list[str] | tuple[str, ...]
    ) -> pathspec.GitIgnoreSpec:
        patterns = tuple(paths)
        with self._review_path_lock:
            cached = self._review_path_specs.get(kind)
            if cached is None or cached[0] != patterns:
                # Keep only the current include/exclude specs. The Python backend
                # supports concurrent matching and undecodable filesystem names.
                cached = (
                    patterns,
                    pathspec.GitIgnoreSpec.from_lines(patterns, backend="simple"),
                )
                self._review_path_specs[kind] = cached
            return cached[1]
