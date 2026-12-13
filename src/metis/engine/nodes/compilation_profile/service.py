# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

"""Build a source profile from the active lines reported by the compiler."""

from __future__ import annotations

import codecs
import hashlib
import os
import re
from array import array
from collections import defaultdict
from collections.abc import Iterator
from collections.abc import Mapping
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock

from metis.engine.concurrency import _cancellation_checkpoint
from metis.engine.execution.contracts import NodeJobs
from metis.engine.execution.contracts import ProgressCallback
from metis.engine.helpers import emit_progress
from metis.engine.source import ProfiledSourceArtifact
from metis.engine.source import ProfiledSourceReference
from metis.engine.source.profile import ProfileFiles
from metis.plugins.c_family.runtime import _c_comment_and_literal_spans
from metis.plugins.c_family.runtime import _mask_c_comments_and_literals

from . import compiler
from .database import CompilationDatabase
from .database import CompilationUnit

_LINE_MARKER = re.compile(rb'^\s*#\s+(\d+)\s+"((?:\\.|[^"\\])*)"((?:\s+\d+)*)\s*$')
_LINE_SPLICE = re.compile(rb"\\[ \t\v\f]*\r?\n")
_SOURCE_LINE_DIRECTIVE = re.compile(
    rb"(?m)^[\t\v\f ]*(?:#|%:|\?\?=)[\t\v\f ]*"
    rb"(?:line\b|[0-9]+(?:[\t\v\f ]|$))"
)
_BLANK_LINE = bytes(13 if value == 13 else 32 for value in range(256))


@dataclass(slots=True)
class _FileProfile:
    filtered_hash: str | None
    active_hash: bytes
    line_count: int
    variants: set[bytes]


def _line_hash(lines: set[int]) -> bytes:
    return hashlib.sha256(array("Q", sorted(lines))).digest()


class _ProfileBuilder:
    """Merge compiler views in one run without retaining their source bytes."""

    def __init__(
        self,
        root: Path,
        tree: Path,
        targets: frozenset[Path] | None,
        timeout_seconds: int,
    ) -> None:
        self.root = root
        self.tree = tree
        self.targets = targets
        self.timeout_seconds = timeout_seconds
        self.profiles: dict[str, _FileProfile] = {}
        self.languages: dict[str, set[str]] = defaultdict(set)
        self.hashes: dict[Path, str] = {}
        self.lock = Lock()

    def _snapshot(self, path: Path) -> bytes:
        _cancellation_checkpoint()
        try:
            if not path.is_file() or path.resolve() != path:
                raise OSError("Invalid profiled source path")
            source = path.read_bytes()
        except OSError as exc:
            raise RuntimeError(
                f"Unable to verify included source: {_display_path(path, self.root)}"
            ) from exc
        digest = hashlib.sha256(source).hexdigest()
        if path not in self.hashes:
            _validate_source(source, _display_path(path, self.root))
            self.hashes[path] = digest
        elif self.hashes[path] != digest:
            name = _display_path(path, self.root)
            raise RuntimeError(f"Profiled source changed during initialization: {name}")
        return source

    def validate(self, paths: set[Path]) -> None:
        for path in paths - self.hashes.keys():
            self._snapshot(path)

    def profile_unit(self, unit: CompilationUnit) -> int:
        source_name = _display_path(unit.source, self.root)
        result = compiler.preprocess(
            unit, source_name=source_name, timeout_seconds=self.timeout_seconds
        )
        mapped, headers = _mapped_lines(
            result.output,
            directory=unit.directory,
            root=self.root,
            source=unit.source,
            targets=self.targets,
        )
        language = result.language
        del result
        count = len(mapped)
        with self.lock:
            self.validate(headers)
            if source_name in mapped:
                self.languages[source_name].add(language)
            else:
                # An external or unselected source can still select project headers.
                self._snapshot(unit.source)
        while mapped:
            _cancellation_checkpoint()
            name, lines = mapped.popitem()
            # A header can be emitted concurrently by several translation units.
            with self.lock:
                self._store_view(name, lines)
        return count

    def _store_view(self, name: str, lines: set[int]) -> None:
        previous = self.profiles.get(name)
        variant = _line_hash(lines)
        if previous is not None and (
            previous.filtered_hash is None or variant in previous.variants
        ):
            return
        source = self._snapshot(self.root / name)
        active = _expand_active_lines(source, lines)
        active_hash = _line_hash(active)
        if previous is not None:
            if active_hash != previous.active_hash:
                (self.tree / name).unlink()
                previous.filtered_hash = None
            else:
                previous.variants.add(variant)
            return
        self.profiles[name] = _FileProfile(
            ProfileFiles.write(self.tree, name, _mask_inactive_lines(source, active)),
            active_hash,
            len(active),
            {variant},
        )

    def finish(
        self, database: CompilationDatabase, folder: TemporaryDirectory[str], views: int
    ) -> ProfiledSourceArtifact:
        if self.targets is None and not self.profiles:
            raise ValueError(
                "Compilation database preprocessing produced no source under the codebase"
            )

        source_languages = {}
        for name, modes in self.languages.items():
            if len(modes) == 1:
                source_languages[name] = next(iter(modes))
            elif self.profiles[name].filtered_hash is not None:
                (self.tree / name).unlink()
                self.profiles[name].filtered_hash = None

        raw = ProfileFiles(
            self.root, {name: self.hashes[self.root / name] for name in self.profiles}
        )
        filtered = ProfileFiles(
            self.tree,
            {
                name: p.filtered_hash
                for name, p in self.profiles.items()
                if p.filtered_hash is not None
            },
        )
        reference = ProfiledSourceReference(
            fingerprint=_fingerprint(raw, filtered, source_languages),
            compile_commands_path=_display_path(database.path, self.root),
            compile_commands_sha256=database.sha256,
            translation_units=len(database.units),
            source_views=views,
            profiled_files=len(filtered),
            ambiguous_files=len(raw) - len(filtered),
            active_line_count=sum(self.profiles[name].line_count for name in filtered),
            compiler_names=tuple(
                sorted({Path(unit.argv[0]).name for unit in database.units})
            ),
        )
        return ProfiledSourceArtifact(
            reference=reference,
            languages=frozenset({"c", "cpp"}),
            raw_sources=raw,
            canonical_sources=filtered,
            source_languages=source_languages,
            temporary_tree=folder,
        )


def build_profiled_source(
    *,
    codebase_path: str,
    database: CompilationDatabase,
    targets: frozenset[Path] | None = None,
    timeout_seconds: int,
    jobs: NodeJobs,
    progress_callback: ProgressCallback | None = None,
) -> ProfiledSourceArtifact:
    root = Path(codebase_path).expanduser().resolve()

    def report_completion(unit: CompilationUnit, completed: int, total: int) -> None:
        emit_progress(
            progress_callback,
            "compilation_profile_progress",
            completed=completed,
            total=total,
            file=_display_path(unit.source, root),
        )

    folder = TemporaryDirectory(prefix="metis-profile-")
    try:
        builder = _ProfileBuilder(
            root, Path(folder.name).resolve(strict=True), targets, timeout_seconds
        )
        builder.validate({unit.source for unit in database.units})
        views = jobs.run(
            database.units,
            builder.profile_unit,
            label=None,
            result_key=lambda unit: unit.source,
            on_complete=report_completion if progress_callback is not None else None,
        )
        return builder.finish(database, folder, sum(views))
    except BaseException:
        folder.cleanup()
        raise


def _multiline_tokens(source: bytes) -> Iterator[tuple[int, int, bool]]:
    """Yield physical line spans of block comments and raw strings."""
    if b"/*" not in source and b'R"' not in source:
        return
    offset = 0
    line = 1
    for start, end in _c_comment_and_literal_spans(source):
        raw = source.startswith(b'R"', start)
        if not raw and not source.startswith(b"/*", start):
            continue
        newlines = source.count(b"\n", start, end)
        if newlines:
            line += source.count(b"\n", offset, start)
            yield line, line + newlines, raw
            line += newlines
            offset = end


def _mapped_lines(
    output: bytes,
    *,
    directory: Path,
    root: Path,
    source: Path,
    targets: frozenset[Path] | None = None,
) -> tuple[dict[str, set[int]], set[Path]]:
    mapped: dict[str, set[int]] = {}
    external_headers: set[Path] = set()
    current_path: str | None = None
    current_line = 0
    saw_source = False
    clang = False
    macro = False
    tokens = _multiline_tokens(output)
    token = next(tokens, None)
    for number, line in enumerate(BytesIO(output), 1):
        if number % 4096 == 0:
            _cancellation_checkpoint()
        if token is not None and number > token[1]:
            token = next(tokens, None)
        if token is not None:
            start, _, raw_string = token
            if number == start:
                macro = line.lstrip().startswith(b"#define ")
            elif number > start:
                # Clang and printed macro definitions pad raw strings after the token.
                if not (raw_string and (clang or macro)):
                    current_line += 1
                continue
        marker = _LINE_MARKER.match(line)
        if marker is not None:
            line_number, filename, flags = marker.groups()
            if filename == b"<command line>":
                clang = True
            current_line = int(line_number)
            marker_file, current_path = _marker_paths(
                filename, directory=directory, root=root
            )
            if marker_file == source:
                saw_source = True
            if (
                current_path is not None
                and targets is not None
                and marker_file not in targets
            ):
                # Unselected includes still need validation against source #line directives.
                external_headers.add(root / current_path)
                current_path = None
            elif current_path is not None:
                mapped.setdefault(current_path, set())
            elif marker_file is not None and any(
                int(flag) in {1, 2} for flag in flags.split()
            ):
                external_headers.add(marker_file)
            continue
        if current_path is not None and line.strip():
            mapped[current_path].add(current_line)
        current_line += 1
    if not saw_source:
        raise RuntimeError(
            f"Preprocessing produced no source markers for {_display_path(source, root)}"
        )
    return mapped, external_headers


def _marker_paths(
    raw: bytes,
    *,
    directory: Path,
    root: Path,
) -> tuple[Path | None, str | None]:
    try:
        # Line markers quote filenames as C strings, including octal byte escapes.
        if b"\\" in raw:
            raw, _ = codecs.escape_decode(raw)
        if raw.startswith(b"<") or raw.endswith(b"//"):
            return None, None
        resolved = (directory / os.fsdecode(raw)).resolve()
    except (OSError, ValueError):
        return None, None
    try:
        relative = resolved.relative_to(root).as_posix()
    except ValueError:
        relative = None
    return resolved, relative


def _spellings(source: bytes) -> Iterator[bytes]:
    # Trigraph support depends on the recorded language standard and driver.
    text = source.removeprefix(codecs.BOM_UTF8)
    yield text
    if b"??/" in text:
        yield text.replace(b"??/", b"\\")


def _validate_source(source: bytes, name: str) -> None:
    if b"\r" in source.replace(b"\r\n", b""):
        raise RuntimeError(
            f"Compilation profiles require LF or CRLF line endings: {name}"
        )
    for spelling in _spellings(source):
        logical = _LINE_SPLICE.sub(b"", spelling)
        if _SOURCE_LINE_DIRECTIVE.search(_mask_c_comments_and_literals(logical)):
            raise RuntimeError(
                f"Compilation profiles do not support source #line directives: {name}"
            )


def _mask_inactive_lines(source: bytes, active_lines: set[int]) -> bytes:
    return b"\n".join(
        line if line_number in active_lines else line.translate(_BLANK_LINE)
        for line_number, line in enumerate(source.split(b"\n"), 1)
    )


def _source_blocks(source: bytes) -> Iterator[range]:
    """Map each directive and intervening code block to its original physical lines."""
    logical = _LINE_SPLICE.sub(b"", source)
    # Joining lines can form a comment, or make the next line part of a // comment.
    masked = _mask_c_comments_and_literals(logical).splitlines()
    ends: range | list[int] = range(len(masked) + 1)
    if len(logical) != len(source):
        lines = source.splitlines()
        ends = [0]
        ends.extend(
            i
            for i, line in enumerate(lines, 1)
            if i == len(lines) or not line.rstrip().endswith(b"\\")
        )
    tokens = _multiline_tokens(logical)
    token = next(tokens, None)
    start = first = 1
    directive = False
    for number, line in enumerate(masked, 1):
        directive |= line.lstrip().startswith((b"#", b"%:", b"??="))
        if token is not None and number == token[1]:
            token = next(tokens, None)
        if token is not None and number >= token[0]:
            continue
        if directive:
            if line.rstrip().endswith(b"??/"):
                continue
            if start < first:
                yield range(start, first)
            start = ends[number] + 1
            yield range(first, start)
            directive = False
        first = ends[number] + 1
    if start <= ends[-1]:
        yield range(start, ends[-1] + 1)


def _expand_active_lines(source: bytes, active: set[int]) -> set[int]:
    lines = source.splitlines()
    result = None
    for spelling in _spellings(source):
        expanded = set(active)
        # Expansion can collapse a multiline macro invocation into one output line.
        for block in _source_blocks(spelling):
            if not expanded.isdisjoint(block):
                expanded.update(i for i in block if lines[i - 1].strip())
        # Only restore lines that are safe under either trigraph interpretation.
        result = expanded if result is None else result & expanded
    return result or set()


def _fingerprint(
    raw_sources: Mapping[str, bytes],
    sources: Mapping[str, bytes],
    source_languages: Mapping[str, str],
) -> str:
    digest = hashlib.sha256(b"metis-compilation-profile-v3\0")
    for path in sorted(raw_sources):
        _cancellation_checkpoint()
        for value in (
            os.fsencode(path),
            source_languages.get(path, "").encode(),
            raw_sources[path],
            b"\1" + sources[path] if path in sources else b"\0",
        ):
            digest.update(len(value).to_bytes(8, "big"))
            digest.update(value)
    return digest.hexdigest()


def _display_path(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)
