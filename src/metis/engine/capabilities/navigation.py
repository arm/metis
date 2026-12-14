# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from collections.abc import Iterable
from io import StringIO
from itertools import islice
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
from tempfile import NamedTemporaryFile
from threading import BoundedSemaphore
from time import monotonic
from typing import Annotated
from typing import Sequence
from typing import TYPE_CHECKING

from pydantic import BaseModel
from pydantic import ConfigDict
from pydantic import Field
from pydantic import TypeAdapter

from metis.engine.concurrency import _validate_worker_limit
from metis.engine.source import SourceMap
from metis.engine.source.profile import ProfileFiles
from metis.json_io import parse_json_object
from metis.source_visibility import SourceVisibility
from metis.source_visibility import file_identity
from metis.utils import source_lines

if TYPE_CHECKING:
    from metis.engine.repository import EngineRepository


_MAX_SEARCHES = 4
_PYTHON_REGEX_REWRITES = (
    ("[[:space:]]", r"\s"),
    ("[[:blank:]]", r"[ \t]"),
)
_NATIVE_GREP_OPTIONS = (
    "-HrEn",
    "--exclude-dir=.[mM][eE][tT][iI][sS]",
    "--exclude=.[mM][eE][tT][iI][sS]",
)


class NavigationCapabilityConfiguration(BaseModel):
    timeout_seconds: int = Field(gt=0)
    max_chars: int = Field(gt=0)

    model_config = ConfigDict(extra="forbid", frozen=True)


_Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class _SearchProfile(BaseModel):
    tree: Path
    files: dict[str, tuple[_Digest, _Digest]]

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class NavigationCapability:
    def __init__(
        self,
        *,
        codebase_path: str,
        timeout_seconds: int,
        max_chars: int,
        max_workers: int = _MAX_SEARCHES,
        repository: EngineRepository | None = None,
    ):
        self.codebase_path = Path(codebase_path).resolve()
        self.timeout_seconds = timeout_seconds
        self.max_chars = max_chars
        self._repository = repository
        self._search_profile: _SearchProfile | None = None
        self._search_patterns: tuple[str, ...] = ()
        _validate_worker_limit(max_workers, "max_workers")
        slots = min(max_workers, _MAX_SEARCHES)
        if hasattr(os, "sysconf"):
            # Allow four pipe pairs per launch and reserve half the descriptors for the engine.
            try:
                limit = os.sysconf("SC_OPEN_MAX")
            except (OSError, ValueError):
                limit = -1
            if limit > 0:
                slots = min(slots, max(1, limit // 16))
        self._subprocess_slots = BoundedSemaphore(slots)
        self._has_grep = self._supports_native_tool(
            ["grep", *_NATIVE_GREP_OPTIONS, "--", "", os.devnull],
            ok_returncodes=(1,),
        )
        self._has_find = self._supports_native_tool(
            [
                *self._find_files(
                    str(self.codebase_path), frozenset({self.codebase_path})
                ),
                "-print0",
                "-exec",
                sys.executable,
                "{}",
                "+",
            ]
        )

    def _search_manifest(
        self,
        basename: str | None = None,
        *,
        target: Path | None = None,
        visibility: SourceVisibility | None = None,
    ) -> str | None:
        """An empty manifest has no visible files. None means no profile."""
        artifact = (
            self._repository.profiled_source if self._repository is not None else None
        )
        if artifact is None:
            return None
        visibility = visibility or self._visibility()
        tree = artifact.files
        names: Iterable[str] = tree
        prefix = ""
        if target is not None and target != self.codebase_path:
            relative = target.relative_to(self.codebase_path).as_posix()
            if target.is_file():
                names = (relative,) if relative in tree else ()
            else:
                prefix = relative + "/"
        files = {
            name: (artifact.raw_hash(name), tree.hashes[name])
            for name in names
            if name.startswith(prefix)
            and (basename is None or name.rpartition("/")[2] == basename)
            and not visibility.ignored(name)
        }
        if not files:
            return ""
        # Keep temporary paths off argv, which can surface in tool errors.
        return json.dumps({"tree": str(tree.root), "files": files})

    def _read_text(self, target: Path) -> str:
        if self._repository is not None:
            view = self._repository.source_view_for_path(
                str(target), require_language_match=False
            )
            if view is not None:
                return view.canonical.decode("utf-8", errors="ignore").replace(
                    "\r\n", "\n"
                )
        if (profile := self._search_profile) is not None:
            relative = target.relative_to(self.codebase_path).as_posix()
            record = profile.files.get(relative)
            if record is None:
                return ""
            raw_hash, filtered_hash = record
            ProfileFiles.read_verified(self.codebase_path, relative, raw_hash)
            content = ProfileFiles.read_verified(profile.tree, relative, filtered_hash)
            return content.decode("utf-8", errors="ignore").replace("\r\n", "\n")
        return target.read_text(encoding="utf-8", errors="ignore")

    def read_source_text(self, path: str) -> str:
        target = self._resolve_path(path)
        if not target.is_file():
            raise FileNotFoundError(str(target))
        return self._read_text(target)

    def _supports_native_tool(
        self, argv: Sequence[str], *, ok_returncodes: tuple[int, ...] = (0,)
    ) -> bool:
        if shutil.which(argv[0]) is None:
            return False
        try:
            self._run(argv, ok_returncodes=ok_returncodes)
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            return False
        return True

    def _visibility(self) -> SourceVisibility:
        if self._repository is not None:
            return self._repository.source_visibility(
                timeout_seconds=self.timeout_seconds
            )
        return SourceVisibility(
            self.codebase_path,
            self._search_patterns,
            timeout_seconds=self.timeout_seconds,
        )

    def _resolve_path(
        self, raw_path: str, visibility: SourceVisibility | None = None
    ) -> Path:
        return (visibility or self._visibility()).require(raw_path).resolve()

    def _run(
        self,
        argv: Sequence[str],
        *,
        ok_returncodes: tuple[int, ...] = (0,),
        deadline: float | None = None,
        nul_records: bool = False,
        input_text: str | None = None,
    ) -> str:
        deadline = (
            deadline if deadline is not None else monotonic() + self.timeout_seconds
        )
        if not self._subprocess_slots.acquire(timeout=max(0, deadline - monotonic())):
            raise subprocess.TimeoutExpired(list(argv), self.timeout_seconds)
        try:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(list(argv), self.timeout_seconds)
            with subprocess.Popen(
                list(argv),
                cwd=str(self.codebase_path),
                stdin=subprocess.PIPE if input_text is not None else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=not nul_records,
                start_new_session=os.name == "posix",
            ) as proc:
                try:
                    stdout, stderr = proc.communicate(
                        input=(
                            input_text.encode("utf-8")
                            if nul_records and input_text is not None
                            else input_text
                        ),
                        timeout=max(0, deadline - monotonic()),
                    )
                except BaseException:
                    try:
                        if os.name == "posix":
                            os.killpg(proc.pid, signal.SIGKILL)
                        else:
                            proc.kill()
                    except ProcessLookupError:
                        pass
                    proc.communicate()
                    raise
        finally:
            self._subprocess_slots.release()
        if nul_records:
            stdout, stderr = os.fsdecode(stdout), os.fsdecode(stderr)
        stdout = (stdout or "") if nul_records else (stdout or "").strip()
        stderr = (stderr or "").strip()
        if proc.returncode not in ok_returncodes or stderr:
            detail = stderr or stdout or f"exit status {proc.returncode}"
            raise RuntimeError(f"{' '.join(argv)} failed: {detail}")
        if nul_records:
            return stdout[: self.max_chars].rpartition("\0")[0]
        return self._clip(stdout)

    def _clip(self, text: str) -> str:
        if len(text) > self.max_chars:
            return text[: self.max_chars] + "\n...[truncated]"
        return text

    def _iter_files(self, base: Path):
        profile = self._search_profile

        def handle_discovery_error(error: OSError) -> None:
            raise error

        visibility = self._visibility()

        def selected(path: Path) -> bool:
            relative = path.relative_to(self.codebase_path).as_posix()
            return (
                relative in profile.files
                if profile is not None
                else not visibility.ignored(relative)
            )

        if visibility.resolve(base) is None:
            return
        if base.is_file():
            if selected(base):
                yield base
            return
        scan_root = profile.tree if profile is not None else self.codebase_path
        scan_base = scan_root / base.relative_to(self.codebase_path)
        if profile is not None:
            if scan_base.resolve() != scan_base:
                raise ValueError("Invalid profile directory")
            if not scan_base.exists():
                return
        for root, directories, files in os.walk(
            scan_base, onerror=handle_discovery_error
        ):
            root_path = self.codebase_path / Path(root).relative_to(scan_root)
            directories[:] = [
                name
                for name in directories
                if name.casefold() != ".metis"
                and not (root_path / name).is_symlink()
                and (
                    visibility.state_id is None
                    or file_identity(root_path / name) != visibility.state_id
                )
            ]
            directories.sort(key=lambda name: (name.lower(), name))
            for name in sorted(files, key=lambda name: (name.lower(), name)):
                candidate = root_path / name
                if (
                    name.casefold() != ".metis"
                    and selected(candidate)
                    and not candidate.is_symlink()
                    and candidate.is_file()
                    and (
                        not visibility.artifact_ids
                        or file_identity(candidate) not in visibility.artifact_ids
                    )
                ):
                    yield candidate

    def grep(self, pattern: str, path: str) -> str:
        deadline = monotonic() + self.timeout_seconds
        visibility = self._visibility()
        artifacts = visibility.artifacts
        target = self._resolve_path(path, visibility)
        manifest = self._search_manifest(target=target, visibility=visibility)
        relocated_state = (self.codebase_path / ".metis").is_symlink()
        needs_pruning = relocated_state or bool(artifacts)
        if (
            manifest is None
            and not visibility.patterns
            and self._has_grep
            and (not needs_pruning or self._has_find)
        ):
            relative_path = target.relative_to(self.codebase_path).as_posix()
            if relative_path.startswith("-") or relative_path in {"(", "!"}:
                relative_path = f"./{relative_path}"
            if needs_pruning and target.is_dir():
                with NamedTemporaryFile(
                    mode="w", encoding="utf-8", prefix="metis-grep-"
                ) as patterns:
                    patterns.write(pattern + "\n")
                    patterns.flush()
                    return self._run(
                        [
                            *self._find_files(relative_path, artifacts),
                            "-exec",
                            "grep",
                            "-HnE",
                            "-f",
                            patterns.name,
                            "--",
                            "{}",
                            "+",
                        ],
                        ok_returncodes=(0, 1),
                        deadline=deadline,
                    )
            return self._run(
                [
                    "grep",
                    *_NATIVE_GREP_OPTIONS,
                    "--",
                    pattern,
                    relative_path,
                ],
                ok_returncodes=(0, 1),
                deadline=deadline,
            )

        self._compile_pattern(pattern)
        return self._run_python_search(
            "grep",
            pattern,
            target,
            deadline,
            manifest=manifest,
            patterns=visibility.patterns,
        )

    def _find_files(self, relative_path: str, artifacts: frozenset[Path]) -> list[str]:
        argv = ["find", relative_path, "(", "-iname", ".metis"]
        state_path = (self.codebase_path / ".metis").resolve()
        for excluded in sorted({state_path, *artifacts}):
            if (
                not excluded.is_relative_to(self.codebase_path)
                or file_identity(excluded) is None
            ):
                continue
            argv.extend(["-o", "-samefile", str(excluded)])
        return [*argv, ")", "-prune", "-o", "-type", "f"]

    def _run_python_search(
        self,
        operation: str,
        value: str,
        target: Path,
        deadline: float,
        *,
        manifest: str | None,
        patterns: tuple[str, ...],
    ) -> str:
        if manifest == "":
            return ""
        flags = []
        if manifest is not None:
            flags = ["--profile-tree"]
        elif patterns:
            flags = ["--ignore-patterns"]
            manifest = json.dumps(patterns)
        return self._run(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                str(self.codebase_path),
                str(self.timeout_seconds),
                str(self.max_chars),
                operation,
                value,
                str(target),
                *flags,
            ],
            deadline=deadline,
            nul_records=operation == "find",
            input_text=manifest,
        )

    @staticmethod
    def _compile_pattern(pattern: str) -> re.Pattern[str]:
        try:
            translated = pattern
            for source, replacement in _PYTHON_REGEX_REWRITES:
                translated = translated.replace(source, replacement)
            return re.compile(translated)
        except re.error as exc:
            raise ValueError(f"Invalid grep pattern: {exc}") from exc

    def _grep_python(self, pattern: str, target: Path) -> str:
        regex = self._compile_pattern(pattern)
        lines: list[str] = []
        length = 0
        for file_path in self._iter_files(target):
            rel = file_path.relative_to(self.codebase_path).as_posix()
            text = self._read_text(file_path)
            for lineno, line in enumerate(source_lines(text), start=1):
                if regex.search(line):
                    lines.append(f"{rel}:{lineno}:{line}")
                    length += len(lines[-1]) + 1
                    if length >= self.max_chars:
                        return self._clip("\n".join(lines))
        return self._clip("\n".join(lines))

    def find_name(self, name: str, max_results: int = 20) -> list[str]:
        deadline = monotonic() + self.timeout_seconds
        if not name or "/" in name or "\\" in name:
            return []
        visibility = self._visibility()
        manifest = self._search_manifest(name, visibility=visibility)
        if manifest is None and not visibility.patterns and self._has_find:
            output = self._run(
                [
                    *self._find_files(".", visibility.artifacts),
                    "-name",
                    re.sub(r"([\\*?\[])", r"\\\1", name),
                    "-print0",
                ],
                deadline=deadline,
                nul_records=True,
            )
        else:
            output = self._run_python_search(
                "find",
                name,
                self.codebase_path,
                deadline,
                manifest=manifest,
                patterns=visibility.patterns,
            )
        found: list[str] = []
        for item in (output or "").split("\0"):
            if not item:
                continue
            if item.startswith("./"):
                item = item[2:]
            found.append(item)
        results: list[str] = []
        for item in sorted(set(found), key=lambda path: (path.lower(), path)):
            results.append(item)
            if len(results) >= max_results:
                break
        return results

    def cat(self, path: str) -> str:
        return self._clip(SourceMap.number_text(self.read_source_text(path), 1))

    def sed(self, path: str, start_line: int, end_line: int) -> str:
        if end_line < start_line:
            raise ValueError("end_line must be >= start_line")
        target = self._resolve_path(path)
        if not target.is_file():
            raise FileNotFoundError(str(target))
        start_idx = max(0, start_line - 1)
        source_input = (
            StringIO(self._read_text(target))
            if self._search_profile is not None
            or (
                self._repository is not None
                and self._repository.profiled_source is not None
            )
            else target.open(encoding="utf-8", errors="ignore")
        )
        with source_input as source:
            if end_line < 0:
                body = "".join(source.readlines()[:end_line])
            else:
                body = "".join(
                    islice(
                        source, min(start_idx, sys.maxsize), min(end_line, sys.maxsize)
                    )
                )
        return self._clip(SourceMap.number_text(body, start_idx + 1))


if __name__ == "__main__":
    navigation = NavigationCapability(
        codebase_path=sys.argv[1],
        timeout_seconds=int(sys.argv[2]),
        max_chars=int(sys.argv[3]),
    )
    if sys.argv[7:] == ["--ignore-patterns"]:
        navigation._search_patterns = TypeAdapter(tuple[str, ...]).validate_json(
            sys.stdin.buffer.read()
        )
    elif sys.argv[7:]:
        if sys.argv[7:] != ["--profile-tree"]:
            raise ValueError("Unexpected navigation worker profile arguments")
        profile = _SearchProfile.model_validate(
            parse_json_object(sys.stdin.buffer.read())
        )
        tree = profile.tree
        if tree.resolve() != tree or not tree.is_dir():
            raise ValueError("Invalid profile directory")
        navigation._search_profile = profile
    if sys.argv[4] == "grep":
        output = navigation._grep_python(sys.argv[5], Path(sys.argv[6]))
    else:
        output = "".join(
            path.relative_to(navigation.codebase_path).as_posix() + "\0"
            for path in navigation._iter_files(navigation.codebase_path)
            if path.name == sys.argv[5]
        )
    sys.stdout.buffer.write(os.fsencode(output))
