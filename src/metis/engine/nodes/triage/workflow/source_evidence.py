# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import re
from collections.abc import Callable
from io import StringIO
from pathlib import Path
from typing import Any
from typing import TextIO

from metis.engine.llm_runner import coerce_response_model
from metis.engine.stages.triage.models import TriageDecisionModel
from metis.engine.stages.triage.models import TriageState
from metis.utils import resolve_path_within_root
from metis.utils import source_lines


class SourceEvidence:
    response_model: type[TriageDecisionModel] = TriageDecisionModel
    extra_instructions: tuple[str, ...] = ()

    def __init__(
        self,
        root: str | Path | None,
        observations: list[dict[str, Any]],
        *,
        source_reader: Callable[[str], str] | None = None,
    ):
        self.root = Path(root).resolve() if root is not None else None
        self._source_reader = source_reader
        self.observed: dict[Path, dict[int, frozenset[tuple[str, bool]]]] = {}
        self.errors: list[str] = []
        for observation in observations:
            self.observe(
                observation["tool"], observation["arguments"], observation["output"]
            )
        self.initial = {path: dict(lines) for path, lines in self.observed.items()}

    def reset_tools(self) -> None:
        self.observed = {path: dict(lines) for path, lines in self.initial.items()}

    def parse(self, raw: object) -> TriageDecisionModel | None:
        self.errors = []
        decision = coerce_response_model(raw, self.response_model)
        if decision is None or self.validate(decision):
            return None
        return decision

    def coverage(
        self, decision: TriageDecisionModel, state: TriageState
    ) -> dict[str, int]:
        return {"resolved_hops": 0} if decision.unresolved_hops else {}

    def observe(self, name: str, arguments: dict[str, Any], output: str) -> None:
        if self.root is None or name not in {"sed", "cat", "grep"}:
            return
        requested_path = arguments.get("path")
        if not isinstance(requested_path, str):
            return
        try:
            target = resolve_path_within_root(self.root, requested_path)
            target_is_directory = name == "grep" and target.is_dir()
        except (OSError, RuntimeError, TypeError, ValueError):
            return
        resolved_paths = {requested_path: target}
        for row in source_lines(output):
            if name == "grep":
                match = re.fullmatch(r"(.+?):([1-9][0-9]*):(.*)", row)
                if match is None:
                    continue
                path, number, content = match.groups()
            else:
                match = re.fullmatch(r"\s*([1-9][0-9]*): (.*)", row)
                if match is None:
                    continue
                number, content = match.groups()
                path = requested_path
            try:
                line = int(number)
                if name == "sed" and not (
                    int(arguments["start_line"]) <= line <= int(arguments["end_line"])
                ):
                    continue
                if path not in resolved_paths:
                    resolved_paths[path] = resolve_path_within_root(
                        self.root, self.root / path
                    )
                resolved = resolved_paths[path]
                if (
                    name == "grep"
                    and resolved != target
                    and (not target_is_directory or not resolved.is_relative_to(target))
                ):
                    continue
            except (KeyError, OSError, RuntimeError, TypeError, ValueError):
                continue
            observed = self.observed.setdefault(resolved, {})
            trims_whitespace = name == "grep"
            if trims_whitespace:
                content = content.rstrip()
            observed[line] = observed.get(line, frozenset()) | {
                (content, trims_whitespace)
            }

    def _citation(self, citation: str) -> tuple[Path, range] | None:
        filename, separator, location = citation.rpartition(":")
        match = re.fullmatch(r"([1-9][0-9]*)(?:-([1-9][0-9]*))?", location)
        if self.root is None or not separator or not filename or match is None:
            return None
        try:
            resolved = resolve_path_within_root(self.root, self.root / filename)
            first = int(match[1])
            last = int(match[2] or match[1])
        except (OSError, RuntimeError, ValueError):
            return None
        return resolved, range(first, last + 1)

    def _open_source(self, path: Path, needed: set[int], *, collect: bool) -> TextIO:
        if self._source_reader is not None:
            return StringIO(self._source_reader(str(path)))
        return path.open(encoding="utf-8", errors="ignore")

    def validate(
        self, decision: TriageDecisionModel, *, final: bool = False
    ) -> list[str]:
        errors: list[str] = []
        if decision.status in {"valid", "invalid"}:
            if not decision.evidence:
                errors.append("MISSING_EVIDENCE")
            if not decision.resolution_chain:
                errors.append("MISSING_RESOLUTION_CHAIN")
        requested: dict[Path, dict[str, range]] = {}
        canonical: set[tuple[str, int, int]] = set()
        for citation in decision.evidence:
            parsed = self._citation(citation)
            if parsed is None:
                errors.append(f"INVALID_CITATION:{citation}")
                continue
            resolved, lines = parsed
            first, last = lines.start, lines.stop - 1
            observed = self.observed.get(resolved, {})
            if (
                last < first
                or last - first + 1 > len(observed)
                or any(line not in observed for line in lines)
            ):
                errors.append(f"UNOBSERVED_CITATION:{citation}")
                continue
            requested.setdefault(resolved, {})[citation] = lines
            assert self.root is not None
            relative_path = resolved.relative_to(self.root).as_posix()
            if relative_path.startswith("~") or relative_path[:1].isspace():
                relative_path = f"./{relative_path}"
            canonical.add((relative_path, first, last))
        for path, citations in requested.items():
            needed = {line for lines in citations.values() for line in lines}
            final_line = max(needed)
            matched: set[int] = set()
            nonblank: set[int] = set()
            try:
                if not path.is_file():
                    raise OSError("Cited source is not a regular file")
                with self._open_source(
                    path, needed, collect=final and decision.status == "valid"
                ) as source:
                    for line, content in enumerate(source, start=1):
                        if line in needed:
                            actual = content.removesuffix("\n")
                            if any(
                                (actual.rstrip() if trims_whitespace else actual)
                                == expected
                                for expected, trims_whitespace in self.observed[path][
                                    line
                                ]
                            ):
                                matched.add(line)
                                if actual.strip():
                                    nonblank.add(line)
                        if line >= final_line:
                            break
            except (OSError, RuntimeError, ValueError):
                errors.extend(
                    f"SOURCE_UNAVAILABLE:{citation}" for citation in citations
                )
                continue
            for citation, lines in citations.items():
                if any(line not in matched for line in lines):
                    errors.append(f"SOURCE_CHANGED:{citation}")
                elif nonblank.isdisjoint(lines):
                    # The compiler profile blanks inactive branches at their original line numbers.
                    errors.append(f"EMPTY_CITATION:{citation}")
        self.errors = errors
        if not errors:
            decision.evidence = [
                f"{path}:{first}" + (f"-{last}" if last != first else "")
                for path, first, last in sorted(canonical)
            ]
        return errors
