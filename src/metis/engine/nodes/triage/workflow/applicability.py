# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

"""The additional evidence needed to confirm a finding in a particular build."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from collections.abc import Iterator
from dataclasses import dataclass
from dataclasses import field
from io import StringIO
from pathlib import Path
from typing import Annotated
from typing import Any
from typing import Literal
from typing import TextIO

from pydantic import BaseModel
from pydantic import ConfigDict
from pydantic import Field
from pydantic import StrictBool
from pydantic import StrictInt
from pydantic import StrictStr

from metis.engine.concurrency import _cancellation_checkpoint
from metis.engine.source.tree_sitter_nodes import _node_end_line
from metis.engine.source.tree_sitter_nodes import _node_line
from metis.engine.source.tree_sitter_nodes import _node_text
from metis.engine.stages.triage.models import TriageDecisionModel
from metis.engine.stages.triage.models import TriageState
from metis.plugins.c_family.ast import _UNEVALUATED_EXPRESSION_KINDS
from metis.plugins.c_family.ast import _callable_name
from metis.plugins.c_family.ast import _expression_children
from metis.plugins.c_family.ast import _find_function_declarator
from metis.plugins.c_family.runtime import TreeSitterRuntime
from metis.plugins.c_family.runtime import _MacroFunctionDefinition
from metis.plugins.c_family.runtime import _mask_c_comments_and_literals

from .source_evidence import SourceEvidence

_Setting = (
    StrictBool | StrictInt | Annotated[StrictStr, Field(min_length=1, max_length=256)]
)
_NON_CALL_SITES = _UNEVALUATED_EXPRESSION_KINDS | {
    "lambda_expression",
    "noexcept_expression",
    "requires_expression",
    "static_assert_declaration",
    "type_descriptor",
}


class ConfigurationValue(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    actual: _Setting
    required: _Setting | None = None
    citation: str | None = None

    model_config = ConfigDict(extra="forbid")

    def matches(self, line: VerifiedLine | None) -> bool:
        # JSON true and the integer 1 must not verify one another.
        if self.required is not None and (
            type(self.actual) is not type(self.required) or self.actual != self.required
        ):
            return False
        if line is None or self.name not in line.settings:
            return False
        value = line.settings[self.name]
        if len(value) > 512:
            return False
        if isinstance(self.actual, str) and value == json.dumps(self.actual):
            return True
        value = _mask_c_comments_and_literals(value.encode()).decode().strip()
        while value.startswith("(") and value.endswith(")"):
            value = value[1:-1].strip()
        if isinstance(self.actual, bool):
            return value == json.dumps(self.actual)
        if isinstance(self.actual, int):
            try:
                return int(value.rstrip("uUlL"), 0) == self.actual
            except ValueError:
                return False
        return value.isidentifier() and value == self.actual


class ProfiledTriageDecisionModel(TriageDecisionModel):
    production_entry: str | None = None
    production_path: list[str] = Field(default_factory=list)
    trigger_evidence: list[str] = Field(default_factory=list)
    input_control: Literal["established", "not_required", "unknown"] = "unknown"
    configuration: Literal["matches", "independent", "contradicted", "unknown"] = (
        "unknown"
    )
    configuration_evidence: list[ConfigurationValue] = Field(default_factory=list)


PROFILED_PROMPT = """This finding is being checked against one build. Active source proves only
preprocessing. An implementation, a declaration, a public symbol, a possible call,
a test or a coverage recommendation alone cannot establish production use.
Include the following additional keys in the same JSON object. Each cited file:line
must be a single active line covered by evidence, using the codebase-relative path.
- production_entry cites the entry function definition or binding where this
  production path begins. Explain why it executes in this build.
- production_path lists file:line citations for production invocation, dispatch
  or registration sites in order. Each site must call or bind the next function,
  ending with the caller of the affected implementation. Use one citation per hop.
  Cite a definition here only if that line also calls or binds the next function.
  Do not repeat sites. Put supporting context in evidence and resolution_chain.
  Explain production use of the first site in resolution_chain. Include the
  reported line in evidence.
- trigger_evidence lists file:line citations showing how the required inputs or
  state can occur beyond the reported operation itself.
- input_control is established, not_required or unknown. If the claim relies on
  external control, establish that control through the caller and its guards.
- configuration is matches, independent, contradicted or unknown. Use independent
  when the claim has no configurable preconditions. Compare material settings
  against inspected source and explain non-equality conditions in resolution_chain.
- configuration_evidence lists objects with name, actual, required and citation.
  Use exact JSON values. Use null for required only for a non-equality condition.
  Cite the inspected source line that establishes each setting and value.
  Use [] for independent claims. Do not assume alternative build settings.
Use valid only when the production path, trigger and all conditions are established
and unresolved_hops is empty. State every material uncertainty there and use
inconclusive. Use invalid only for a demonstrated refutation in this build.
A missing caller alone cannot refute the claim."""


_GAPS = {
    "operation": "The cited active code does not cover the reported operation.",
    "production_path": "The citations do not connect a production entry or binding to the affected implementation.",
    "function_scope": "Metis could not identify the enclosing function or a file-scope callback binding at a cited site.",
    "trigger": "The required inputs, state or external control have not been established.",
    "configuration": "The required settings are missing or inconsistent with the build.",
    "resolved_hops": "Material steps remain unresolved.",
}


def applicability_reason(missing: list[str]) -> str:
    return " ".join(_GAPS[key] for key in missing)


@dataclass(frozen=True, slots=True)
class _Function:
    path: Path
    line: int
    name: str


@dataclass(slots=True, eq=False)
class VerifiedLine:
    code: str
    function: _Function | None = None
    entry: bool = False
    targets: set[str] = field(default_factory=set)
    file_bindings: set[str] = field(default_factory=set)
    settings: dict[str, str] = field(default_factory=dict)


def _file_initializer(value: Any) -> bool:
    """Only a declaration at file or namespace scope can establish a global binding."""
    node = value.parent
    while node is not None and node.type in {
        "pointer_expression",
        "initializer_list",
        "initializer_pair",
    }:
        node = node.parent
    if node is None or node.type != "init_declarator" or node.has_error:
        return False
    declaration = node.parent
    return (
        declaration is not None
        and declaration.type == "declaration"
        and not declaration.has_error
        and declaration.parent is not None
        and declaration.parent.type
        in {"translation_unit", "declaration_list", "linkage_specification"}
    )


def _evaluated_nodes(
    root: Any, source: bytes, masked: bytes, language: str
) -> Iterator[Any]:
    """Skip syntax that cannot establish a call in the containing function."""
    macros: dict[str, frozenset[int]] = {}
    stack = [root]
    while stack:
        node = stack.pop()
        kind = node.type
        if node.is_error or kind in _NON_CALL_SITES:
            continue
        if kind == "preproc_function_def":
            definition = _MacroFunctionDefinition.from_node(node, source, masked)
            if definition is not None:
                macros[definition.name] = definition.referenced_parameter_indexes
            elif (name := node.child_by_field_name("name")) is not None:
                macros[_node_text(name, source)] = frozenset()
            continue
        if kind == "preproc_call":
            directive = node.child_by_field_name("directive")
            argument = node.child_by_field_name("argument")
            if directive and argument and _node_text(directive, source) == "#undef":
                macros.pop(_node_text(argument, masked).strip(), None)
            continue
        if kind == "call_expression":
            callee = node.child_by_field_name("function")
            if callee is None:
                continue
            name = _node_text(callee, source)
            # Some C++ grammars parse noexcept(expr) as a call to an identifier.
            if language == "cpp" and name == "noexcept":
                continue
            if name in macros:
                arguments = node.child_by_field_name("arguments")
                if arguments is not None:
                    args = _expression_children(arguments)
                    stack.extend(arg for i, arg in enumerate(args) if i in macros[name])
                continue
        yield node
        stack.extend(reversed(node.named_children))


def _inspect_source(
    path: Path, text: str, needed: set[int], language: str
) -> dict[int, VerifiedLine]:
    source = text.encode()
    masked = _mask_c_comments_and_literals(source)
    lines = {
        number: VerifiedLine(code.decode())
        for number, code in enumerate(masked.splitlines(), 1)
        if number in needed and re.search(rb"\w", code)
    }
    if not lines:
        return {}
    unit = TreeSitterRuntime(language).parse_file(
        str(path.parent), path.name, source=source
    )

    def bind(value: Any) -> None:
        if value is None:
            return
        if value.type == "pointer_expression" and value.child(0).type == "&":
            value = value.child_by_field_name("argument")
        if value is not None and value.type in {"identifier", "qualified_identifier"}:
            if site := lines.get(_node_line(value)):
                name = _callable_name(value, source)
                site.targets.add(name)
                if site.function is None and _file_initializer(value):
                    site.file_bindings.add(name)

    for node in _evaluated_nodes(unit.tree.root_node, source, masked, language):
        kind = node.type
        if kind == "call_expression":
            callee = node.child_by_field_name("function")
            if site := lines.get(_node_line(callee)):
                site.targets.add(_callable_name(callee, source))
        elif kind == "function_definition":
            _cancellation_checkpoint()
            declarator = _find_function_declarator(
                node.child_by_field_name("declarator")
            )
            if declarator is None:
                continue
            name = declarator.child_by_field_name("declarator")
            if name is None or not (symbol := _callable_name(name, source)):
                continue
            function = _Function(path, _node_line(name), symbol)
            for number in range(_node_line(node), _node_end_line(node) + 1):
                if site := lines.get(number):
                    if site.function is not None:
                        # A line citation cannot distinguish two containing functions.
                        del lines[number]
                        continue
                    site.function = function
                    site.entry = number == function.line
        elif kind in {"argument_list", "initializer_list"}:
            for argument in node.named_children:
                bind(argument)
        elif kind == "assignment_expression":
            bind(node.child_by_field_name("right"))
        elif kind in {
            "preproc_def",
            "init_declarator",
            "enumerator",
            "initializer_pair",
        }:
            value = node.child_by_field_name("value")
            if kind in {"init_declarator", "initializer_pair"}:
                bind(value)
            name = node.child_by_field_name("name") or node.child_by_field_name(
                "declarator"
            )
            if (
                name is not None
                and name.type == "identifier"
                and value is not None
                and _node_line(name) == _node_end_line(value)
                and (site := lines.get(_node_line(name)))
            ):
                site.settings[_node_text(name, source)] = _node_text(
                    value, source
                ).strip()
    return lines


class ProfiledSourceEvidence(SourceEvidence):
    """Validate decisive citations against the installed view and check production use."""

    response_model = ProfiledTriageDecisionModel
    extra_instructions = (PROFILED_PROMPT,)

    def __init__(
        self,
        root: str | Path | None,
        observations: list[dict[str, Any]],
        *,
        source_reader: Callable[[str], str] | None,
        language_for_path: Callable[[str], str | None] | None = None,
    ) -> None:
        super().__init__(root, observations, source_reader=source_reader)
        self._language_for_path = language_for_path
        self._verified: dict[Path, dict[int, VerifiedLine]] = {}

    def validate(
        self, decision: TriageDecisionModel, *, final: bool = False
    ) -> list[str]:
        self._verified.clear()
        errors = super().validate(decision, final=final)
        if errors:
            self._verified.clear()
        return errors

    def _open_source(self, path: Path, needed: set[int], *, collect: bool) -> TextIO:
        if self._source_reader is None:
            raise OSError("Profiled triage requires a filtered source reader")
        text = self._source_reader(str(path))
        if collect:
            language = (
                self._language_for_path(str(path)) if self._language_for_path else None
            )
            self._verified[path] = _inspect_source(
                path, text, needed, "cpp" if language == "cpp" else "c"
            )
        return StringIO(text)

    def _site(self, citation: str | None) -> VerifiedLine | None:
        parsed = self._citation(citation or "")
        if parsed is None:
            return None
        path, lines = parsed
        if lines.stop != lines.start + 1:
            return None
        return self._verified.get(path, {}).get(lines.start)

    def coverage(
        self, decision: TriageDecisionModel, state: TriageState
    ) -> dict[str, int]:
        if decision.status != "valid":
            return super().coverage(decision, state)
        operation = self._site(f"{state['finding_file_path']}:{state['finding_line']}")
        result = {
            "operation": int(operation is not None),
            "production_path": 0,
            "trigger": 0,
            "configuration": 0,
            "resolved_hops": int(not decision.unresolved_hops),
        }
        if not isinstance(decision, ProfiledTriageDecisionModel):
            return result

        path = [self._site(site) for site in decision.production_path]
        if _connected(self._site(decision.production_entry), path, operation):
            result["production_path"] = len(set(path))
        elif any(
            site is not None
            and site.function is None
            and site.targets - site.file_bindings
            for site in path
        ):
            result["function_scope"] = 0
        trigger = {self._site(site) for site in decision.trigger_evidence}
        if (
            decision.input_control != "unknown"
            and None not in trigger
            and trigger - {operation}
        ):
            result["trigger"] = len(trigger)

        values = decision.configuration_evidence
        names = {value.name for value in values}
        if len(names) != len(values):
            return result
        # Direct references to inspected macros cannot be waived by claiming independence.
        omitted = {
            match[1]
            for lines in self.observed.values()
            for versions in lines.values()
            for code, _ in versions
            if (match := re.match(r"\s*#\s*define\s+(\w+)(?=\s)", code))
        } - names
        for location in (operation, *path, *trigger):
            if location and omitted.intersection(re.findall(r"\b\w+\b", location.code)):
                return result
        if decision.configuration == "independent" and not values:
            result["configuration"] = 1
        elif (
            decision.configuration == "matches"
            and values
            and all(value.matches(self._site(value.citation)) for value in values)
        ):
            result["configuration"] = len(values)
        return result


def _connected(
    entry: VerifiedLine | None,
    path: list[VerifiedLine | None],
    operation: VerifiedLine | None,
) -> bool:
    if not path or operation is None or entry is None:
        return False
    callee = operation.function
    for caller in reversed(path):
        if caller is None or not callee or caller.function == callee:
            return False
        targets = (
            caller.targets if caller.function is not None else caller.file_bindings
        )
        if callee.name not in targets:
            return False
        callee = caller.function
    if callee is None:
        return entry is path[0]
    return entry.entry and entry.function == callee
