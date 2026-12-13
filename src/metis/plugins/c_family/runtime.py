# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from metis.engine.source.tree_sitter_nodes import _node_children
from metis.utils import resolve_path_within_root

_IDENTIFIER_CALL = re.compile(rb"\b[A-Za-z_][A-Za-z0-9_]*[ \t\r\n]*\(")
_IDENTIFIER = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")
_COMMENT_OR_LITERAL = re.compile(rb"""//|/\*|R"|["']""")
_Span = tuple[int, int]
_FunctionAnchor = tuple[int, int, int]


@dataclass(frozen=True)
class ParsedUnit:
    parse_source: bytes
    tree: Any
    diagnostic_tree: Any
    macro_function_masks: tuple[_MacroFunctionMask, ...] = ()
    macro_function_definitions: tuple[_MacroFunctionDefinition, ...] = ()


@dataclass(frozen=True, slots=True)
class _MacroFunctionDefinition:
    name: str
    parameters: tuple[str, ...]
    referenced_parameter_indexes: frozenset[int]
    passthrough_parameter_index: int | None = None

    @classmethod
    def from_node(
        cls, node: Any, source: bytes, lexical_source: bytes
    ) -> _MacroFunctionDefinition | None:
        name_node = node.child_by_field_name("name")
        parameters_node = node.child_by_field_name("parameters")
        value_node = node.child_by_field_name("value")
        if name_node is None or parameters_node is None or value_node is None:
            return None
        parameters = tuple(
            source[child.start_byte : child.end_byte].decode("ascii")
            for child in _walk_nodes(parameters_node)
            if child.type == "identifier"
        )
        if not parameters or len(parameters) != len(set(parameters)):
            return None
        value_span = (value_node.start_byte, value_node.end_byte)
        parameter_indexes = {
            parameter.encode("ascii"): parameter_index
            for parameter_index, parameter in enumerate(parameters)
        }
        referenced_parameters = frozenset(
            parameter_indexes[match.group()]
            for match in _IDENTIFIER.finditer(
                lexical_source, value_span[0], value_span[1]
            )
            if match.group() in parameter_indexes
        )
        return cls(
            name=source[name_node.start_byte : name_node.end_byte].decode("ascii"),
            parameters=parameters,
            referenced_parameter_indexes=referenced_parameters,
            passthrough_parameter_index=_passthrough_parameter_index(
                source,
                value_span,
                parameters,
            ),
        )


@dataclass(frozen=True, slots=True)
class _MacroAnnotationArgument:
    index: int
    identifiers: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _MacroFunctionMask:
    macro_name: str
    argument_count: int
    invocation_start: int
    invocation_end: int
    declaration_start: int
    declaration_end: int
    name_start: int
    name_end: int
    parameters_start: int
    parameters_end: int
    body_start: int
    annotation_arguments: tuple[_MacroAnnotationArgument, ...]


class TreeSitterRuntime:
    def __init__(self, language_name: str) -> None:
        self.language_name = language_name

        self._available = False
        self._init_error = ""
        try:
            from tree_sitter_language_pack import get_parser

            get_parser(language_name)
            self._available = True
        except Exception as exc:
            self._init_error = str(exc)

    @property
    def is_available(self) -> bool:
        return self._available

    @property
    def init_error(self) -> str:
        return self._init_error

    def parse_file(
        self,
        codebase_path: str,
        rel_path: str,
        *,
        source: bytes | None = None,
    ) -> ParsedUnit:
        if not self.is_available:
            raise RuntimeError(
                f"Tree-sitter parser unavailable for '{self.language_name}': {self._init_error or 'unknown error'}"
            )
        from tree_sitter_language_pack import get_parser

        if source is None:
            full = resolve_path_within_root(codebase_path, rel_path)
            if not full.is_file():
                raise FileNotFoundError(str(full))
            source = full.read_bytes()
        if source and not source.endswith(b"\n"):
            # A preprocessor directive needs its newline; without one a valid
            # final `#define` parses as a MISSING node.
            source += b"\n"
        parser = get_parser(self.language_name)
        diagnostic_tree = parser.parse(source)
        parse_source, tree, macro_function_masks = (
            _recover_macro_function_wrappers(parser, source, diagnostic_tree)
            if self.language_name == "c"
            else (source, diagnostic_tree, ())
        )
        if self.language_name == "c":
            parse_source, tree = _recover_declaration_annotations(
                parser,
                parse_source,
                tree,
            )
        return ParsedUnit(
            parse_source=parse_source,
            tree=tree,
            diagnostic_tree=diagnostic_tree,
            macro_function_masks=macro_function_masks,
            macro_function_definitions=(
                _macro_function_definitions(diagnostic_tree, source)
                if self.language_name == "c"
                else ()
            ),
        )


def _recover_declaration_annotations(
    parser: Any,
    source: bytes,
    original_tree: Any,
) -> tuple[bytes, Any]:
    if not original_tree.root_node.has_error:
        return source, original_tree
    spans = _declaration_annotation_spans(original_tree, source)
    if not spans:
        return source, original_tree

    parse_source = bytearray(source)
    for start, end in spans:
        _mask_non_newlines(parse_source, source, start, end)
    recovered_source = bytes(parse_source)
    recovered_tree = parser.parse(recovered_source)
    # Keep masks only in a valid prefix, never inside a signature or expression.
    root = recovered_tree.root_node
    nodes = iter(root.child(index) for index in range(root.child_count))
    node = next(nodes, None)
    repaired: set[_FunctionAnchor] = set()
    for (start, end), expected in spans.items():
        while node is not None and node.end_byte <= start:
            node = next(nodes, None)
        declarator = (
            node.child_by_field_name("declarator") if node is not None else None
        )
        if (
            node is not None
            and not node.has_error
            and declarator is not None
            and end <= declarator.start_byte
        ):
            if expected is None and node.type == "declaration":
                continue
            if (
                expected is not None
                and node.type == "function_definition"
                and declarator.type == "function_declarator"
            ):
                repaired.add(expected)
                continue
        parse_source[start:end] = source[start:end]
    if parse_source == source:
        return source, original_tree
    if parse_source != recovered_source:
        recovered_source = bytes(parse_source)
        recovered_tree = parser.parse(recovered_source)
    original_functions = _function_anchors(original_tree, source)
    recovered_functions = _function_anchors(recovered_tree, recovered_source)
    # In a split definition the parser mistakes the parameter (e.g. void) for the name.
    repaired_bodies = {body for _, _, body in repaired}
    retained = {
        anchor for anchor in original_functions if anchor[2] not in repaired_bodies
    }
    if repaired <= recovered_functions and retained < recovered_functions:
        return recovered_source, recovered_tree
    return source, original_tree


def _split_function_annotation(
    node: Any, source: bytes
) -> tuple[_Span, _FunctionAnchor] | None:
    """Recognize the C parser's split of 'void __annotation name(void) { ... }'."""
    if node.type != "declaration":
        return None
    terminator = node.children[-1]
    if terminator.type != ";" or not terminator.is_missing:
        return None
    marker = node.child_by_field_name("declarator")
    if marker is None or marker.type != "identifier":
        return None
    token = source[marker.start_byte : marker.end_byte]
    if not (token.startswith(b"__") or token.isupper()):
        return None
    function = node.next_named_sibling
    if function is None or function.type != "function_definition":
        return None
    name = function.child_by_field_name("type")
    params = function.child_by_field_name("declarator")
    body = function.child_by_field_name("body")
    if (
        name is None
        or name.type != "type_identifier"
        or params is None
        or params.type != "parenthesized_declarator"
        or params.named_child_count != 1
        or params.named_child(0).type != "identifier"
        or body is None
        or _skip_whitespace(source, marker.end_byte) != name.start_byte
    ):
        return None
    return (marker.start_byte, marker.end_byte), (
        name.start_byte,
        name.end_byte,
        body.start_byte,
    )


def _declaration_annotation_spans(
    tree: Any,
    source: bytes,
) -> dict[_Span, _FunctionAnchor | None]:
    lexical_source = _mask_c_comments_and_literals(source)
    spans: dict[_Span, _FunctionAnchor | None] = {}
    root = tree.root_node
    for index in range(root.child_count):
        node = root.child(index)
        if (
            node is None
            or not node.has_error
            or node.type not in {"declaration", "function_definition", "ERROR"}
        ):
            continue
        if split := _split_function_annotation(node, lexical_source):
            span, anchor = split
            spans[span] = anchor
            continue
        start, end = node.start_byte, node.end_byte
        brace_depth = 0
        scanned_until = start
        for match in _IDENTIFIER_CALL.finditer(lexical_source, start, end):
            # A top-level ERROR can also contain subsequent function bodies.
            brace_depth += lexical_source.count(b"{", scanned_until, match.start())
            brace_depth -= lexical_source.count(b"}", scanned_until, match.start())
            scanned_until = match.start()
            if brace_depth:
                continue
            open_parenthesis = lexical_source.find(b"(", match.start(), match.end())
            invocation = _scan_invocation(lexical_source, open_parenthesis)
            if invocation is None or invocation[0] > end:
                continue
            invocation_end = invocation[0]
            following = _skip_whitespace(lexical_source, invocation_end)
            if _IDENTIFIER.match(lexical_source, following, end) is not None:
                spans[match.start(), invocation_end] = None
    return spans


def _recover_macro_function_wrappers(
    parser: Any,
    source: bytes,
    original_tree: Any,
) -> tuple[bytes, Any, tuple[_MacroFunctionMask, ...]]:
    if not original_tree.root_node.has_error:
        return source, original_tree, ()
    masks = _macro_function_masks(parser, source)
    if not masks:
        return source, original_tree, ()

    parse_source = _render_macro_function_masks(source, masks)
    recovered_tree = parser.parse(parse_source)
    recovered_anchors = _function_anchors(recovered_tree, parse_source)
    expected_anchors = {
        (mask.name_start, mask.name_end, mask.body_start) for mask in masks
    }
    original_anchors = {
        anchor
        for anchor in _function_anchors(original_tree, source)
        if not any(
            mask.invocation_start <= anchor[0] < mask.invocation_end for mask in masks
        )
    }
    if not expected_anchors <= recovered_anchors:
        return source, original_tree, ()
    if not original_anchors <= recovered_anchors:
        return source, original_tree, ()
    return parse_source, recovered_tree, masks


def _macro_function_masks(
    parser: Any,
    source: bytes,
) -> tuple[_MacroFunctionMask, ...]:
    lexical_source = _mask_c_comments_and_literals(source)
    masks: list[_MacroFunctionMask] = []
    occupied_until = 0
    for match in _IDENTIFIER_CALL.finditer(lexical_source):
        invocation_start = match.start()
        if invocation_start < occupied_until:
            continue
        open_parenthesis = lexical_source.find(b"(", invocation_start, match.end())
        invocation = _scan_invocation(lexical_source, open_parenthesis)
        if invocation is None:
            continue
        invocation_end, argument_spans = invocation
        body_start = _skip_whitespace(lexical_source, invocation_end)
        if body_start >= len(source) or lexical_source[body_start] != ord("{"):
            continue

        valid_signatures: list[tuple[int, _Span, _Span, _Span]] = []
        for argument_index in range(max(0, len(argument_spans) - 2)):
            declaration_argument = argument_spans[argument_index]
            name_argument = argument_spans[argument_index + 1]
            parameters_argument = argument_spans[argument_index + 2]
            declaration_span = _trim_whitespace(
                lexical_source,
                declaration_argument,
            )
            name_span = _single_identifier_span(lexical_source, name_argument)
            parameters_span = _parenthesized_span(
                lexical_source,
                parameters_argument,
            )
            if (
                declaration_span[0] >= declaration_span[1]
                or name_span is None
                or parameters_span is None
            ):
                continue
            if _probe_function_signature(
                parser,
                source[declaration_span[0] : declaration_span[1]],
                source[name_span[0] : name_span[1]],
                source[parameters_span[0] : parameters_span[1]],
            ):
                valid_signatures.append(
                    (
                        argument_index,
                        declaration_span,
                        name_span,
                        parameters_span,
                    )
                )
        if len(valid_signatures) != 1:
            continue
        argument_index, declaration_span, name_span, parameters_span = valid_signatures[
            0
        ]
        signature_indexes = {
            argument_index,
            argument_index + 1,
            argument_index + 2,
        }
        macro_name_match = _IDENTIFIER.match(lexical_source, invocation_start)
        if macro_name_match is None:
            continue
        annotation_arguments = tuple(
            _MacroAnnotationArgument(
                index=index,
                identifiers=tuple(
                    source[identifier.start() : identifier.end()].decode("ascii")
                    for identifier in _IDENTIFIER.finditer(
                        lexical_source,
                        span[0],
                        span[1],
                    )
                ),
            )
            for index, span in enumerate(argument_spans)
            if index not in signature_indexes
        )
        masks.append(
            _MacroFunctionMask(
                macro_name=source[
                    macro_name_match.start() : macro_name_match.end()
                ].decode("ascii"),
                argument_count=len(argument_spans),
                invocation_start=invocation_start,
                invocation_end=invocation_end,
                declaration_start=declaration_span[0],
                declaration_end=declaration_span[1],
                name_start=name_span[0],
                name_end=name_span[1],
                parameters_start=parameters_span[0],
                parameters_end=parameters_span[1],
                body_start=body_start,
                annotation_arguments=annotation_arguments,
            )
        )
        occupied_until = invocation_end
    return tuple(masks)


def _macro_function_definitions(
    tree: Any,
    source: bytes,
) -> tuple[_MacroFunctionDefinition, ...]:
    lexical_source = None
    definitions: list[_MacroFunctionDefinition] = []
    for node in _walk_nodes(tree.root_node):
        if node.type != "preproc_function_def":
            continue
        if lexical_source is None:
            lexical_source = _mask_c_comments_and_literals(source)
        definition = _MacroFunctionDefinition.from_node(node, source, lexical_source)
        if definition is not None:
            definitions.append(definition)
    return tuple(definitions)


def _passthrough_parameter_index(
    source: bytes,
    value_span: _Span,
    parameters: tuple[str, ...],
) -> int | None:
    identifier_span = _single_identifier_span(source, value_span)
    if identifier_span is not None:
        identifier = source[identifier_span[0] : identifier_span[1]].decode("ascii")
        return parameters.index(identifier) if identifier in parameters else None

    start, end = _trim_whitespace(source, value_span)
    value = source[start:end]
    named_cast = re.fullmatch(
        rb"(?:static_cast|reinterpret_cast|const_cast)"
        rb"\s*<[^<>]+>\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)",
        value,
    )
    if named_cast is None:
        return None
    identifier = named_cast.group(1).decode("ascii")
    return parameters.index(identifier) if identifier in parameters else None


def _mask_c_comments_and_literals(source: bytes) -> bytes:
    masked = bytearray(source)
    for start, end in _c_comment_and_literal_spans(source):
        _mask_non_newlines(masked, source, start, end)
    return bytes(masked)


def _c_comment_and_literal_spans(source: bytes) -> Iterator[_Span]:
    index = 0
    while match := _COMMENT_OR_LITERAL.search(source, index):
        index = match.start()
        if source.startswith(b"//", index):
            end = source.find(b"\n", index + 2)
            end = len(source) if end < 0 else end
            yield index, end
            index = end
            continue
        if source.startswith(b"/*", index):
            closing = source.find(b"*/", index + 2)
            end = len(source) if closing < 0 else closing + 2
            yield index, end
            index = end
            continue
        if source.startswith(b'R"', index):
            delimiter_start = index + 2
            opening = source.find(
                b"(", delimiter_start, min(len(source), delimiter_start + 17)
            )
            if opening >= 0:
                delimiter = source[delimiter_start:opening]
                closing = source.find(b")" + delimiter + b'"', opening + 1)
                if closing >= 0:
                    end = closing + len(delimiter) + 2
                    yield index, end
                    index = end
                    continue
        if source[index] in {ord('"'), ord("'")}:
            quote = source[index]
            end = index + 1
            while end < len(source):
                if source[end] == ord("\\"):
                    end = min(len(source), end + 2)
                    continue
                if source[end] == ord("\n"):
                    break
                end += 1
                if source[end - 1] == quote:
                    break
            yield index, end
            index = end
            continue
        index += 1


def _mask_non_newlines(
    target: bytearray,
    source: bytes,
    start: int,
    end: int,
) -> None:
    for index in range(start, end):
        if source[index] not in {ord("\n"), ord("\r")}:
            target[index] = ord(" ")


def _scan_invocation(
    source: bytes,
    open_parenthesis: int,
) -> tuple[int, tuple[_Span, ...]] | None:
    if open_parenthesis < 0 or source[open_parenthesis] != ord("("):
        return None
    parenthesis_depth = 1
    bracket_depth = 0
    brace_depth = 0
    argument_start = open_parenthesis + 1
    arguments: list[_Span] = []
    index = argument_start
    while index < len(source):
        value = source[index]
        if value == ord("("):
            parenthesis_depth += 1
        elif value == ord(")"):
            parenthesis_depth -= 1
            if parenthesis_depth == 0:
                arguments.append((argument_start, index))
                return index + 1, tuple(arguments)
        elif value == ord("["):
            bracket_depth += 1
        elif value == ord("]"):
            bracket_depth = max(0, bracket_depth - 1)
        elif value == ord("{"):
            brace_depth += 1
        elif value == ord("}"):
            brace_depth = max(0, brace_depth - 1)
        elif (
            value == ord(",")
            and parenthesis_depth == 1
            and bracket_depth == 0
            and brace_depth == 0
        ):
            arguments.append((argument_start, index))
            argument_start = index + 1
        index += 1
    return None


def _single_identifier_span(
    source: bytes,
    span: _Span,
) -> _Span | None:
    start, end = _trim_whitespace(source, span)
    while start < end and source[start] == ord("("):
        closing = _matching_parenthesis(source, start)
        if closing != end - 1:
            break
        start, end = _trim_whitespace(source, (start + 1, closing))
    match = _IDENTIFIER.fullmatch(source[start:end])
    return (start, end) if match is not None else None


def _parenthesized_span(
    source: bytes,
    span: _Span,
) -> _Span | None:
    start, end = _trim_whitespace(source, span)
    if start >= end or source[start] != ord("("):
        return None
    closing = _matching_parenthesis(source, start)
    return (start, end) if closing == end - 1 else None


def _matching_parenthesis(source: bytes, start: int) -> int | None:
    depth = 0
    for index in range(start, len(source)):
        if source[index] == ord("("):
            depth += 1
        elif source[index] == ord(")"):
            depth -= 1
            if depth == 0:
                return index
    return None


def _trim_whitespace(source: bytes, span: _Span) -> _Span:
    start, end = span
    while start < end and chr(source[start]).isspace():
        start += 1
    while end > start and chr(source[end - 1]).isspace():
        end -= 1
    return start, end


def _skip_whitespace(source: bytes, start: int) -> int:
    while start < len(source) and chr(source[start]).isspace():
        start += 1
    return start


def _probe_function_signature(
    parser: Any,
    declaration: bytes,
    name: bytes,
    parameters: bytes,
) -> bool:
    probe = declaration + b" " + name + b" " + parameters + b" {}"
    root = parser.parse(probe).root_node
    if root.has_error or root.child_count != 1:
        return False
    function = root.child(0)
    if function is None or function.type != "function_definition":
        return False
    declarator = function.child_by_field_name("declarator")
    body = function.child_by_field_name("body")
    if declarator is None or body is None:
        return False
    return any(
        child.type == "identifier" and probe[child.start_byte : child.end_byte] == name
        for child in _walk_nodes(declarator)
    )


def _render_macro_function_masks(
    source: bytes,
    masks: tuple[_MacroFunctionMask, ...],
) -> bytes:
    rendered = bytearray(source)
    for mask in masks:
        _mask_non_newlines(
            rendered,
            source,
            mask.invocation_start,
            mask.invocation_end,
        )
        rendered[mask.declaration_start : mask.declaration_end] = source[
            mask.declaration_start : mask.declaration_end
        ]
        rendered[mask.name_start : mask.name_end] = source[
            mask.name_start : mask.name_end
        ]
        rendered[mask.parameters_start : mask.parameters_end] = source[
            mask.parameters_start : mask.parameters_end
        ]
    return bytes(rendered)


def _function_anchors(tree: Any, source: bytes) -> set[_FunctionAnchor]:
    anchors: set[_FunctionAnchor] = set()
    for node in _walk_nodes(tree.root_node):
        if node.type != "function_definition":
            continue
        declarator = node.child_by_field_name("declarator")
        body = node.child_by_field_name("body")
        if declarator is None or body is None:
            continue
        name = next(
            (child for child in _walk_nodes(declarator) if child.type == "identifier"),
            None,
        )
        if name is None or not _IDENTIFIER.fullmatch(
            source[name.start_byte : name.end_byte]
        ):
            continue
        anchors.add((name.start_byte, name.end_byte, body.start_byte))
    return anchors


def _walk_nodes(root: Any):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(_node_children(node)))
