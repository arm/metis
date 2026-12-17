# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from concurrent.futures import CancelledError
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from multiprocessing import get_context
import os
from pathlib import Path
import subprocess
import signal
import sys
from textwrap import dedent
from threading import Event
from threading import get_ident
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from metis.engine.codegraph import CallSite
from metis.engine.codegraph import CodeExpression
from metis.engine.codegraph import CodeGraph
from metis.engine.codegraph import CodeGraphDiagnostic
from metis.engine.codegraph import CodeGraphResult
from metis.engine.codegraph import ControlCondition
from metis.engine.codegraph import FunctionNode
from metis.engine.codegraph import FunctionParameter
from metis.engine.codegraph import GlobalConstruct
from metis.engine.codegraph import SymbolReference
from metis.engine.codegraph import ValueAssignment
from metis.engine.concurrency import JobScheduler
from metis.engine.nodes.codegraph import CodeGraphConfiguration
from metis.engine.nodes.codegraph import CodeGraphSemanticsCatalog
from metis.engine.nodes.codegraph import CodeGraphService
from metis.engine.nodes.codegraph.store import _graph_records
from metis.engine.nodes.reachability import VulnerabilityFinding
from metis.engine.nodes.reachability.finding_preparer import findings_for_files
from metis.engine.nodes.reachability.finding_preparer import prepare_findings
from metis.engine.nodes.reachability.graph_utils import _copy_graph_nodes
from metis.engine.nodes.reachability.options import ReachabilityReviewOptions
from metis.engine.nodes.reachability.service import ReachabilityService
from metis.engine.nodes.reachability.state import ParameterSubject
from metis.engine.nodes.reachability.state import augment_function_contracts
from metis.plugins.base import ConfigBackedLanguagePlugin
from metis.plugins.c_family.ast import CFamilyAstMixin
from metis.plugins.c_family.codegraph import CFamilyCodeGraphProvider
from metis.plugins.c_family.codegraph import CFamilyTreeSitterExtractor
from metis.plugins.c_family.runtime import TreeSitterRuntime
from metis.plugins.c_family.semantics import CFamilyCodeGraphSemantics
from metis.plugins.c_family import parallel as parallel_parser


class _Point:
    def __init__(self, row, column):
        self.row = row
        self.column = column


class _Node:
    def __init__(
        self,
        node_type,
        *,
        text="",
        line=1,
        children=None,
        fields=None,
        start_byte=0,
        end_byte=0,
    ):
        self.type = node_type
        self.text = text
        self.start_point = _Point(line - 1, 0)
        self.end_point = _Point(line - 1, 0)
        self.start_byte = start_byte
        self.end_byte = end_byte
        self.children = children or []
        self._fields = fields or {}
        self.parent = None
        for child in self.children:
            child.parent = self
        for child in self._fields.values():
            child.parent = self

    @property
    def child_count(self):
        return len(self.children)

    def child(self, index):
        return self.children[index]

    def child_by_field_name(self, name):
        return self._fields.get(name)


def _codegraph_service(
    codebase_path, *, files=(), annotation_settings=None, source_for_path=None
):
    plugin = ConfigBackedLanguagePlugin(plugin_config={"plugins": {}}, name="c")
    repository = SimpleNamespace(
        analysis_source_for_path=source_for_path or (lambda _path: None),
        profiled_source_fingerprint=None,
        get_code_files=lambda **_kwargs: list(files),
        is_code_file_selected=lambda path, **_kwargs: (
            Path(codebase_path) / path
        ).is_file(),
        get_plugin_for_path=lambda _path: plugin,
        get_codegraph_registration=lambda path: (
            "c_family"
            if str(path).endswith((".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"))
            else None
        ),
        get_language_name_for_path=lambda path: (
            "cpp" if str(path).endswith((".cc", ".cpp", ".cxx", ".hpp")) else "c"
        ),
        has_language_file_role=lambda path, role: (
            role == "header" and str(path).endswith((".h", ".hpp"))
        ),
    )
    service = CodeGraphService(
        SimpleNamespace(codebase_path=codebase_path),
        repository,
        {"c_family": CFamilyCodeGraphProvider},
        annotation_settings=CodeGraphConfiguration.model_validate(
            annotation_settings or {}
        ),
        semantics=CodeGraphSemanticsCatalog(
            providers={"c_family": CFamilyCodeGraphSemantics()},
        ),
    )
    service._provider("c_family")
    return service


def _patch_ids(monkeypatch):
    import metis.plugins.c_family.ast as c_family_ast
    import metis.plugins.c_family.codegraph as c_family

    def fake_identifier(node, _source):
        return getattr(node, "text", "") if node else ""

    monkeypatch.setattr(c_family, "_node_text", lambda node, _source: node.text)
    monkeypatch.setattr(c_family, "_identifier_from_node", fake_identifier)
    monkeypatch.setattr(c_family_ast, "_identifier_from_node", fake_identifier)
    monkeypatch.setattr(c_family_ast, "_node_text", lambda node, _source: node.text)


def _call(name, line=1):
    ident = _Node("identifier", text=name, line=line)
    return _Node("call_expression", line=line, fields={"function": ident})


def _func(name, text, line, *, child=None):
    children = [child] if child else []
    declarator = _Node(
        "function_declarator",
        text=name,
        line=line,
        fields={
            "declarator": _Node("identifier", text=name, line=line),
            "parameters": _Node("parameter_list", text="()", line=line),
        },
    )
    return _Node(
        "function_definition",
        text=text,
        line=line,
        children=children,
        fields={"declarator": declarator},
    )


def _deep_chain(depth, leaf):
    node = leaf
    for idx in range(depth):
        node = _Node(f"wrapper_{idx}", children=[node])
    return node


def _fn(unique, line, *, source=False, sink=False, calls=None):
    file_path, name = unique.rsplit("::", 1)
    return FunctionNode(
        unique,
        file_path,
        name,
        line,
        is_source=source,
        is_sink=sink,
        calls=list(calls or []),
        sink_type="other" if sink else "",
    )


def _graph(*nodes):
    graph = CodeGraph()
    for node in nodes:
        graph.add_node(node)
    graph.resolve_all_calls()
    return graph


def _finding(vtype, function, line, description, root_cause, **kwargs):
    file_path = function.rsplit("::", 1)[0]
    return VulnerabilityFinding(
        f"{vtype}-{line}",
        vtype,
        "high",
        0.95,
        function,
        file_path,
        line,
        function,
        file_path,
        line,
        path=list(kwargs.get("path") or [function]),
        description=description,
        root_cause=root_cause,
        evidence=root_cause,
        analysis_type=kwargs.get("analysis_type", "test"),
        primary_file=file_path,
        primary_function=function,
        primary_line=line,
        canonical_key=kwargs.get("canonical_key", ""),
    )


class _CountingGraphNodes(dict):
    def __init__(self, nodes):
        super().__init__(nodes)
        self.node_visits = 0
        self.node_lookups = 0

    def values(self):
        for node in super().values():
            self.node_visits += 1
            yield node

    def get(self, name, default=None):
        self.node_lookups += 1
        return super().get(name, default)


@pytest.mark.parametrize("language", ("c", "cpp"))
def test_c_family_codegraph_preserves_large_line_numbers_without_native_crash(language):
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    completed = subprocess.run(
        [
            sys.executable,
            "-X",
            "faulthandler",
            "-c",
            dedent(
                """
                from concurrent.futures import ThreadPoolExecutor
                import sys

                from metis.engine.codegraph import CodeGraphProviderContext
                from metis.engine.source.source_map import SourceMap
                from metis.plugins.c_family.codegraph import CFamilyCodeGraphProvider

                language = sys.argv[1]
                path = f"driver.{language}"
                source = b"int target(int a) { return a; }\\n" + b"".join(
                    b"int f%d(int a) { if (a > %d) return a * 2; return target(a); }\\n"
                    % (index, index)
                    for index in range(1000)
                )
                context = CodeGraphProviderContext(
                    get_language_name_for_path=lambda path: language,
                    has_language_file_role=lambda path, role: role == "source",
                    source_for_path=lambda path: source,
                )
                provider = CFamilyCodeGraphProvider(context)
                with ThreadPoolExecutor(max_workers=1) as executor:
                    result = executor.submit(
                        provider.build_graph, codebase_path=".", files=(path,)
                    ).result()
                assert result.failed_files == (), result.diagnostics
                assert result.diagnostics == ()
                assert result.processed_files == (path,)
                assert len(result.graph.nodes) == 1001
                suffix = "(int)" if language == "cpp" else ""
                for index in range(1000):
                    node = result.graph.get_node(f"{path}::f{index}{suffix}")
                    assert (node.line_number, node.end_line) == (index + 2, index + 2)
                    assert node.resolved_calls == [f"{path}::target{suffix}"]
                source_map = SourceMap.for_bytes(path, source)
                assert source_map.find_function_span(name="f999") == (1001, 1001)
                """
            ),
            language,
        ],
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr


@pytest.mark.parametrize(
    ("filename", "symbol_suffix"),
    [("main.c", ""), ("main.cpp", "()"), ("main.h", ""), ("main.hpp", "()")],
)
def test_codegraph_service_uses_installed_parser_runtime(
    tmp_path, filename, symbol_suffix
):
    source = tmp_path / filename
    source.write_text(
        "void foo(void) {}\nint main(void) { foo(); return 0; }\n",
        encoding="utf-8",
    )
    events = []
    service = _codegraph_service(str(tmp_path), files=(str(source),))
    reference = service.materialize(progress_callback=events.append)
    graph = service.load(reference)
    done = [event for event in events if event["event"] == "codegraph_done"]
    assert done and not done[0]["errors"]
    assert graph.node_count() == 2
    assert graph.get_node(f"{filename}::main{symbol_suffix}").resolved_calls == [
        f"{filename}::foo{symbol_suffix}"
    ]


def test_c_family_provider_reports_partial_parse_without_dropping_file(tmp_path):
    source = tmp_path / "partial.c"
    source.write_text("void valid(void) {}\nvoid broken( {\n", encoding="utf-8")
    service = _codegraph_service(str(tmp_path), files=(str(source),))
    provider = service._providers["c_family"]

    with ThreadPoolExecutor(max_workers=1) as executor:
        result = executor.submit(
            provider.build_graph,
            codebase_path=str(tmp_path),
            files=(str(source),),
        ).result()

    assert result.processed_files == (str(source),)
    assert result.failed_files == ()
    assert result.graph.get_node("partial.c::valid") is not None
    assert len(result.diagnostics) == 1
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "codegraph.partial_parse"
    assert diagnostic.phase == "parse"
    assert diagnostic.severity == "warning"
    assert diagnostic.partial_output is True
    assert diagnostic.line == 2
    assert source.read_bytes()[diagnostic.start_byte : diagnostic.end_byte]


_CPP_HEADER = (
    "#pragma once\n"
    "namespace demo {\n"
    "inline int clamp_port(int port) { return port < 0 ? 0 : port; }\n"
    "class Server {\n"
    " public:\n"
    "  explicit Server(int port) : port_(clamp_port(port)) {}\n"
    "  int port() const { return port_; }\n"
    " private:\n"
    "  int port_;\n"
    "};\n"
    "}  // namespace demo\n"
)


def _build_c_family_graph(tmp_path, *names):
    paths = tuple(str(tmp_path / name) for name in names)
    service = _codegraph_service(str(tmp_path), files=paths)
    return service._providers["c_family"].build_graph(
        codebase_path=str(tmp_path),
        files=paths,
    )


def _graph_symbols(result):
    return {key.split("::", 1)[1] for key in result.graph.nodes}


def test_c_family_provider_parses_cpp_header_with_cpp_grammar(tmp_path):
    (tmp_path / "widget.h").write_text(_CPP_HEADER, encoding="utf-8")
    (tmp_path / "widget.hpp").write_text(_CPP_HEADER, encoding="utf-8")

    header = _build_c_family_graph(tmp_path, "widget.h")
    reference = _build_c_family_graph(tmp_path, "widget.hpp")

    assert len(_graph_symbols(reference)) >= 3
    assert _graph_symbols(header) == _graph_symbols(reference)
    assert header.graph.edge_count() == reference.graph.edge_count() > 0
    assert header.diagnostics == ()
    assert header.failed_files == ()


def test_c_family_provider_keeps_c_grammar_for_valid_c_header(tmp_path):
    (tmp_path / "plain.h").write_text(
        "static inline int add(int a, int b) { return a + b; }\n",
        encoding="utf-8",
    )

    result = _build_c_family_graph(tmp_path, "plain.h")

    assert result.graph.get_node("plain.h::add") is not None
    assert result.diagnostics == ()


@pytest.mark.parametrize("extension", (".h", ".hpp"))
@pytest.mark.parametrize(
    "condition",
    ("ENABLED(FEATURE)", "!ENABLED(FEATURE)", "ENABLED(FEATURE) && 1", "'a'"),
)
def test_header_keeps_functions_under_unknown_macro_conditions(
    tmp_path, extension, condition
):
    name = f"shared{extension}"
    (tmp_path / name).write_text(
        "#define ENABLED(feature) 1\n"
        f"#if {condition}\n"
        "int guarded(void) { return 1; }\n"
        "#else\n"
        "int alternative(void) { return 0; }\n"
        "#endif\n"
        "int plain(void) { return 2; }\n",
        encoding="utf-8",
    )

    result = _build_c_family_graph(tmp_path, name)

    assert result.failed_files == ()
    assert result.diagnostics == ()
    signature = "()" if extension == ".hpp" else ""
    for function in ("guarded", "alternative", "plain"):
        assert result.graph.get_node(f"{name}::{function}{signature}") is not None


@pytest.mark.parametrize(
    ("declaration", "storage", "resolves"),
    (
        ('extern "C" int api(void);', "", True),
        ('extern "C" { int api(void); }', "", True),
        ('extern "C++" { extern "C" int api(void); }', "", True),
        ("int api(void);", "", False),
        ('extern "C++" int api(void);', "", False),
        ('extern "C" { extern "C++" int api(void); }', "", False),
        ('extern "C" { static int api(void); }', "", False),
        ('extern "C" { struct Widget { int api(void); }; }', "", False),
        ('#if 0\nextern "C" int api(void);\n#endif', "", False),
        ('extern "C" int api(void);', "static ", False),
    ),
)
def test_shared_header_respects_c_linkage(tmp_path, declaration, storage, resolves):
    (tmp_path / "shared.h").write_text(
        "#ifdef __cplusplus\n"
        f"{declaration}\n"
        "#else\n"
        f"{storage}int api(void) {{ return 1; }}\n"
        "int c_only(void) { return 2; }\n"
        "#endif\n",
        encoding="utf-8",
    )
    (tmp_path / "main.c").write_text(
        '#include "shared.h"\nint c_entry(void) { return api(); }\n',
        encoding="utf-8",
    )
    (tmp_path / "client.cpp").write_text(
        '#include "shared.h"\n'
        "int cpp_entry() { return api(); }\n"
        "int cpp_indirect() { int (*fp)(void) = &api; return fp(); }\n"
        "int (*cpp_callback)(void) = &api;\n"
        "int invalid_entry() { return c_only(); }\n",
        encoding="utf-8",
    )

    result = _build_c_family_graph(tmp_path, "shared.h", "main.c", "client.cpp")
    graph = result.graph

    assert result.failed_files == ()
    assert result.diagnostics == ()
    assert graph.get_node("shared.h::api").language == "c"
    assert graph.get_node("main.c::c_entry").resolved_calls == (
        [] if storage else ["shared.h::api"]
    )
    targets = ["shared.h::api"] if resolves else []
    direct = graph.get_node("client.cpp::cpp_entry()")
    indirect = graph.get_node("client.cpp::cpp_indirect()")
    assert direct.resolved_calls == targets
    assert graph.unresolved_calls_for(direct) == ([] if resolves else ["api"])
    assert indirect.resolved_calls == targets
    references = [ref.target_ids for ref in indirect.references if ref.symbol == "api"]
    assert references == [tuple(targets)]
    callback = graph.globals["client.cpp::cpp_callback"]
    assert callback.references[0].target_ids == tuple(targets)
    assert graph.get_node("client.cpp::invalid_entry()").resolved_calls == []


@pytest.mark.parametrize(
    "guard",
    (
        "#ifdef __cplusplus",
        "#if defined(__cplusplus)",
        "#if defined __cplusplus",
        "#if __cplusplus",
        "#if !(!defined(__cplusplus))",
        "#if defined(__cplusplus) || 0",
        "#if defined(__cplusplus) && 1",
        "#if defined(__cplusplus) == 1",
        "#if (__cplusplus)",
        "#if 0\n#elif defined(__cplusplus)",
    ),
)
def test_shared_header_preserves_c_and_cpp_callers(tmp_path, guard):
    (tmp_path / "shared.h").write_text(
        "int shared(void) { return 7; }\n"
        f"{guard}\n"
        "class Widget { public: int value() { return shared(); } };\n"
        "int cpp_only(void) { return shared(); }\n"
        "#else\n"
        "int c_only(void) { return shared(); }\n"
        "#endif\n",
        encoding="utf-8",
    )
    for name in ("main.c", "client.cpp"):
        (tmp_path / name).write_text(
            '#include "shared.h"\n'
            "int entry(void) { return shared() + cpp_only() + c_only(); }\n"
            "int indirect(void) { int (*fp)(void) = &shared; return fp(); }\n",
            encoding="utf-8",
        )

    result = _build_c_family_graph(tmp_path, "shared.h", "main.c", "client.cpp")
    graph = result.graph
    c_caller = graph.get_node("main.c::entry")
    cpp_caller = graph.get_node("client.cpp::entry()")

    assert graph.get_node("shared.h::shared").language == "c"
    assert set(c_caller.resolved_calls) == {"shared.h::shared", "shared.h::c_only"}
    assert graph.unresolved_calls_for(c_caller) == ["cpp_only"]
    assert set(cpp_caller.resolved_calls) == {
        "shared.h::shared()",
        "shared.h::cpp_only()",
    }
    assert graph.unresolved_calls_for(cpp_caller) == ["c_only"]
    for name, target in (
        ("shared.h::Widget::value()", "shared.h::shared()"),
        ("main.c::indirect", "shared.h::shared"),
        ("client.cpp::indirect()", "shared.h::shared()"),
    ):
        assert graph.get_node(name).resolved_calls == [target]
    assert result.diagnostics == ()
    assert result.failed_files == ()


@pytest.mark.parametrize(
    "guard",
    (
        "#ifndef __cplusplus",
        "#if !defined(__cplusplus)",
        "#if defined(__cplusplus) == 0",
    ),
)
def test_shared_header_preserves_alternative_definitions(tmp_path, guard):
    (tmp_path / "shared.h").write_text(
        f"{guard}\n"
        "int selected(void) { return 1; }\n"
        "#else\n"
        "class Widget { public: int value() { return 0; } };\n"
        "int selected(void) { return 2; }\n"
        "#endif\n",
        encoding="utf-8",
    )
    for name in ("main.c", "client.cpp"):
        (tmp_path / name).write_text(
            '#include "shared.h"\nint entry(void) { return selected(); }\n',
            encoding="utf-8",
        )

    result = _build_c_family_graph(tmp_path, "shared.h", "main.c", "client.cpp")

    assert result.graph.get_node("main.c::entry").resolved_calls == [
        "shared.h::selected"
    ]
    assert result.graph.get_node("client.cpp::entry()").resolved_calls == [
        "shared.h::selected()"
    ]
    assert result.diagnostics == ()


def test_shared_header_excludes_nested_cpp_version_guard_from_c(tmp_path):
    (tmp_path / "shared.h").write_text(
        "int shared(void) { return 1; }\n"
        "#ifdef FEATURE\n"
        "#if defined(__cplusplus) && __cplusplus >= 201103L\n"
        "class Widget { public: int value() { return 0; } };\n"
        "int cpp_only(void) { return 2; }\n"
        "#endif\n"
        "int maybe_shared(void) { return 3; }\n"
        "#endif\n",
        encoding="utf-8",
    )
    (tmp_path / "main.c").write_text(
        '#include "shared.h"\n'
        "int entry(void) { return shared() + maybe_shared() + cpp_only(); }\n",
        encoding="utf-8",
    )

    result = _build_c_family_graph(tmp_path, "shared.h", "main.c")
    caller = result.graph.get_node("main.c::entry")

    assert set(caller.resolved_calls) == {
        "shared.h::shared",
        "shared.h::maybe_shared",
    }
    assert result.graph.unresolved_calls_for(caller) == ["cpp_only"]
    assert result.graph.get_node("shared.h::cpp_only()") is not None


def test_c_header_with_only_cpp_visible_functions_recovers_cpp_definitions(tmp_path):
    (tmp_path / "shared.h").write_text(
        "#ifdef __cplusplus\nint cpp_only(void) { return 1; }\n#endif\n",
        encoding="utf-8",
    )

    result = _build_c_family_graph(tmp_path, "shared.h")

    assert result.graph.get_node("shared.h::cpp_only") is None
    assert result.graph.get_node("shared.h::cpp_only()").language == "cpp"
    assert result.diagnostics == ()


@pytest.mark.parametrize("guard", ("#ifdef __cplusplus", "#if defined(__cplusplus)"))
@pytest.mark.parametrize("cpp_syntax", (False, True))
@pytest.mark.parametrize("c_linkage", (False, True))
def test_shared_header_keeps_language_specific_function_bodies(
    tmp_path, guard, cpp_syntax, c_linkage
):
    cpp_guard = "if constexpr (true) " if cpp_syntax else ""
    declaration = (
        'extern "C" { int shared(void); int wrapper(void); }' if c_linkage else ""
    )
    (tmp_path / "shared.h").write_text(
        f"{guard}\n"
        f"{declaration}\n"
        "int cpp_only(void) { return 2; }\n"
        "#else\n"
        "int c_only(void) { return 3; }\n"
        "#endif\n"
        "int shared(void) {\n"
        f"{guard}\n"
        "    int (*fp)(void) = cpp_only;\n"
        f"    {cpp_guard}return fp() + cpp_only();\n"
        "#else\n"
        "    int (*fp)(void) = c_only;\n"
        "    return fp() + c_only();\n"
        "#endif\n"
        "}\n"
        "int wrapper(void) { return shared(); }\n",
        encoding="utf-8",
    )
    for name in ("main.c", "client.cpp"):
        (tmp_path / name).write_text(
            '#include "shared.h"\nint entry(void) { return wrapper(); }\n',
            encoding="utf-8",
        )

    result = _build_c_family_graph(tmp_path, "shared.h", "main.c", "client.cpp")
    graph = result.graph

    for caller, suffix, target in (
        ("main.c::entry", "", "c_only"),
        ("client.cpp::entry()", "()", "cpp_only()"),
    ):
        assert graph.get_node(caller).resolved_calls == [f"shared.h::wrapper{suffix}"]
        assert graph.get_node(f"shared.h::wrapper{suffix}").resolved_calls == [
            f"shared.h::shared{suffix}"
        ]
        shared = graph.get_node(f"shared.h::shared{suffix}")
        assert shared.resolved_calls == [f"shared.h::{target}"]
        assert len(shared.call_sites) == 2
        assert all(
            call.target_ids == (f"shared.h::{target}",) for call in shared.call_sites
        )
        assert [reference.target_ids for reference in shared.references] == [
            (f"shared.h::{target}",)
        ]
        assert len(shared.assignments) == 1
        assert len(shared.returns) == 1
    assert result.diagnostics == ()


@pytest.mark.parametrize("same_global_name", (False, True))
def test_shared_header_keeps_global_callback_entrypoints(tmp_path, same_global_name):
    cpp_global = "callback" if same_global_name else "cpp_callback"
    (tmp_path / "shared.h").write_text(
        "#ifdef __cplusplus\n"
        "class Widget { public: int value() { return 1; } };\n"
        "static int cpp_target(void) { return 2; }\n"
        f"int (*{cpp_global})(void) = cpp_target;\n"
        "#else\n"
        "static int c_target(void) { return 3; }\n"
        "int (*callback)(void) = c_target;\n"
        "#endif\n",
        encoding="utf-8",
    )

    result = _build_c_family_graph(tmp_path, "shared.h")
    graph = result.graph

    references = {
        reference.symbol: reference.target_ids
        for construct in graph.globals.values()
        for reference in construct.references
    }
    assert references == {
        "c_target": ("shared.h::c_target",),
        "cpp_target": ("shared.h::cpp_target()",),
    }
    assert graph.get_node("shared.h::c_target").is_public_entrypoint
    assert graph.get_node("shared.h::cpp_target()").is_public_entrypoint
    assert result.diagnostics == ()


@pytest.mark.parametrize("failure", ("exception", "unavailable", "invalid"))
def test_header_reports_failed_recovery_with_clean_c_syntax(tmp_path, failure):
    path = tmp_path / "shared.h"
    path.write_text(
        "int shared(void) { return 1; }\n"
        "#ifdef __cplusplus\nint cpp_only(void) { return 2; }\n#endif\n",
        encoding="utf-8",
    )
    provider = _codegraph_service(str(tmp_path))._providers["c_family"]
    runtime = provider._extractor._runtimes["cpp"]
    if failure == "exception":
        runtime.parse_file = Mock(side_effect=RuntimeError("parser failed"))
    elif failure == "unavailable":
        runtime._available = False
    else:
        invalid = runtime.parse_file(str(tmp_path), path.name, source=b"void broken( {")
        runtime.parse_file = Mock(return_value=invalid)

    result = provider.build_graph(codebase_path=str(tmp_path), files=(str(path),))

    assert result.graph.get_node("shared.h::shared") is not None
    assert result.graph.get_node("shared.h::cpp_only") is None
    assert result.processed_files == (str(path),)
    assert result.failed_files == ()
    assert len(result.diagnostics) == 1
    diagnostic = result.diagnostics[0]
    assert diagnostic.code == "codegraph.partial_parse"
    assert diagnostic.severity == "warning"
    assert diagnostic.partial_output
    assert "C++" in diagnostic.message


@pytest.mark.parametrize("failure", (RuntimeError, CancelledError))
def test_header_fallback_preserves_parse_failure_and_cancellation(tmp_path, failure):
    path = tmp_path / "shared.h"
    path.write_text("int shared(void) { return 1; }\n" + _CPP_HEADER, encoding="utf-8")
    provider = _codegraph_service(str(tmp_path))._providers["c_family"]
    provider._extractor._runtimes["cpp"].parse_file = Mock(side_effect=failure)

    if failure is CancelledError:
        with pytest.raises(CancelledError):
            provider.build_graph(codebase_path=str(tmp_path), files=(str(path),))
    else:
        result = provider.build_graph(codebase_path=str(tmp_path), files=(str(path),))
        assert result.graph.get_node("shared.h::shared") is not None
        assert [d.code for d in result.diagnostics] == ["codegraph.partial_parse"]


@pytest.mark.parametrize(
    "profiled", (b"", b"int shared(void) { return 1; }\n", _CPP_HEADER.encode())
)
def test_header_fallback_uses_profiled_source(tmp_path, profiled):
    path = tmp_path / "shared.h"
    path.write_text("this is invalid source on disk", encoding="utf-8")
    service = _codegraph_service(
        str(tmp_path), files=(str(path),), source_for_path=lambda _path: profiled
    )

    result = service._providers["c_family"].build_graph(
        codebase_path=str(tmp_path), files=(str(path),)
    )

    if profiled == _CPP_HEADER.encode():
        assert any(
            node.name == "port" and node.language == "cpp"
            for node in result.graph.nodes.values()
        )
    elif profiled:
        assert result.graph.get_node("shared.h::shared") is not None
    else:
        assert result.graph.nodes == {}
    assert result.diagnostics == ()
    assert result.failed_files == ()


def test_c_family_provider_keeps_partial_parse_warning_for_invalid_header(tmp_path):
    (tmp_path / "broken.h").write_text(
        "void valid(void) {}\nvoid broken( {\n",
        encoding="utf-8",
    )

    result = _build_c_family_graph(tmp_path, "broken.h")

    assert result.graph.get_node("broken.h::valid") is not None
    assert [diagnostic.code for diagnostic in result.diagnostics] == [
        "codegraph.partial_parse"
    ]


@pytest.mark.parametrize(
    ("name", "text", "codes", "function"),
    (
        (
            "platform.h",
            "#define DRAM_BASE 0x80000000\n#define DRAM_SIZE 0x4000000",
            [],
            None,
        ),
        ("main.c", "int main(void) { return 0; }", [], "main.c::main"),
        (
            "broken.c",
            "void valid(void) {}\nvoid broken( {",
            ["codegraph.partial_parse"],
            "broken.c::valid",
        ),
    ),
)
def test_c_family_provider_accepts_source_without_final_newline(
    tmp_path, name, text, codes, function
):
    (tmp_path / name).write_text(text, encoding="utf-8")

    result = _build_c_family_graph(tmp_path, name)

    assert [diagnostic.code for diagnostic in result.diagnostics] == codes
    if function is not None:
        assert result.graph.get_node(function) is not None


def test_c_codegraph_recovers_generic_macro_wrapped_function_definitions(tmp_path):
    source = tmp_path / "wrapped.c"
    source.write_text(
        "#define FUNCTION_WRAPPER(result, name, parameters, attributes) attributes result name parameters\n"
        "#define DISCARDING_WRAPPER(result, name, parameters, attributes) result name parameters\n"
        "void target(void) {}\n"
        "#if ENABLED\n"
        "FUNCTION_WRAPPER(void, wrapped, (int first, int second), PNG_NORETURN)\n"
        "{\n"
        "  target();\n"
        "}\n"
        "#endif\n"
        "static FUNCTION_WRAPPER(void, hidden, (void), private)\n"
        "{\n"
        "  target();\n"
        "}\n"
        "DISCARDING_WRAPPER(void, returning, (void), PNG_NORETURN)\n"
        "{\n"
        "  target();\n"
        "}\n"
        "FUNCTION_WRAPPER(void, declaration_only, (void), exported);\n"
        "_Noreturn void fatal(void) { target(); }\n"
        "__attribute__((noreturn)) void gnu_fatal(void) { target(); }\n"
        "__attribute__((__noreturn__)) void gnu_fatal_alt(void) { target(); }\n"
        "__declspec(noreturn) void msvc_fatal(void) { target(); }\n"
        '__attribute__((deprecated("noreturn"))) void deprecated_only(void) {}\n'
        "void might_noreturn(void) {}\n"
        "void takes_noreturn(int noreturn) {}\n"
        "void caller(void) { wrapped(1, 2); }\n",
        encoding="utf-8",
    )
    service = _codegraph_service(str(tmp_path), files=(str(source),))
    provider = service._providers["c_family"]

    with ThreadPoolExecutor(max_workers=1) as executor:
        result = executor.submit(
            provider.build_graph,
            codebase_path=str(tmp_path),
            files=(str(source),),
        ).result()

    wrapped = result.graph.get_node("wrapped.c::wrapped")
    assert wrapped is not None
    assert (wrapped.line_number, wrapped.end_line) == (5, 8)
    assert wrapped.parameter_count == 2
    assert wrapped.calls == ["target"]
    assert wrapped.resolved_calls == ["wrapped.c::target"]
    assert result.graph.get_node("wrapped.c::caller").resolved_calls == [
        "wrapped.c::wrapped"
    ]
    hidden = result.graph.get_node("wrapped.c::hidden")
    assert hidden is not None
    assert hidden.parameter_count == 0
    assert hidden.has_internal_linkage is True
    assert hidden.is_public_entrypoint is False
    assert wrapped.tags["syntax.macro_function_arguments"].value == "PNG_NORETURN"
    assert (
        wrapped.tags["syntax.macro_function_arguments"].reason
        == "FUNCTION_WRAPPER definitions reference non-signature wrapper argument tokens at line 5"
    )
    assert result.graph.get_node("wrapped.c::returning").tags == {}
    assert (
        result.graph.get_node("wrapped.c::fatal").tags["control.noreturn"].value
        == "_Noreturn"
    )
    assert (
        result.graph.get_node("wrapped.c::gnu_fatal").tags["control.noreturn"].value
        == "GNU noreturn attribute"
    )
    assert (
        result.graph.get_node("wrapped.c::gnu_fatal_alt").tags["control.noreturn"].value
        == "GNU noreturn attribute"
    )
    assert (
        result.graph.get_node("wrapped.c::msvc_fatal").tags["control.noreturn"].value
        == "MSVC noreturn declspec"
    )
    assert result.graph.get_node("wrapped.c::deprecated_only").tags == {}
    assert result.graph.get_node("wrapped.c::might_noreturn").tags == {}
    assert result.graph.get_node("wrapped.c::takes_noreturn").tags == {}
    assert result.graph.get_node("wrapped.c::declaration_only") is None
    assert all(
        "FUNCTION_WRAPPER" not in node.calls for node in result.graph.nodes.values()
    )
    assert result.processed_files == (str(source),)
    assert result.failed_files == ()
    assert [diagnostic.code for diagnostic in result.diagnostics] == [
        "codegraph.partial_parse"
    ]


@pytest.mark.parametrize("annotation", ["__preserve_symbol", "PROJECT_ENTRY_ATTRIBUTE"])
def test_c_recovers_an_annotated_function_without_moving_its_body(tmp_path, annotation):
    source = tmp_path / "startup.c"
    text = (
        "static void before(void) {}\r\n"
        f"void {annotation} /* entry */\r\nReset_Handler(void)\r\n"
        "{\r\n    before();\r\n}\r\n"
        "void after(void) { Reset_Handler(); }\r\n"
    ).encode()
    source.write_bytes(text)
    marker = annotation.encode()
    parsed = TreeSitterRuntime("c").parse_file(str(tmp_path), source.name)
    assert parsed.parse_source == text.replace(marker, b" " * len(marker))
    assert not parsed.tree.root_node.has_error
    assert source.read_bytes() == text
    service = _codegraph_service(str(tmp_path), files=(str(source),))
    graph = service.load(service.materialize())
    entry = graph.get_node("startup.c::Reset_Handler")
    assert entry.start_byte == text.index(b"void " + marker)
    assert entry.resolved_calls == ["startup.c::before"]
    assert graph.get_node("startup.c::after").resolved_calls == [entry.unique_name]


@pytest.mark.parametrize(
    "declaration",
    [
        "int __preserve_symbol; void other(void) {}",
        "void __preserve_symbol(void) {}",
        "int ordinary_variable_name\nother(void) {}",
        "int __missing_semicolon\nvoid other(void) {}",
        "void __preserve_symbol other(void);",
    ],
)
def test_c_does_not_erase_identifiers_to_manufacture_a_definition(
    tmp_path, declaration
):
    source = (declaration + "\nvoid unrelated(void) { int x = ; }\n").encode()
    parsed = TreeSitterRuntime("c").parse_file(str(tmp_path), "unit.c", source=source)
    assert parsed.parse_source == source
    assert parsed.tree.root_node.has_error


@pytest.mark.parametrize(
    "body",
    (
        "before();",
        "if (ready()) before();",
        "while (ready()) before();",
        "for (; ready(); ) before();",
    ),
)
def test_c_codegraph_recovers_after_declaration_annotation_macro(tmp_path, body):
    source = tmp_path / "annotation.c"
    source.write_text(
        "static void before(void) {}\n"
        "static int ready(void) { return 1; }\n"
        "static __ALIGNED(4) uint8_t buffer[4];\n"
        f"static void after(void) {{ {body} }}\n"
        "static __ALIGNED(8) uint8_t second[8];\n"
        "static void last(void) { after(); }\n",
        encoding="utf-8",
    )
    original = source.read_bytes()
    runtime = TreeSitterRuntime("c")

    parsed = runtime.parse_file(str(tmp_path), source.name)

    assert len(parsed.parse_source) == len(original)
    assert parsed.parse_source.index(b"before") == original.index(b"before")
    assert parsed.parse_source.index(b"after") == original.index(b"after")
    annotation = slice(original.index(b"__ALIGNED"), original.index(b"uint8_t"))
    assert parsed.parse_source[annotation].strip() == b""
    function = slice(
        original.index(b"static void after"), original.index(b"static __ALIGNED(8)")
    )
    assert parsed.parse_source[function] == original[function]

    service = _codegraph_service(str(tmp_path), files=(str(source),))
    graph = service.load(service.materialize())
    assert graph.get_node("annotation.c::before") is not None
    after = graph.get_node("annotation.c::after")
    assert after is not None
    assert after.start_byte == original.index(b"static void after")
    expected_calls = {"annotation.c::before"}
    if "ready()" in body:
        expected_calls.add("annotation.c::ready")
    if body.startswith("if"):
        assert next(
            call for call in after.call_sites if call.symbol == "before"
        ).conditions
    elif body.startswith(("while", "for")):
        assert len(after.loops) == 1
        assert after.loops[0].condition.text == "ready()"
    assert set(after.resolved_calls) == expected_calls
    assert graph.get_node("annotation.c::last").resolved_calls == [
        "annotation.c::after"
    ]


@pytest.mark.parametrize(
    "signature",
    (
        "(__typeof__(1) value)",
        "(_Atomic(int) value)",
        "(int value) __attribute__((noinline))",
    ),
)
def test_declaration_recovery_preserves_signatures_and_graph_facts(tmp_path, signature):
    source = tmp_path / "annotation.c"
    original = (
        "#define ALIGN(n) __attribute__((aligned(n)))\n"
        "static void before(void) {}\n"
        "static ALIGN(4) unsigned char buffer[4];\n"
        f"void target{signature} {{ before(); }}\n"
        "void after(void) { target(0); }\n"
    ).encode()
    source.write_bytes(original)
    annotation = b"ALIGN(4)"
    expected = original.replace(annotation, b" " * len(annotation))

    parsed = TreeSitterRuntime("c").parse_file(str(tmp_path), source.name)
    assert parsed.parse_source == expected
    service = _codegraph_service(str(tmp_path), files=(str(source),))
    recovered = service.load(service.materialize())
    assert recovered.get_node("annotation.c::target").resolved_calls == [
        "annotation.c::before"
    ]
    assert recovered.get_node("annotation.c::after").resolved_calls == [
        "annotation.c::target"
    ]

    source.write_bytes(expected)
    control = service.load(service.materialize())
    assert recovered.nodes == control.nodes


def test_c_codegraph_resolves_wrapper_annotations_across_files(tmp_path):
    source = tmp_path / "a_use.c"
    source.write_text(
        "CROSS_FILE_WRAPPER(void, fatal, (void), PROJECT_NORETURN)\n{\n}\n",
        encoding="utf-8",
    )
    definitions = tmp_path / "z_definitions.h"
    definitions.write_text(
        "#define CROSS_FILE_WRAPPER(result, name, parameters, attributes) "
        "attributes result name parameters\n",
        encoding="utf-8",
    )
    service = _codegraph_service(
        str(tmp_path),
        files=(str(source), str(definitions)),
    )

    graph = service.load(service.materialize())

    fatal = graph.get_node("a_use.c::fatal")
    assert fatal is not None
    assert fatal.tags["syntax.macro_function_arguments"].value == "PROJECT_NORETURN"
    assert "control.noreturn" not in fatal.tags


def test_cpp_codegraph_reads_exact_noreturn_attribute_names(tmp_path):
    source = tmp_path / "attributes.cpp"
    source.write_text(
        "[[noreturn]] void fatal() {}\n"
        "[[vendor::noreturn]] void vendor_fatal() {}\n"
        '[[deprecated("noreturn")]] void deprecated_only() {}\n'
        "void named_noreturn(int noreturn) {}\n",
        encoding="utf-8",
    )
    service = _codegraph_service(str(tmp_path), files=(str(source),))

    graph = service.load(service.materialize())

    assert (
        graph.nodes["attributes.cpp::fatal()"].tags["control.noreturn"].value
        == "[[noreturn]]"
    )
    assert (
        graph.nodes["attributes.cpp::vendor_fatal()"].tags["control.noreturn"].value
        == "[[noreturn]]"
    )
    assert graph.nodes["attributes.cpp::deprecated_only()"].tags == {}
    assert graph.nodes["attributes.cpp::named_noreturn(int)"].tags == {}


def test_cpp_codegraph_normalizes_parameter_declarators(tmp_path):
    source = tmp_path / "parameters.cpp"
    source.write_text(
        "template<typename T> struct wrapper {};\n"
        "struct state {};\n"
        "void sample(state *state_ptr, wrapper<int*> value, int *&out) {}\n",
        encoding="utf-8",
    )
    service = _codegraph_service(str(tmp_path), files=(str(source),))

    graph = service.load(service.materialize())

    assert graph.nodes[
        "parameters.cpp::sample(state*,wrapper<int*>,int*&)"
    ].parameters == (
        FunctionParameter("state_ptr", "state*"),
        FunctionParameter("value", "wrapper<int*>"),
        FunctionParameter("out", "int*&"),
    )


def test_c_codegraph_preserves_value_control_and_field_evidence(tmp_path):
    source = tmp_path / "semantic.c"
    source.write_text(
        "typedef unsigned char *byte_ptr;\n"
        "struct state { unsigned char *value; };\n"
        "void getter(struct state *state, unsigned char **out) {\n"
        "  if (out != 0) *out = state->value;\n"
        "}\n"
        "void transformed_getter(struct state *state, unsigned char **out) {\n"
        "  *out = decode(state->value);\n"
        "}\n"
        "void parenthesized_getter(struct state *state, unsigned char **out) {\n"
        "  *out = (state->value);\n"
        "}\n"
        "void alias_getter(struct state *state, byte_ptr *out) {\n"
        "  *out = state->value;\n"
        "}\n"
        "void alias_setter(struct state *state, byte_ptr input) {\n"
        "  release(state, state->value); consume(input);\n"
        "}\n"
        "void setter(struct state *state, unsigned char *value, unsigned size) {\n"
        "  if (value != 0) {\n"
        "    release(state, state->value);\n"
        "    state->value = allocate(size);\n"
        "    copy(state->value, value, size);\n"
        "  }\n"
        "}\n"
        "void stuck(unsigned skip) {\n"
        "  while (skip > 0) { unsigned len = skip; read_bytes(len); }\n"
        "}\n"
        "void progressing(unsigned skip) {\n"
        "  while (skip > 0) { --skip; }\n"
        "}\n"
        "void pointer_init(unsigned size) {\n"
        "  unsigned char *buffer = allocate(size);\n"
        "  if (is_ready(buffer)) copy(buffer, buffer, size);\n"
        "}\n"
        "void unevaluated(int *pointer) {\n"
        "  consume(sizeof *pointer);\n"
        "}\n"
        "void loop_conditions(int flag) {\n"
        "  do { read_bytes(1); } while (flag);\n"
        "  for (read_bytes(2); flag; read_bytes(3)) read_bytes(4);\n"
        "}\n"
        "void field_loop(struct state *state) {\n"
        "  while (state->value != 0) { state->value = 0; consume(&state->value); }\n"
        "}\n",
        encoding="utf-8",
    )
    service = _codegraph_service(str(tmp_path), files=(str(source),))

    graph = service.load(service.materialize())

    getter = graph.nodes["semantic.c::getter"]
    assert len(getter.assignments) == 1
    assignment = getter.assignments[0]
    assert assignment.target.text == "*out"
    assert assignment.target.identifiers == ("out",)
    assert assignment.value.text == "state->value"
    assert assignment.value.identifiers == ("state",)
    assert assignment.value.field_paths == ("state.value",)
    assert assignment.value.direct_field_path == "state.value"
    assert assignment.operator == "="
    assert [(item.expression.text, item.truth) for item in assignment.conditions] == [
        ("out != 0", True)
    ]
    assert (
        source.read_bytes()[assignment.start_byte : assignment.end_byte]
        == b"*out = state->value"
    )

    transformed = graph.nodes["semantic.c::transformed_getter"]
    assert transformed.assignments[0].value.field_paths == ("state.value",)
    assert transformed.assignments[0].value.direct_field_path == ""

    parenthesized = graph.nodes["semantic.c::parenthesized_getter"]
    assert parenthesized.assignments[0].value.direct_field_path == "state.value"

    alias_getter = graph.nodes["semantic.c::alias_getter"]
    alias_setter = graph.nodes["semantic.c::alias_setter"]
    assert alias_getter.parameters[1] == FunctionParameter("out", "byte_ptr*")
    assert alias_setter.parameters[1] == FunctionParameter("input", "byte_ptr")

    setter = graph.nodes["semantic.c::setter"]
    release = next(call for call in setter.call_sites if call.symbol == "release")
    copy = next(call for call in setter.call_sites if call.symbol == "copy")
    assert [argument.text for argument in release.arguments] == [
        "state",
        "state->value",
    ]
    assert release.arguments[1].field_paths == ("state.value",)
    assert [(item.expression.text, item.truth) for item in release.conditions] == [
        ("value != 0", True)
    ]
    assert [argument.text for argument in copy.arguments] == [
        "state->value",
        "value",
        "size",
    ]

    stuck = graph.nodes["semantic.c::stuck"]
    progressing = graph.nodes["semantic.c::progressing"]
    assert len(stuck.loops) == 1
    assert stuck.loops[0].written_identifiers == ("len",)
    assert stuck.loops[0].addressed_identifiers == ()
    assert stuck.loops[0].condition is not None
    assert stuck.loops[0].condition.text == "skip>0"
    assert stuck.loops[0].condition.identifiers == ("skip",)
    assert progressing.loops[0].written_identifiers == ("skip",)

    pointer_init = graph.nodes["semantic.c::pointer_init"]
    assert pointer_init.parameters == (FunctionParameter("size", "unsigned"),)
    pointer_assignment = pointer_init.assignments[0]
    allocate = next(
        call for call in pointer_init.call_sites if call.symbol == "allocate"
    )
    is_ready = next(
        call for call in pointer_init.call_sites if call.symbol == "is_ready"
    )
    guarded_copy = next(
        call for call in pointer_init.call_sites if call.symbol == "copy"
    )
    assert pointer_assignment.target.text == "buffer"
    assert allocate.result is not None
    assert allocate.result.text == "buffer"
    assert is_ready.conditions == ()
    assert [item.expression.text for item in guarded_copy.conditions] == [
        "is_ready(buffer)"
    ]

    unevaluated = graph.nodes["semantic.c::unevaluated"]
    assert unevaluated.call_sites[0].arguments[0].text == "sizeof*pointer"
    assert unevaluated.call_sites[0].arguments[0].identifiers == ()

    loop_conditions = graph.nodes["semantic.c::loop_conditions"]
    assert all(call.conditions == () for call in loop_conditions.call_sites)

    field_loop = graph.nodes["semantic.c::field_loop"]
    assert field_loop.loops[0].condition is not None
    assert field_loop.loops[0].condition.identifiers == ("state",)
    assert field_loop.loops[0].condition.field_paths == ("state.value",)
    assert field_loop.loops[0].written_identifiers == ()
    assert field_loop.loops[0].addressed_identifiers == ()


def test_c_codegraph_derives_conditional_nonnull_return_contracts(
    tmp_path: Path,
) -> None:
    source = tmp_path / "contracts.c"
    source.write_text(
        "_Noreturn void fatal(void) { for (;;) {} }\n"
        "void *raw(void *context);\n"
        "void *checked(void *context) {\n"
        "  void *result;\n"
        "  if (context == NULL) return NULL;\n"
        "  result = raw(context);\n"
        "  if (result == NULL) fatal();\n"
        "  return result;\n"
        "}\n"
        "void *forwarded(void *context) { return checked(context); }\n"
        "void observe(void);\n"
        "void *observed(void *context) {\n"
        "  void *result = checked(context);\n"
        "  observe();\n"
        "  return result;\n"
        "}\n"
        "void mutate(void **result);\n"
        "void *conditional(void *context, int ready) {\n"
        "  void *result;\n"
        "  if (ready) result = checked(context);\n"
        "  return result;\n"
        "}\n"
        "void *mutated(void *context) {\n"
        "  void *result = checked(context);\n"
        "  mutate(&result);\n"
        "  return result;\n"
        "}\n"
        "void *mutated_after_check(void *context) {\n"
        "  void *result = raw(context);\n"
        "  if (result == NULL) fatal();\n"
        "  mutate(&result);\n"
        "  return result;\n"
        "}\n"
        "\n",
        encoding="utf-8",
    )
    service = _codegraph_service(str(tmp_path), files=(str(source),))
    graph = service.load(service.materialize())

    checked = graph.nodes["contracts.c::checked"]
    assert checked.returns[0].returns_null is True
    assert checked.returns[-1].value is not None
    assert checked.returns[-1].value.direct_identifier == "result"
    assert checked.returns[0].conditions[0].null_condition is not None
    assert (
        checked.returns[0].conditions[0].null_condition.when_false[0].is_null is False
    )

    contracts = augment_function_contracts(graph)
    checked_transfer = contracts[checked.unique_name].normal_return_transfers
    assert len(checked_transfer) == 1
    assert checked_transfer[0].requirements[0].atom.subject == ParameterSubject(
        checked.unique_name,
        0,
    )
    forwarded = contracts["contracts.c::forwarded"].normal_return_transfers
    assert len(forwarded) == 1
    assert forwarded[0].requirements[0].atom.subject == ParameterSubject(
        "contracts.c::forwarded",
        0,
    )
    observed = contracts["contracts.c::observed"].normal_return_transfers
    assert len(observed) == 1
    assert observed[0].requirements[0].atom.subject == ParameterSubject(
        "contracts.c::observed",
        0,
    )
    assert not contracts["contracts.c::conditional"].normal_return_transfers
    assert not contracts["contracts.c::mutated"].normal_return_transfers
    assert not contracts["contracts.c::mutated_after_check"].normal_return_transfers


def _stored_records(graph):
    return tuple(
        _graph_records(graph, processed_files=(), failed_files=(), diagnostics=())
    )


def test_semantic_relationships_affect_stored_records_and_scoped_copies():
    target = _fn("src/target.c::target", 2)
    caller = _fn("src/caller.c::caller", 1, calls=["target"])
    caller.call_sites = [
        CallSite(
            "target",
            1,
            1,
            target_ids=(target.unique_name,),
            arguments=(CodeExpression("value", 1, 7, 12, identifiers=("value",)),),
        )
    ]
    caller.assignments = [
        ValueAssignment(
            target=CodeExpression("out", 1, 1, 4, identifiers=("out",)),
            value=CodeExpression("value", 1, 7, 12, identifiers=("value",)),
            operator="=",
            line=1,
            start_byte=1,
            end_byte=12,
            conditions=(
                ControlCondition(
                    CodeExpression("ready", 1, 13, 18, identifiers=("ready",)),
                    True,
                ),
            ),
        )
    ]
    graph = _graph(caller, target)
    without_semantics = graph.copy()
    without_semantics.nodes[caller.unique_name].assignments = []
    without_semantics.nodes[caller.unique_name].call_sites[0] = CallSite(
        "target",
        1,
        1,
        target_ids=(target.unique_name,),
    )

    focus = _copy_graph_nodes(graph, {caller.unique_name})

    assert _stored_records(graph) != _stored_records(without_semantics)
    assert focus.nodes[caller.unique_name].assignments == caller.assignments
    focus.nodes[caller.unique_name].assignments.clear()
    assert len(graph.nodes[caller.unique_name].assignments) == 1


def test_c_macro_recovery_does_not_turn_block_macros_into_functions(tmp_path):
    source = tmp_path / "block_macro.c"
    source.write_text(
        "#define FOREACH(item, collection) for (;;)\n"
        "void target(void) {}\n"
        "FOREACH(item, (list))\n"
        "{\n"
        "  target();\n"
        "}\n",
        encoding="utf-8",
    )
    service = _codegraph_service(str(tmp_path), files=(str(source),))

    graph = service.load(service.materialize())

    assert graph.get_node("block_macro.c::target") is not None
    assert graph.get_node("block_macro.c::item") is None


def test_c_macro_recovery_separates_preprocessor_alternative_functions(tmp_path):
    source = tmp_path / "alternatives.c"
    source.write_text(
        "#define FUNCTION_WRAPPER(result, name, parameters, attributes) result name parameters\n"
        "void target(void) {}\n"
        "void release(void)\n"
        "{\n"
        "#ifdef CUSTOM_RELEASE\n"
        "  target();\n"
        "}\n"
        "FUNCTION_WRAPPER(void, release_default, (void), exported)\n"
        "{\n"
        "#endif\n"
        "  target();\n"
        "}\n",
        encoding="utf-8",
    )
    service = _codegraph_service(str(tmp_path), files=(str(source),))

    graph = service.load(service.materialize())

    release = graph.get_node("alternatives.c::release")
    release_default = graph.get_node("alternatives.c::release_default")
    assert release is not None
    assert release_default is not None
    assert release.end_line < release_default.line_number
    assert release_default.resolved_calls == ["alternatives.c::target"]


def test_c_codegraph_keeps_all_structurally_possible_pointer_targets(tmp_path):
    source = tmp_path / "callbacks.c"
    source.write_text(
        "void first(void) {}\n"
        "void second(void) {}\n"
        "void dispatch(int condition) {\n"
        "  void (*callback)(void) = first;\n"
        "  callback();\n"
        "  if (condition) { callback = second; }\n"
        "  callback();\n"
        "}\n",
        encoding="utf-8",
    )
    service = _codegraph_service(str(tmp_path), files=(str(source),))

    graph = service.load(service.materialize())

    dispatch = graph.nodes["callbacks.c::dispatch"]
    assert dispatch.calls == ["callback"]
    assert dispatch.resolved_calls == [
        "callbacks.c::first",
        "callbacks.c::second",
    ]
    assert [
        (call.kind, call.resolution, call.target_ids) for call in dispatch.call_sites
    ] == [
        ("indirect", "resolved", ("callbacks.c::first",)),
        (
            "indirect",
            "ambiguous",
            ("callbacks.c::first", "callbacks.c::second"),
        ),
    ]
    assert {
        (reference.symbol, reference.target_ids) for reference in dispatch.references
    } >= {
        ("first", ("callbacks.c::first",)),
        ("second", ("callbacks.c::second",)),
    }


def test_c_codegraph_distinguishes_function_pointer_declarator_shapes(tmp_path):
    source = tmp_path / "shapes.c"
    source.write_text(
        "void callback(void) {}\n"
        "void target(void) {}\n"
        "int *pointer_return(void) { return 0; }\n"
        "void adjusted(void callback(void)) { callback(); }\n"
        "void declared(void) {\n"
        "  int *pointer_return(void);\n"
        "  pointer_return();\n"
        "}\n"
        "void indirect(void) {\n"
        "  void (*selected)(void) = target;\n"
        "  selected();\n"
        "}\n",
        encoding="utf-8",
    )
    service = _codegraph_service(str(tmp_path), files=(str(source),))

    graph = service.load(service.materialize())

    adjusted = graph.nodes["shapes.c::adjusted"]
    assert adjusted.call_sites[0].kind == "indirect"
    assert adjusted.call_sites[0].target_ids == ()
    assert adjusted.resolved_calls == []

    declared = graph.nodes["shapes.c::declared"]
    assert declared.call_sites[0].kind == "direct"
    assert declared.call_sites[0].target_ids == ("shapes.c::pointer_return",)
    assert declared.resolved_calls == ["shapes.c::pointer_return"]

    indirect = graph.nodes["shapes.c::indirect"]
    assert indirect.call_sites[0].kind == "indirect"
    assert indirect.call_sites[0].target_ids == ("shapes.c::target",)
    assert indirect.resolved_calls == ["shapes.c::target"]


def test_c_codegraph_uses_precise_same_file_resolution(tmp_path):
    one = tmp_path / "one.c"
    one.write_text(
        "void target(void) {}\nvoid caller(void) { target(); }\n",
        encoding="utf-8",
    )
    two = tmp_path / "two.c"
    two.write_text("void target(void) {}\n", encoding="utf-8")
    service = _codegraph_service(str(tmp_path), files=(str(one), str(two)))

    graph = service.load(service.materialize())

    caller = graph.nodes["one.c::caller"]
    assert caller.call_sites[0].target_ids == ("one.c::target",)
    assert caller.resolved_calls == ["one.c::target"]


def test_cpp_codegraph_extracts_direct_and_heap_constructor_calls(tmp_path):
    source = tmp_path / "constructors.cpp"
    source.write_text(
        "struct Item { Item(int) {} Item(int, int) {} };\n"
        "void direct() { Item value(1); }\n"
        "void braced() { Item value{2}; }\n"
        "void heap() { new Item(3); }\n"
        "void heap_braced() { new Item{4}; }\n"
        "Item temporary() { return Item{5}; }\n"
        "void consume(Item value);\n"
        "void passed() { consume(Item{6}); }\n"
        "void array_heap() { new Item[2]{7, 8}; }\n",
        encoding="utf-8",
    )
    service = _codegraph_service(str(tmp_path), files=(str(source),))

    graph = service.load(service.materialize())
    constructor = ["constructors.cpp::Item::Item(int)"]

    assert graph.nodes["constructors.cpp::direct()"].resolved_calls == constructor
    assert graph.nodes["constructors.cpp::braced()"].resolved_calls == constructor
    assert graph.nodes["constructors.cpp::heap()"].resolved_calls == constructor
    assert graph.nodes["constructors.cpp::heap_braced()"].resolved_calls == constructor
    assert graph.nodes["constructors.cpp::temporary()"].resolved_calls == constructor
    assert graph.nodes["constructors.cpp::passed()"].resolved_calls == constructor
    assert graph.nodes["constructors.cpp::array_heap()"].resolved_calls == []


def test_c_family_provider_persists_lock_order_facts(tmp_path):
    source = tmp_path / "locks.c"
    source.write_text(
        "void first(void) { mutex_lock(&a); mutex_lock(&b); }\n"
        "void second(void) { mutex_lock(&b); mutex_lock(&a); }\n",
        encoding="utf-8",
    )
    service = _codegraph_service(str(tmp_path), files=(str(source),))

    graph = service.load(service.materialize())
    assert [
        (event.operation, event.lock)
        for event in graph.nodes["locks.c::first"].lock_events
    ] == [
        ("acquire", "a"),
        ("acquire", "b"),
    ]


def test_codegraph_service_applies_configured_annotations(tmp_path):
    service = _codegraph_service(
        str(tmp_path),
        annotation_settings={
            "source_functions": [{"name": "entry", "reason": "test source"}],
            "security_functions": [
                {
                    "name": "danger",
                    "sink_type": "command-injection",
                    "reason": "test sink",
                }
            ],
        },
    )
    base_graph = _graph(
        _fn("src/main.c::main", 1, calls=["entry", "danger"]),
        _fn("src/api.c::entry", 10),
    )
    service._repository.get_code_files = lambda **_kwargs: [
        "src/main.c",
        "src/api.c",
    ]
    service._providers["c_family"].build_graph = lambda **_kwargs: CodeGraphResult(
        base_graph,
        processed_files=("src/main.c", "src/api.c"),
    )
    events = []

    configured = service.load(service.materialize(progress_callback=events.append))

    assert configured.get_node("src/api.c::entry").is_source is True
    assert configured.get_node("src/main.c::main").sink_type == "command_injection"
    assert {event["event"] for event in events} >= {
        "configured_source_functions_done",
        "configured_security_functions_done",
    }


def test_codegraph_service_persists_precise_automatic_sources(tmp_path):
    base_graph = _graph(
        _fn("src/a.c::caller", 1, calls=["callback"]),
        _fn("src/a.c::callback", 2),
        _fn("src/b.c::caller", 1, calls=["callback"]),
        _fn("src/b.c::callback", 2),
        FunctionNode(
            "src/c.c::caller",
            "src/c.c",
            "caller",
            1,
            calls=["api"],
        ),
        FunctionNode(
            "src/c.c::api",
            "src/c.c",
            "api",
            2,
            is_public_entrypoint=True,
            entrypoint_reason="public declaration",
        ),
    )
    base_graph.add_global(
        GlobalConstruct(
            "src/a.c::callbacks",
            "src/a.c",
            "callbacks",
            10,
            referenced_functions=["callback"],
            references=[
                SymbolReference(
                    "callback",
                    10,
                    target_ids=("src/b.c::callback",),
                )
            ],
        )
    )
    base_graph.add_public_declarations({"api": ["include/api.h:2"]})
    service = _codegraph_service(
        str(tmp_path),
        files=("src/a.c", "src/b.c", "src/c.c"),
    )
    service._providers["c_family"].build_graph = lambda **_kwargs: CodeGraphResult(
        base_graph,
        processed_files=("src/a.c", "src/b.c", "src/c.c"),
    )

    annotated = service.load(service.materialize())

    assert annotated.get_node("src/a.c::callback").is_source is False
    assert annotated.get_node("src/b.c::callback").is_source is True
    assert annotated.get_node("src/c.c::api").is_source is True
    assert annotated.get_node("src/c.c::api").source_reason == (
        "public_or_external_entrypoint: public declaration"
    )


def test_codegraph_service_preserves_typed_diagnostics_when_cached(tmp_path):
    service = _codegraph_service(str(tmp_path), files=("one.c",))
    warning = CodeGraphDiagnostic(
        file_path="one.c",
        message="partial parse",
        severity="warning",
        code="codegraph.partial_parse",
        phase="parse",
        line=4,
        start_byte=20,
        end_byte=25,
        partial_output=True,
    )
    service._repository.get_code_files = lambda **_kwargs: ["one.c"]
    service._providers["c_family"].build_graph = lambda **_kwargs: CodeGraphResult(
        CodeGraph(),
        processed_files=("one.c",),
        diagnostics=(warning,),
    )
    first = []
    second = []

    service.materialize(diagnostic_callback=first.append)
    service.materialize(diagnostic_callback=second.append)

    assert first == [warning]
    assert second == [warning]


@pytest.mark.parametrize("error_count", [0, 1, 10])
def test_codegraph_progress_summarizes_errors_without_losing_diagnostics(
    tmp_path, error_count
):
    files = ("one.c", "failed.c") if error_count else ("one.c",)
    service = _codegraph_service(str(tmp_path), files=files)
    warning = CodeGraphDiagnostic("one.c", "partial parse", severity="warning")
    errors = tuple(
        CodeGraphDiagnostic("failed.c", f"error {index}")
        for index in range(error_count)
    )
    diagnostics = (warning, warning, *errors, *errors)
    service._providers["c_family"].build_graph = lambda **_kwargs: CodeGraphResult(
        CodeGraph(),
        processed_files=("one.c",),
        failed_files=("failed.c",) if error_count else (),
        diagnostics=diagnostics,
    )
    progress = []
    observed = []

    reference = service.materialize(
        progress_callback=progress.append, diagnostic_callback=observed.append
    )

    done = next(event for event in progress if event["event"] == "codegraph_done")
    assert done["errors"] == [f"error {index}" for index in range(min(error_count, 8))]
    assert done["error_count"] == 2 * error_count
    assert done["warning_count"] == 2
    assert observed == list(diagnostics)
    assert reference.diagnostics == diagnostics


def test_structured_relationships_affect_stored_records_and_scoped_copies():
    target = _fn("src/target.c::target", 2)
    caller = _fn("src/caller.c::caller", 1, calls=["target"])
    caller.call_sites = [
        CallSite(
            "target",
            1,
            0,
            start_byte=10,
            end_byte=18,
            target_ids=(target.unique_name,),
            targets_complete=True,
        )
    ]
    caller.references = [
        SymbolReference(
            "target",
            1,
            start_byte=10,
            end_byte=16,
            target_ids=(target.unique_name,),
        )
    ]
    graph = _graph(caller, target)
    graph.add_global(
        GlobalConstruct(
            "src/caller.c::callbacks",
            "src/caller.c",
            "callbacks",
            3,
            referenced_functions=["target"],
            references=[
                SymbolReference(
                    "target",
                    3,
                    target_ids=(target.unique_name,),
                )
            ],
        )
    )
    without_references = graph.copy()
    without_references.nodes[caller.unique_name].call_sites = []
    without_references.nodes[caller.unique_name].references = []
    without_references.globals["src/caller.c::callbacks"].references = []

    focus = _copy_graph_nodes(graph, {caller.unique_name})

    assert _stored_records(graph) != _stored_records(without_references)
    assert focus.nodes[caller.unique_name].call_sites[0].target_ids == ()
    assert not focus.nodes[caller.unique_name].call_sites[0].targets_complete
    assert caller.call_sites[0].targets_complete
    assert focus.nodes[caller.unique_name].references[0].target_ids == ()
    assert focus.globals["src/caller.c::callbacks"].references[0].target_ids == ()
    focus.nodes[caller.unique_name].call_sites.clear()
    assert len(graph.nodes[caller.unique_name].call_sites) == 1


@pytest.mark.parametrize(
    ("corrupt", "message"),
    [
        (
            lambda graph: graph.name_index["entry"].append("src/one.c::missing"),
            "name index is corrupt",
        ),
        (
            lambda graph: setattr(
                graph.nodes["src/one.c::entry"], "file_path", "src/unrequested.c"
            ),
            "belongs to unrequested file",
        ),
        (
            lambda graph: graph.nodes["src/one.c::entry"].references.append(
                SymbolReference("missing", 1, target_ids=("src/one.c::missing",))
            ),
            "invalid resolved targets",
        ),
    ],
)
def test_codegraph_service_rejects_provider_graph_corruption(
    tmp_path, corrupt, message
):
    service = _codegraph_service(str(tmp_path), files=("src/one.c",))
    graph = _graph(_fn("src/one.c::entry", 1))
    corrupt(graph)
    service._providers["c_family"].build_graph = lambda **_kwargs: CodeGraphResult(
        graph, processed_files=("src/one.c",)
    )

    result = service.materialize()

    assert result.failed_files == ("src/one.c",)
    assert message in result.diagnostics[0].message


def test_codegraph_service_preserves_provider_resolution_without_cross_links(tmp_path):
    c_graph = _graph(
        _fn("caller.c::entry", 1, calls=["local", "open"]),
        _fn("caller.c::local", 2),
    )
    c_graph.resolve_all_calls()
    python_graph = _graph(_fn("module.py::open", 1))
    progress_events = []
    repository = SimpleNamespace(
        analysis_source_for_path=lambda _path: None,
        profiled_source_fingerprint=None,
        get_code_files=lambda **_kwargs: ["caller.c", "module.py"],
        get_codegraph_registration=lambda path: (
            "c_family" if path.endswith(".c") else "python"
        ),
        get_language_name_for_path=lambda path: (
            "c" if path.endswith(".c") else "python"
        ),
        has_language_file_role=lambda _path, _role: False,
    )

    def provider(file_path, graph):
        def build_graph(*, progress_callback, **_kwargs):
            progress_callback(
                {
                    "event": "codegraph_progress",
                    "completed": 1,
                    "total": 1,
                }
            )
            return CodeGraphResult(graph, processed_files=(file_path,))

        return SimpleNamespace(build_graph=build_graph)

    provider_instances = {
        "c_family": provider(
            "caller.c",
            c_graph,
        ),
        "python": provider(
            "module.py",
            python_graph,
        ),
    }

    service = CodeGraphService(
        SimpleNamespace(codebase_path=str(tmp_path)),
        repository,
        {
            name: (lambda _repository, instance=instance: instance)
            for name, instance in provider_instances.items()
        },
        semantics=CodeGraphSemanticsCatalog(
            providers={"c_family": CFamilyCodeGraphSemantics()},
        ),
    )
    reference = service.materialize(progress_callback=progress_events.append)
    graph = service.load(reference)

    caller = graph.get_node("caller.c::entry")
    assert caller.resolved_calls == ["caller.c::local"]
    assert caller.sink_type == "path_traversal"
    assert graph.get_node("module.py::open").is_public_entrypoint is False
    progress = [
        (event["completed"], event["total"], event["provider"])
        for event in progress_events
        if event["event"] == "codegraph_progress"
    ]
    assert progress == [(1, 2, "c_family"), (2, 2, "python")]


@pytest.mark.parametrize(
    "files",
    [
        None,
        ["src/target.c"],
        ["src/api.c", "src/target.c"],
        ["src/target.c", "src/missing.c"],
    ],
)
def test_scoped_review_preserves_context_but_schedules_only_selected_files(files):
    progress_events: list[dict[str, object]] = []
    graph = _graph(
        _fn("src/api.c::api", 1, source=True, calls=["target"]),
        _fn("src/target.c::target", 2, calls=["sink"]),
        _fn("src/sink.c::sink", 3, sink=True),
        _fn("src/unrelated.c::unrelated", 4),
    )
    service = object.__new__(ReachabilityService)
    service._normalize_target_file = lambda file_path: (file_path, file_path)
    selected_node_ids = (
        None
        if files is None
        else {
            node.unique_name for node in graph.nodes.values() if node.file_path in files
        }
    )
    frontier_reviewer = Mock()
    frontier_reviewer.review.return_value = SimpleNamespace(
        findings=(),
        failed_node_ids=(),
        failures=(),
        stats=SimpleNamespace(planned_node_count=0, reviewed_node_count=0),
    )
    service._frontier_reviewer = frontier_reviewer

    analysis = service.analyze_codebase(
        jobs=Mock(),
        files=files,
        codegraph=graph,
        options=ReachabilityReviewOptions(progress_callback=progress_events.append),
    )

    frontier_graph = frontier_reviewer.review.call_args.args[0]
    assert frontier_reviewer.review.call_args.kwargs["evidence_graph"] is graph
    assert (
        frontier_reviewer.review.call_args.kwargs["selected_node_ids"]
        == selected_node_ids
    )
    expected_context = {
        "src/api.c::api",
        "src/target.c::target",
        "src/sink.c::sink",
    }
    assert set(frontier_graph.nodes) == (
        set(graph.nodes) if files is None else expected_context
    )
    assert analysis.codegraph_failures == (
        ("codegraph.target_missing:src/missing.c",)
        if files and "src/missing.c" in files
        else ()
    )
    if files is None:
        return
    assert progress_events[:2] == [
        {
            "event": "reachability_phase_progress",
            "phase": "analysis",
            "completed": 0,
            "total": len(files),
        },
        {
            "event": "reachability_phase_progress",
            "phase": "analysis",
            "completed": 1,
            "total": len(files),
        },
    ]


@pytest.mark.parametrize(
    "files,expected",
    [
        ([], ("codegraph.scope_empty",)),
        (["missing.c"], ("codegraph.target_missing:missing.c",)),
    ],
)
def test_empty_review_scope_skips_discovery(tmp_path, files, expected):
    service = ReachabilityService(
        SimpleNamespace(codebase_path=str(tmp_path)), Mock(), Mock(), None
    )
    service._frontier_reviewer = Mock()

    result = service.analyze_codebase(
        jobs=Mock(),
        options=ReachabilityReviewOptions(),
        codegraph=_graph(_fn("other.c::other", 1)),
        files=files,
    )

    assert result.codegraph_failures == expected
    service._frontier_reviewer.review.assert_not_called()


def test_file_review_preserves_full_focus_but_schedules_only_target_nodes():
    graph = _graph(
        _fn(
            "src/main.c::main",
            1,
            source=True,
            calls=["candidate", "uncovered"],
        ),
        _fn("src/review.c::candidate", 10, calls=["extended", "danger"]),
        _fn("src/review.c::extended", 15),
        _fn("src/review.c::uncovered", 20),
        _fn("src/sink.c::danger", 30, sink=True),
    )
    service = object.__new__(ReachabilityService)
    service._normalize_target_file = lambda file_path: (file_path, file_path)
    frontier_reviewer = Mock()
    frontier_reviewer.review.return_value = SimpleNamespace(
        findings=(),
        failed_node_ids=(),
        failures=(),
        stats=SimpleNamespace(planned_node_count=3, reviewed_node_count=3),
    )
    service._frontier_reviewer = frontier_reviewer

    service.analyze_file(
        "src/review.c",
        jobs=Mock(),
        options=ReachabilityReviewOptions(),
        codegraph=graph,
    )

    frontier_graph = frontier_reviewer.review.call_args.args[0]
    assert frontier_reviewer.review.call_args.kwargs["evidence_graph"] is graph
    assert frontier_reviewer.review.call_args.kwargs["selected_node_ids"] == {
        "src/review.c::candidate",
        "src/review.c::extended",
        "src/review.c::uncovered",
    }
    assert set(frontier_graph.nodes) == {
        "src/main.c::main",
        "src/review.c::candidate",
        "src/review.c::extended",
        "src/review.c::uncovered",
        "src/sink.c::danger",
    }


@pytest.mark.parametrize(
    ("graph", "expected_code"),
    [
        (CodeGraph(), "codegraph.empty"),
        (
            _graph(_fn("src/other.c::other", 1)),
            "codegraph.target_missing",
        ),
    ],
)
def test_file_review_reports_missing_codegraph_coverage(graph, expected_code):
    service = object.__new__(ReachabilityService)
    service._normalize_target_file = lambda file_path: (file_path, file_path)
    service._frontier_reviewer = Mock()
    diagnostics = []

    analysis = service.analyze_file(
        "src/review.c",
        jobs=Mock(),
        options=ReachabilityReviewOptions(),
        codegraph=graph,
        diagnostic_callback=diagnostics.append,
    )

    assert analysis.codegraph_failures == (f"{expected_code}:src/review.c",)
    assert diagnostics[0].code == expected_code
    service._frontier_reviewer.review.assert_not_called()


def test_c_family_extractor_handles_deep_trees_without_recursion(monkeypatch):
    _patch_ids(monkeypatch)
    extractor = object.__new__(CFamilyTreeSitterExtractor)
    extractor._context = SimpleNamespace(
        get_language_name_for_path=lambda _path: "c",
        has_language_file_role=lambda _path, _role: False,
    )
    deep_fn = _func(
        "deep_fn",
        "void deep_fn(void) { memcpy(dst, src, len); }",
        1,
        child=_deep_chain(1500, _call("memcpy", 1502)),
    )
    functions = extractor._collect_functions(_deep_chain(1500, deep_fn), b"", "deep.c")

    global_decl = _Node(
        "init_declarator",
        text="ops = { .open = deep_open }",
        line=7,
        fields={
            "declarator": _Node("identifier", text="ops", line=7),
            "value": _Node(
                "initializer_list",
                text="{ .open = deep_open }",
                line=7,
                children=[_Node("identifier", text="deep_open", line=7)],
            ),
        },
    )
    globals_, scopes = extractor._collect_globals(
        _deep_chain(1500, global_decl), b"", "deep.c"
    )

    assert [function.node.name for function in functions] == ["deep_fn"]
    assert functions[0].node.calls == ["memcpy"]
    assert globals_[0].referenced_functions == ["deep_open"]
    assert scopes == {"deep.c::ops": ()}
    assert len(globals_) == 1


def test_c_family_ast_helpers_handle_deep_trees_without_recursion():
    ident = _Node("identifier", start_byte=0, end_byte=9)
    root = _deep_chain(
        1500,
        _Node("call_expression", children=[ident], fields={"function": ident}),
    )
    harness = CFamilyAstMixin()

    nodes = list(harness._iter_nodes(root))
    calls = harness._collect_calls_in_scope(root, b"deep_call")

    assert len(nodes) == 1502
    assert calls[0].symbol == "deep_call"


def test_scoped_findings_match_files_nodes_and_unresolved_qualified_paths():
    graph = _graph(FunctionNode("helper-id", "src/context.c", "helper", 3))
    outside = _finding("type", "src/other.c::entry", 1, "issue", "cause")
    direct = replace(outside, sink_file=r"src\target.c")
    through_node = replace(outside, path=["helper-id"])
    through_id = replace(outside, path=["src/a::b.c::ns::unknown"])
    similar = replace(outside, path=["src/target.cpp::unknown"])
    files = {"src/target.c", "src/context.c", "src/a::b.c"}

    assert findings_for_files(
        [outside, direct, through_node, through_id, similar], files, graph
    ) == [direct, through_node, through_id]


@pytest.mark.parametrize("external", [False, True])
def test_finding_path_annotator(external):
    graph = _graph(
        _fn(
            "src/main.c::main", 1, source=True, calls=["other" if external else "entry"]
        ),
        _fn("src/api.c::entry", 10, calls=["reviewed"]),
        _fn("src/review.c::reviewed", 20, calls=["helper"]),
        _fn("src/review.c::helper", 30),
        _fn("src/other.c::other", 10),
    )
    function = "src/other.c::other" if external else "src/review.c::helper"
    finding = _finding(
        "other" if external else "integer_overflow",
        function,
        10 if external else 30,
        "finding",
        "finding",
    )

    [annotated] = prepare_findings([finding], graph, target_file="src/review.c")

    if external:
        assert annotated is finding
    else:
        assert annotated.path == [
            "src/main.c::main",
            "src/api.c::entry",
            "src/review.c::reviewed",
            "src/review.c::helper",
        ]
        assert annotated.source_function == "src/main.c::main"
        assert annotated.sink_function == "src/review.c::helper"
        assert finding.path == ["src/review.c::helper"]


@pytest.mark.parametrize("connected", [False, True])
def test_finding_annotation_bounds_many_file_graph_work_and_refreshes(connected):
    targets = [
        _fn(f"src/file_{index}.c::target_{index}", 10, source=not connected)
        for index in range(64)
    ]
    root = _fn("src/root.c::root", 1, source=True, calls=["dispatch"])
    dispatch = _fn("src/dispatch.c::dispatch", 2, calls=[node.name for node in targets])
    graph = _graph(*targets, *([root, dispatch] if connected else []))
    edge_count = sum(len(node.resolved_calls) for node in graph.nodes.values())
    graph.nodes = nodes = _CountingGraphNodes(graph.nodes)
    findings = [
        _finding("integer_overflow", node.unique_name, 10, "overflow", "unchecked size")
        for node in targets
    ]

    annotated = prepare_findings(findings, graph)

    expected = [
        replace(
            finding,
            source_function=root.unique_name,
            source_file=root.file_path,
            source_line=root.line_number,
            path=[root.unique_name, dispatch.unique_name, finding.sink_function],
        )
        if connected
        else finding
        for finding in findings
    ]
    assert annotated == expected
    # Index traversal and sorting stay graph-sized, not multiplied by target files.
    assert nodes.node_visits <= len(nodes)
    assert nodes.node_lookups <= edge_count + 6 * len(findings)

    if connected:
        root.resolved_calls.clear()
        refreshed = prepare_findings(findings, graph)
        assert refreshed == findings
        assert all(actual is original for actual, original in zip(refreshed, findings))
        assert nodes.node_visits <= 2 * len(nodes)


def test_prepare_findings_bounds_source_unreachable_cyclic_search():
    layers = [[f"layer_{depth}_{branch}" for branch in range(3)] for depth in range(6)]
    graph = _graph(
        _fn("src/branch.c::cycle_a", 1, calls=["cycle_b", *layers[0]]),
        _fn("src/branch.c::cycle_b", 2, calls=["cycle_a", *layers[0]]),
        *[
            _fn(
                f"src/branch.c::{name}",
                10 + depth,
                calls=layers[depth + 1] if depth + 1 < len(layers) else ["target"],
            )
            for depth, layer in enumerate(layers)
            for name in layer
        ],
        _fn("src/target.c::target", 30),
    )
    edge_count = sum(len(node.resolved_calls) for node in graph.nodes.values())
    graph.nodes = nodes = _CountingGraphNodes(graph.nodes)
    finding = _finding(
        "integer_overflow", "src/target.c::target", 30, "overflow", "size"
    )

    [annotated] = prepare_findings(
        [finding], graph, target_file="src/target.c", max_path_length=25
    )

    assert annotated is finding
    assert annotated.path == ["src/target.c::target"]
    assert nodes.node_visits <= len(nodes)
    # Includes reverse-index sorting and finding lookup, not just the BFS itself.
    assert nodes.node_lookups <= len(nodes) + edge_count + 3


def test_prepare_findings_skips_graph_work_without_usable_candidates():
    graph = _graph(
        _fn("src/source.c::source", 1, source=True, calls=["target"]),
        _fn("src/target.c::target", 2),
    )
    graph.nodes = nodes = _CountingGraphNodes(graph.nodes)
    unlocated = _finding(
        "integer_overflow", "src/target.c::target", 2, "overflow", "size"
    )
    unlocated.primary_file = unlocated.source_file = unlocated.sink_file = ""

    assert prepare_findings([], graph) == []
    assert prepare_findings([], graph, target_file="src/target.c") == []
    [unchanged] = prepare_findings([unlocated], graph)
    located = _finding(
        "integer_overflow", "src/target.c::target", 2, "overflow", "size"
    )
    assert prepare_findings([located], graph, max_path_length=1) == [located]

    assert unchanged is unlocated
    assert nodes.node_visits == 0
    assert nodes.node_lookups == 0


@pytest.mark.parametrize("max_path_length", [2, 3])
def test_prepare_findings_preserves_sorted_bfs_depth_and_metadata(max_path_length):
    graph = _graph(
        _fn("src/a_source.c::alpha", 1, source=True, calls=["late"]),
        _fn("src/z_branch.c::late", 2, calls=["target"]),
        _fn("src/z_source.c::zeta", 3, source=True, calls=["early"]),
        _fn("src/a_branch.c::early", 4, calls=["target"]),
        _fn("src/0_other.c::target", 1, source=True),
        _fn("src/target.c::target", 20),
    )
    finding = replace(
        _finding("integer_overflow", "src/target.c::target", 24, "overflow", "size"),
        primary_function="target",
        primary_file=r"src\target.c",
        primary_anchor={"start_line": 23, "end_line": 24, "symbol": "target"},
        canonical_key="stable-finding",
        mitigation="Check the size before addition.",
        cwe="CWE-190",
    )

    [annotated] = prepare_findings(
        [finding],
        graph,
        target_file=r"src\target.c",
        max_path_length=max_path_length,
    )

    if max_path_length == 2:
        assert annotated is finding
    else:
        # Sorted immediate callers, not the alphabetically first source, break ties.
        assert annotated == replace(
            finding,
            source_function="src/z_source.c::zeta",
            source_file="src/z_source.c",
            source_line=3,
            sink_line=20,
            path=[
                "src/z_source.c::zeta",
                "src/a_branch.c::early",
                "src/target.c::target",
            ],
        )
        assert finding.path == ["src/target.c::target"]


def test_finding_annotation_handles_source_and_missing_targets_at_depth_one():
    graph = _graph(
        _fn("src/source.c::source", 1, source=True, calls=["target"]),
        _fn("src/target.c::target", 2),
    )
    findings = [
        _finding("integer_overflow", function, 1, "overflow", "size")
        for function in (
            "src/source.c::source",
            "src/target.c::target",
            "src/missing.c::missing",
        )
    ]
    for finding in findings:
        finding.path = []

    annotated = prepare_findings(findings, graph, max_path_length=1)

    assert annotated[0] == replace(findings[0], path=["src/source.c::source"])
    assert annotated[1] is findings[1]
    assert annotated[2] is findings[2]


@pytest.mark.parametrize(
    "existing_path",
    [
        ["src/alternate.c::alternate", "src/target.c::target"],
        ["src/alternate.c::alternate", "src/mid.c::mid", "src/target.c::target"],
    ],
)
def test_finding_annotation_preserves_equal_or_longer_existing_path(existing_path):
    graph = _graph(
        _fn("src/source.c::source", 1, source=True, calls=["target"]),
        _fn("src/target.c::target", 2),
    )
    finding = _finding(
        "integer_overflow",
        "src/target.c::target",
        2,
        "overflow",
        "size",
        path=existing_path,
    )

    [annotated] = prepare_findings([finding], graph)

    assert annotated is finding
    assert annotated.path == existing_path


@pytest.mark.parametrize("workers", (1, 2, 4))
def test_parallel_parser_preserves_serial_facts_and_profiled_bytes(tmp_path, workers):
    sources = {
        "a/entry.c": "void target(void); void entry(void) { target(); }\n",
        "b/target.c": "void target(void) {}\n",
        "c/profile.c": "void raw_only(void) {}\n",
        "d/empty.c": "void hidden(void) {}\n",
        "e/broken.c": "void valid(void) {}\nvoid broken( {\n",
    }
    for name, text in sources.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    files = tuple(str(tmp_path / name) for name in sources)
    provided = {
        str(
            tmp_path / "c/profile.c"
        ): b"//\xff\nvoid target(void); void canonical(void) { target(); }\n",
        str(tmp_path / "d/empty.c"): b"",
    }
    caller_thread = get_ident()

    def source_for_path(path):
        assert get_ident() == caller_thread
        return provided.get(path)

    context = _codegraph_service(
        str(tmp_path), source_for_path=source_for_path
    )._provider_context
    serial = CFamilyCodeGraphProvider(context).build_graph(
        codebase_path=str(tmp_path), files=files
    )
    scheduler = JobScheduler(2)
    try:
        context = replace(context, get_jobs=lambda: (scheduler.limit(2), workers))
        result = CFamilyCodeGraphProvider(context).build_graph(
            codebase_path=str(tmp_path), files=files
        )
    finally:
        scheduler.close()
    assert result.failed_files == serial.failed_files == ()
    assert result.processed_files == serial.processed_files
    assert result.diagnostics == serial.diagnostics
    assert result.graph.nodes == serial.graph.nodes
    assert result.graph.globals == serial.graph.globals
    assert result.graph.public_declarations == serial.graph.public_declarations
    assert result.graph.name_index == serial.graph.name_index
    assert result.graph.nodes["a/entry.c::entry"].resolved_calls == [
        "b/target.c::target"
    ]
    assert result.graph.nodes["c/profile.c::canonical"].resolved_calls == [
        "b/target.c::target"
    ]
    assert "d/empty.c::hidden" not in result.graph.nodes


@pytest.mark.parametrize("cancelled", (False, True))
def test_parser_pool_is_stopped_on_timeout_or_cancel(tmp_path, monkeypatch, cancelled):
    started = []
    pool, pending, stop_pool = Mock(), Mock(), Mock()
    pending.ready.return_value = False

    def submit(*args):
        started.append(True)
        return pending

    def check():
        if cancelled and started:
            raise CancelledError()

    pool.apply_async.side_effect = submit
    monkeypatch.setattr(parallel_parser, "_BATCH_TIMEOUT_SECONDS", 0)
    monkeypatch.setattr(parallel_parser, "_cancellation_checkpoint", check)
    files = (str(tmp_path / "input.c"),)
    entries = ((files[0], "input.c", "c", frozenset({"source"}), None),)
    if cancelled:
        with pytest.raises(CancelledError):
            parallel_parser._parse_batch(
                entries,
                codebase_path=str(tmp_path),
                pool=pool,
                stop_pool=stop_pool,
                pool_closed=Event(),
            )
    else:
        result = parallel_parser._parse_batch(
            entries,
            codebase_path=str(tmp_path),
            pool=pool,
            stop_pool=stop_pool,
            pool_closed=Event(),
        )
        assert "TimeoutError" in result[files[0]].errors[0]
    stop_pool.assert_called_once_with()


def test_parser_pool_rejects_wrong_file_results(tmp_path):
    pool, stop_pool = Mock(), Mock()
    pool.apply_async.return_value.ready.return_value = True
    pool.apply_async.return_value.get.return_value = {"unexpected.c": object()}
    path = str(tmp_path / "input.c")
    result = parallel_parser._parse_batch(
        ((path, "input.c", "c", frozenset({"source"}), None),),
        codebase_path=str(tmp_path),
        pool=pool,
        stop_pool=stop_pool,
        pool_closed=Event(),
    )
    assert set(result) == {path}
    assert "invalid file results" in result[path].errors[0]
    stop_pool.assert_called_once_with()


def test_parallel_parser_balances_zero_size_folders(tmp_path, monkeypatch):
    files = []
    for folder in ("a", "b"):
        path = tmp_path / folder / "empty.c"
        path.parent.mkdir()
        path.touch()
        files.append(str(path))
    scheduler = JobScheduler(2)
    jobs = scheduler.limit(2)
    original_run = jobs.run
    scheduled = []

    def run(batches, worker, **kwargs):
        scheduled.extend(batches)
        return original_run(batches, worker, **kwargs)

    monkeypatch.setattr(jobs, "run", run)
    context = replace(
        _codegraph_service(str(tmp_path))._provider_context,
        get_jobs=lambda: (jobs, 2),
    )
    try:
        result = CFamilyCodeGraphProvider(context).build_graph(
            codebase_path=str(tmp_path), files=tuple(files)
        )
    finally:
        scheduler.close()
    assert sorted(len(batch) for batch in scheduled) == [1, 1]
    assert result.processed_files == tuple(files)
    assert result.failed_files == ()


def test_parser_workers_leave_interrupts_to_parent_and_reset_termination():
    previous = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    pool = None
    try:
        pool = get_context("spawn").Pool(
            processes=1, initializer=parallel_parser._init_worker
        )
        assert (
            pool.apply_async(signal.getsignal, (signal.SIGINT,)).get(timeout=10)
            == signal.SIG_IGN
        )
        assert (
            pool.apply_async(signal.getsignal, (signal.SIGTERM,)).get(timeout=10)
            == signal.SIG_DFL
        )
    finally:
        signal.signal(signal.SIGTERM, previous)
        if pool is not None:
            pool.close()
            pool.join()


def test_codegraph_waiter_does_not_return_previous_revision(tmp_path, monkeypatch):
    source = tmp_path / "input.c"
    source.write_text("void previous(void) {}\n")
    service = _codegraph_service(str(tmp_path), files=(str(source),))
    previous = service.materialize()
    source.write_text("void current(void) {}\n")
    provider = service._providers["c_family"]
    original = provider.build_graph
    started, release = Event(), Event()

    def build(**kwargs):
        started.set()
        assert release.wait(5)
        return original(**kwargs)

    monkeypatch.setattr(provider, "build_graph", build)
    with ThreadPoolExecutor(max_workers=2) as executor:
        building = executor.submit(service.materialize)
        assert started.wait(5)
        waiting = executor.submit(service.materialize)
        try:
            with pytest.raises(TimeoutError):
                waiting.result(timeout=0.25)
        finally:
            release.set()
        assert waiting.result(timeout=5) == building.result(timeout=5)
        assert building.result().revision > previous.revision
