# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from concurrent.futures import CancelledError
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import os
import random
import shlex
import shutil
import signal
import stat
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from metis.cli.output import save_output
from metis.configuration import load_runtime_config
from metis.engine import ExecutionGraphError
from metis.engine import MetisEngine
from metis.engine.capabilities.builtins import builtin_capability_registrations
from metis.engine.capabilities.contracts import CapabilityContext
from metis.engine.capabilities.navigation import NavigationCapability
from metis.engine.capabilities.navigation import NavigationCapabilityConfiguration
from metis.engine.nodes.triage.workflow import workflow as triage_workflow
from metis.engine.nodes.triage.workflow.source_evidence import SourceEvidence
from metis.engine.stages.triage.models import TriageDecisionModel
from metis.engine.codegraph import CodeGraphReference
from metis.engine.concurrency import JobScheduler
from metis.engine.concurrency import _bind_cancellation
from metis.engine.nodes.codegraph import CodeGraphService
from metis.engine.nodes.codegraph.progress import CODEGRAPH_REUSED
from metis.engine.nodes.compilation_profile import compiler as profile_compiler
from metis.engine.nodes.compilation_profile import service as compilation_profile
from metis.engine.nodes.compilation_profile.database import CompilationUnit
from metis.engine.nodes.compilation_profile.database import load_compilation_database
from metis.engine.nodes.reachability.domain import ReachabilityAnalysis
from metis.engine.nodes.reachability.domain import VulnerabilityFinding
from metis.engine.nodes.reachability.review import ReachabilityReviewService
from metis.engine.nodes.simple_llm_review.service import SimpleLlmReviewService
from metis.engine.repository import EngineRepository
from metis.engine.source import SourceMap
from metis.engine.execution.contracts import NodeCallbacks
from metis.engine.stages.review.checkpoints import ReviewCheckpointSession
from metis.engine.stages.review.models import ReviewCommand
from metis.plugins.c_family.codegraph import CFamilyCodeGraphProvider
from metis.plugins.registry import LanguagePluginRegistry
from metis.sarif.writer import generate_sarif


def _compiler(*names: str) -> str:
    if os.name == "nt":
        pytest.skip("GNU-compatible preprocessing test")
    for name in names or ("gcc", "clang", "cc"):
        if path := shutil.which(name):
            return path
    pytest.skip("No matching GCC-compatible compiler is installed")


def _entry(
    directory: Path,
    source: Path | str,
    *arguments: str,
    compiler: str | None = None,
    command: bool = False,
) -> dict[str, object]:
    argv = [compiler or _compiler(), *arguments, "-c", str(source)]
    return {
        "directory": str(directory),
        "file": str(source),
        ("command" if command else "arguments"): shlex.join(argv) if command else argv,
    }


def _build_profile(
    root: Path,
    node_jobs,
    entries: list[dict[str, object]],
    *,
    timeout: int = 30,
):
    path = root / "compile_commands.json"
    path.write_text(json.dumps(entries))
    database = load_compilation_database(
        codebase_path=str(root),
        compile_commands_path=path.name,
    )
    return compilation_profile.build_profiled_source(
        codebase_path=str(root),
        database=database,
        timeout_seconds=timeout,
        jobs=node_jobs,
    )


def _graph(
    root: Path,
    files: list[Path],
    artifact=None,
    *,
    progress_callback=None,
):
    repository = EngineRepository(
        SimpleNamespace(
            codebase_path=str(root),
            language_registry=LanguagePluginRegistry.from_config(),
        ),
        SimpleNamespace(),
    )
    repository.get_code_files = lambda **_kwargs: [str(path) for path in files]
    if artifact is not None:
        repository.install_profiled_source(artifact)
    service = CodeGraphService(
        SimpleNamespace(codebase_path=str(root)),
        repository,
        {"c": CFamilyCodeGraphProvider, "cpp": CFamilyCodeGraphProvider},
    )
    reference = service.materialize(progress_callback=progress_callback)
    return repository, service.load(reference), reference


def _node(graph, name: str):
    matches = [node for node in graph.nodes.values() if node.name == name]
    assert len(matches) == 1
    return matches[0]


@pytest.mark.parametrize("command", (False, True), ids=("arguments", "command"))
@pytest.mark.parametrize("suffix", [".c", ".cpp"])
@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
@pytest.mark.parametrize("final_newline", [False, True])
def test_real_database_profiles_read_only_project_and_drives_codegraph(
    tmp_path: Path,
    node_jobs,
    command: bool,
    suffix: str,
    newline: bytes,
    final_newline: bool,
    monkeypatch,
) -> None:
    root = tmp_path / "project with spaces"
    build = root / "build dir"
    sources = root / "source dir"
    generated = root / "generated headers"
    for directory in (build, sources, generated):
        directory.mkdir(parents=True)
    header = generated / "config.h"
    header.write_text("// header\n\n#define VALUE 7\n")
    source = sources / ("máin file" + suffix)
    source.write_bytes(
        b'const char *line_text = "#line 100"; /* #line 200 \xff\f */\r\n'
        b"// #line 300\r\n"
        b'#include "config.h"\r\n'
        b"#define WRAP(value) \\\r\n  value\r\n"
        b"#if FEATURE\r\n"
        b"void target(void) {}\r\n"
        b"void active(void) { WRAP(target()); VALUE; }\r\n"
        b"#else\r\nvoid inactive(void) {}\r\n#endif"
    )
    source.write_bytes(
        source.read_bytes().replace(b"\r\n", newline)
        + (newline if final_newline else b"")
    )
    arguments = (
        "-DFEATURE=1",
        "-I",
        "../generated headers",
        "-g",
        "-Werror",
        "-MD",
        "--dependencies",
        "--user-dependencies",
        "--write-dependencies",
        "--write-user-dependencies",
        "--print-missing-file-dependencies",
        "--no-line-commands",
        "--dump=M",
        "-Wp,-MMD,forwarded.d",
        "--output=discarded.o",
        "-MF",
        "deps/main.d",
        "-fdirectives-only",
        "-save-stats=cwd",
        "-fdeps-file=deps.json",
        "-dependency-file",
        str(build / "dependencies"),
        "-serialize-diagnostics",
        str(build / "diagnostics"),
        "-serialize-diagnostics=diagnostics-attached",
        "-gen-cdb-fragment-path",
        ".",
        "-fdiagnostics-format=sarif-file",
        "-fdiagnostics-add-output=text:file=extra.txt",
        "-fdiagnostics-set-output=text:file=report.txt",
        "-o",
        "objects/main.o",
    )
    entry = _entry(build, f"../source dir/{source.name}", *arguments, command=command)
    entry["directory"] = "build dir"
    artifact = _build_profile(root, node_jobs, [entry])
    raw = source.read_bytes()
    canonical = artifact.canonical_sources[source.relative_to(root).as_posix()]

    assert len(canonical) == len(raw)
    assert canonical.count(b"\n") == raw.count(b"\n")
    assert canonical.index(b"void active") == raw.index(b"void active")
    assert b"  value" + newline in canonical
    assert b"WRAP(target())" in canonical
    assert b"void inactive" not in canonical
    assert "generated headers/config.h" in artifact.canonical_sources
    assert not any(build.rglob("*"))

    _repository, graph, _reference = _graph(root, [source, header], artifact)
    active = _node(graph, "active")
    assert active.resolved_calls == [_node(graph, "target").unique_name]
    assert not any(node.name == "inactive" for node in graph.nodes.values())
    assert raw[active.start_byte : active.end_byte].startswith(b"void active")
    source_map = SourceMap.for_bytes(active.file_path, canonical, anchor_source=raw)
    anchor = source_map.resolve_issue(
        snippet="WRAP(target())", start_line=10, end_line=10
    )
    assert (anchor.start_line, anchor.end_line) == (8, 8)
    assert anchor.start_byte == raw.index(b"void active")
    assert anchor.symbol == f"{active.file_path}::active"
    sarif = generate_sarif(
        {
            "reviews": [
                {
                    "file": active.file_path,
                    "file_path": str(source),
                    "reviews": [{"issue": "Active call", "anchor": anchor.to_dict()}],
                }
            ]
        }
    )
    region = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "region"
    ]
    assert (region["startLine"], region["endLine"]) == (8, 8)
    nav = NavigationCapability(
        codebase_path=str(root),
        timeout_seconds=8,
        max_chars=16000,
        repository=_repository,
    )
    path = source.relative_to(root).as_posix()
    assert "inactive" not in nav.cat(path)
    assert nav.sed(path, 8, 8) == "8: " + source_map.lines[7]
    assert nav.grep("void active", path) == f"{path}:8:{source_map.lines[7]}"
    assert nav.sed("generated headers/config.h", 3, 3) == "3: #define VALUE 7"
    decision = TriageDecisionModel(
        status="valid",
        reason="Coordinate check.",
        evidence=[f"{path}:6-11"],
        resolution_chain=["active body"],
    )
    monkeypatch.setattr(
        triage_workflow, "_triage_decision", lambda *a, **kw: (decision, "ok")
    )
    workflow = triage_workflow.TriageWorkflow(Mock(), "offline", nav)
    state = {
        "source_observations": [
            {
                "tool": "sed",
                "arguments": {"path": path, "start_line": 6, "end_line": 11},
                "output": nav.sed(path, 6, 11),
            }
        ]
    }
    assert workflow._decide(state)["decision_source"] == "model"
    source.write_bytes(raw + b"/* drift */")
    result = workflow._decide(state)
    assert result["decision_source"] == "validation_failure"
    assert result["decision"].status == "inconclusive"


def test_build_example_filters_review_but_still_uses_generated_headers(
    tmp_path, dummy_backend, dummy_llm, monkeypatch
):
    example = (
        Path(__file__).parents[1] / "examples/compilation_profile/metis-build.yaml"
    )
    monkeypatch.setenv("OPENAI_API_KEY", "offline-test-only")
    runtime = load_runtime_config(example)
    runtime["llm_provider"] = dummy_llm
    source = tmp_path / "app.c"
    source.write_text(
        '#include "build/config.h"\n#include "variant.h"\n'
        "#if FEATURE\nint selected;\n#else\nint other;\n#endif\n"
    )
    (tmp_path / "variant.h").write_text("#if MODE\nint debug_only;\n#endif\n")
    build = tmp_path / "build"
    build.mkdir()
    (build / "config.h").write_text("#define FEATURE 1\n")
    entries = [
        _entry(tmp_path, source, f"-DMODE={mode}", "-MD", "-o", f"build/app-{mode}.o")
        for mode in (0, 1)
    ]
    generated = (
        "cmake-build-debug/generated.c",
        "out/generated.c",
        "src/CMakeFiles/generated.c",
    )
    for name in generated:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("static int generated;\n")
        entries.append(_entry(tmp_path, path))
    (build / "compile_commands.json").write_text(json.dumps(entries))

    engine = MetisEngine(
        codebase_path=str(tmp_path), vector_backend=dummy_backend, **runtime
    )
    try:
        trees = []

        def inspect_profile(_result):
            profile = engine.repository.profiled_source
            trees.append(Path(profile.temporary_tree.name))
            assert set(profile.canonical_sources) == {
                "app.c",
                "build/config.h",
                *generated,
            }
            assert engine.repository.get_code_files(include_suffixed_sources=True) == [
                str(source)
            ]
            view = engine.repository.source_view_for_path(str(source))
            assert view is not None and view.canonical.strip() == b"int selected;"
            assert (trees[0] / "app.c").read_bytes() == view.canonical
            assert not (trees[0] / "variant.h").exists()

        initialized = engine.execution.execute_initialize(
            callbacks={"stage_completed_callback": inspect_profile}
        )
        assert [(d.code, d.severity) for d in initialized.diagnostics] == [
            ("compilation_profile.ambiguous_files", "warning")
        ]
        assert len(trees) == 1 and not trees[0].exists()
        assert {p.name for p in build.iterdir()} == {
            "config.h",
            "compile_commands.json",
        }
        assert engine.repository.profiled_source is None
        assert not (tmp_path / ".metis/codegraph.sqlite3").exists()
    finally:
        engine.close()


def test_compiler_ignores_output_environment_but_preserves_include_paths(
    tmp_path, node_jobs, monkeypatch
):
    include = tmp_path / "include"
    include.mkdir()
    (include / "config.h").write_text("#define FEATURE 1\n")
    source = tmp_path / "app.c"
    source.write_text("#include <config.h>\n#if FEATURE\nint selected;\n#endif\n")
    monkeypatch.setenv("CPATH", str(include))
    report = tmp_path / "build.log"
    report.write_bytes(b"original\n")
    monkeypatch.setenv("DEPENDENCIES_OUTPUT", report.name)
    monkeypatch.setenv("SUNPRO_DEPENDENCIES", report.name)
    monkeypatch.setenv("CC_PRINT_OPTIONS", "1")
    monkeypatch.setenv("CC_PRINT_OPTIONS_FILE", str(report))
    profile = _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source.name)])
    assert profile.canonical_sources[source.name].strip() == b"int selected;"
    assert report.read_bytes() == b"original\n"
    assert os.environ["DEPENDENCIES_OUTPUT"] == report.name


def test_compiler_option_values_are_not_treated_as_flags(tmp_path, node_jobs):
    includes = tmp_path / "-output-headers"
    includes.mkdir()
    (includes / "config.h").write_text("#define FEATURE 1\n")
    (tmp_path / "-options.h").write_text("#define FORCED 1\n")
    source = tmp_path / "source.c"
    source.write_text(
        '#include "config.h"\n'
        "#if FEATURE && FORCED\nvoid active(void) {}\n"
        "#else\nvoid inactive(void) {}\n#endif\n"
    )
    artifact = _build_profile(
        tmp_path,
        node_jobs,
        [_entry(tmp_path, source, "-I", includes.name, "-include", "-options.h")],
    )
    assert b"void active" in artifact.canonical_sources[source.name]
    assert b"void inactive" not in artifact.canonical_sources[source.name]


def test_precompiled_header_mode_is_rejected_before_preprocessing(
    tmp_path, node_jobs, monkeypatch
):
    compiler = _compiler()
    header = tmp_path / "config.h"
    header.write_text("#define FEATURE 1\nint helper(void) { return 7; }\n")
    source = tmp_path / "source.c"
    source.write_text("#if FEATURE\nint caller(void) { return helper(); }\n#endif\n")
    subprocess.run(
        [compiler, "-x", "c-header", str(header), "-o", str(header) + ".gch"],
        check=True,
        capture_output=True,
        timeout=30,
    )
    preprocess = Mock(side_effect=AssertionError("Unsupported compiler mode executed"))
    monkeypatch.setattr(profile_compiler, "_run_compiler", preprocess)

    with pytest.raises(ValueError, match="unsupported argument '-fpch-preprocess'"):
        _build_profile(
            tmp_path,
            node_jobs,
            [
                _entry(
                    tmp_path,
                    source,
                    "-include",
                    str(header),
                    "-fpch-preprocess",
                    compiler=compiler,
                )
            ],
        )
    preprocess.assert_not_called()


@pytest.mark.parametrize("location", ("unit", "header", "external_header"))
@pytest.mark.parametrize(
    "source_bytes",
    (b"void active(void) {}\r", b"/* first\rsecond */\nvoid active(void) {}\n"),
    ids=("cr_line_ending", "embedded_cr"),
)
def test_profile_rejects_ambiguous_line_endings(
    tmp_path, node_jobs, location, source_bytes
):
    root = tmp_path / "project"
    root.mkdir()
    source = root / "sample.c"
    source.write_text('#include "header.h"\n')
    directory = tmp_path if location == "external_header" else root
    invalid = source if location == "unit" else directory / "header.h"
    invalid.write_bytes(source_bytes)

    with pytest.raises(RuntimeError, match="LF or CRLF") as error:
        _build_profile(root, node_jobs, [_entry(root, source, "-I", str(directory))])
    assert invalid.name in str(error.value)


def test_fully_inactive_source_skips_llm_review(tmp_path, node_jobs):
    source = tmp_path / "sample.c"
    source.write_bytes(b"#if 0\nvoid inactive(void) {}\n#endif\n")
    artifact = _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])
    assert not artifact.canonical_sources[source.name].strip()
    repository, codegraph, _ = _graph(tmp_path, [source], artifact)
    assert not codegraph.nodes
    repository.get_plugin_for_path = lambda _: SimpleNamespace(get_prompts=dict)
    graph = Mock()
    graph.review.return_value = None
    service = SimpleLlmReviewService(
        SimpleNamespace(codebase_path=str(tmp_path)), repository, lambda *_: graph
    )

    assert service._review_file_standard(str(source)) is None
    graph.review.assert_not_called()


@pytest.mark.parametrize(
    "arguments, message",
    (
        (("-I",), "requires a value"),
        (("-include",), "requires a value"),
        (("-MF",), "requires a value"),
        (("-MF", ""), "requires a value"),
        (("-gen-cdb-fragment-path",), "requires a value"),
        (("--output",), "requires a value"),
        (("-I", "@flags.rsp"), "unsupported argument"),
        (("-o", "@flags.rsp"), "unsupported argument"),
    ),
)
def test_compiler_option_values_are_validated(tmp_path, arguments, message):
    unit = CompilationUnit(tmp_path, tmp_path / "source.c", ("cc", *arguments))
    with pytest.raises(ValueError, match=message):
        profile_compiler.CompilerCommand.from_unit(unit)


def test_preprocessor_keeps_wrapper_and_operands_in_order(tmp_path):
    args = (
        "ccache",
        "clang++",
        "-I",
        "-xc",
        "-MFdeps.d",
        "-c",
        "unit.c",
        "--output=unit.o",
        "-gen-cdb-fragment-path",
        "db",
        "-x",
        "c",
    )
    unit = CompilationUnit(tmp_path, tmp_path / "unit.c", args)
    command = profile_compiler.CompilerCommand.from_unit(unit)
    assert command.argv == ("ccache", "clang++", "-I", "-xc", "unit.c", "-x", "c")
    assert command.language == "cpp"
    assert command.dependency_path is None


@pytest.mark.parametrize(
    "options, expected",
    [
        (("-MD", "-oresult.o"), "result.d"),
        (("-MD", "--output=result.o", "-MF", "unit.d"), "unit.d"),
        (("-Wp,-MD,forwarded.d",), "forwarded.d"),
        (("-MD", "-MFone.d", "-Wp,-MD,two.d"), None),
        (("-MMD", "-MFpartial.d"), None),
        (("-D", "-MD", "-MFunused.d"), None),
    ],
)
def test_dependency_selection_uses_only_unambiguous_outputs(
    tmp_path, options, expected
):
    unit = CompilationUnit(tmp_path, tmp_path / "unit.c", ("cc", *options, "unit.c"))
    command = profile_compiler.CompilerCommand.from_unit(unit)
    assert command.dependency_path == (tmp_path / expected if expected else None)
    assert not any(arg.endswith((".o", ".d")) for arg in command.argv)


def test_database_prefers_argument_array_over_malformed_command(tmp_path):
    source = tmp_path / "file with spaces.c"
    source.touch()
    entry = _entry(tmp_path, source.name, "-DNAME=a b", compiler=sys.executable)
    entry["command"] = "ignored '"
    database = tmp_path / "compile_commands.json"
    database.write_text(json.dumps([entry]))
    loaded = load_compilation_database(
        codebase_path=str(tmp_path), compile_commands_path=str(database)
    )
    assert list(loaded.units[0].argv) == entry["arguments"]
    assert loaded.sha256 == sha256(database.read_bytes()).hexdigest()


@pytest.mark.parametrize("arguments", [[], [""], [1], ["cc", "bad\x00flag"], "cc"])
def test_malformed_argv_cannot_fall_back_to_another_command(tmp_path, arguments):
    source = tmp_path / "unit.c"
    source.touch()
    entry = _entry(tmp_path, source, command=True, compiler=sys.executable)
    database = tmp_path / "compile_commands.json"
    database.write_text(json.dumps([{**entry, "arguments": arguments}]))
    with pytest.raises(ValueError, match="entry 0"):
        load_compilation_database(
            codebase_path=str(tmp_path), compile_commands_path=database.name
        )


@pytest.mark.parametrize(
    "payload",
    (b"{", b"[]", b"[{}]", b'{"entries": []}', b'[{"file":"x","file":"y"}]'),
)
def test_invalid_compilation_databases_fail_closed(
    tmp_path: Path,
    payload: bytes,
) -> None:
    database = tmp_path / "compile_commands.json"
    database.write_bytes(payload)

    with pytest.raises(ValueError, match="[Cc]ompilation database"):
        load_compilation_database(
            codebase_path=str(tmp_path),
            compile_commands_path=database.name,
        )


def test_compiler_selection_and_failures_are_reported(
    tmp_path: Path,
    node_jobs,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source.c"
    source.write_text("void active(void) {}\n")
    missing = _entry(tmp_path, source, compiler="missing-compiler")
    with pytest.raises(FileNotFoundError, match="not available on PATH"):
        _build_profile(tmp_path, node_jobs, [missing])

    broken = tmp_path / "broken.c"
    broken.write_text('#include "missing-header.h"\n')
    with pytest.raises(RuntimeError, match="missing-header.h"):
        _build_profile(tmp_path, node_jobs, [_entry(tmp_path, broken)])
    with pytest.raises(FileNotFoundError, match=r"source does not exist: .*missing\.c"):
        _build_profile(tmp_path, node_jobs, [_entry(tmp_path, tmp_path / "missing.c")])

    with monkeypatch.context() as context:
        context.setattr(
            profile_compiler,
            "_run_compiler",
            lambda *args, **kwargs: subprocess.CompletedProcess(
                args[0],
                1,
                stdout=b"",
                stderr=b"header error: " + b"x" * 6000 + b"omitted-tail",
            ),
        )
        with pytest.raises(RuntimeError, match="header error") as error:
            _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])
        assert "diagnostics truncated" in str(error.value)
        assert "omitted-tail" not in str(error.value)
        assert len(str(error.value)) < 4300

    def time_out(*args, **kwargs):
        assert kwargs["timeout"] == 7
        raise subprocess.TimeoutExpired(args[0], 1)

    monkeypatch.setattr(profile_compiler, "_run_compiler", time_out)
    with pytest.raises(RuntimeError, match="TimeoutExpired"):
        _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)], timeout=7)


def test_compiler_limits_output_and_drains_diagnostics(tmp_path, monkeypatch):
    argv = (
        sys.executable,
        "-c",
        "import sys; sys.stderr.write('z' * 200000); print('still running')",
    )
    result = profile_compiler._run_compiler(argv, directory=tmp_path, timeout=5)
    assert result.stdout.strip() == b"still running"
    assert len(result.stderr) == profile_compiler._DIAGNOSTIC_BYTES + 1
    monkeypatch.setattr(profile_compiler, "_MAX_COMPILER_BYTES", 1024)
    with pytest.raises(RuntimeError, match="output exceeded"):
        profile_compiler._run_compiler(argv, directory=tmp_path, timeout=5)
    with pytest.raises(subprocess.TimeoutExpired):
        profile_compiler._run_compiler(
            (sys.executable, "-c", "import time; time.sleep(5)"),
            directory=tmp_path,
            timeout=0.1,
        )


@pytest.mark.skipif(os.name != "posix", reason="POSIX process groups")
def test_compiler_cancellation_stops_wrapper_and_child(tmp_path, monkeypatch):
    ready = tmp_path / "child-group"
    child = (
        "import os\nimport pathlib\nimport time\n"
        "pathlib.Path('child-group').write_text(str(os.getpgrp()))\ntime.sleep(5)"
    )
    wrapper = (
        "import subprocess\nimport sys\n"
        "subprocess.run([sys.executable, '-c', sys.argv[1]], timeout=8, check=True)"
    )
    kill_group = Mock(wraps=os.killpg)
    monkeypatch.setattr(os, "killpg", kill_group)
    with (
        _bind_cancellation(lambda: ready.exists() and bool(ready.read_text())),
        pytest.raises(CancelledError),
    ):
        profile_compiler._run_compiler(
            (sys.executable, "-c", wrapper, child), directory=tmp_path, timeout=10
        )
    kill_group.assert_called_once_with(int(ready.read_text()), signal.SIGKILL)


def test_marker_for_unrelated_header_cannot_replace_primary_marker(tmp_path):
    with pytest.raises(RuntimeError, match="no source markers for main.c"):
        compilation_profile._mapped_lines(
            b'# 1 "other.h" 1\nint helper;\n',
            directory=tmp_path,
            root=tmp_path,
            source=tmp_path / "main.c",
        )


def test_compiler_marker_decodes_octals_and_utf8_as_filename_bytes(tmp_path):
    source = tmp_path / "máin file.c"
    lines, external = compilation_profile._mapped_lines(
        b'# 1 "m\\303\\241in\\040file.c"\nint first;\n'
        b'# 3 "m\xc3\xa1in file.c"\nint third;\n',
        directory=tmp_path,
        root=tmp_path,
        source=source,
    )
    assert lines == {source.name: {1, 3}}
    assert not external


@pytest.mark.parametrize(
    "directive",
    (
        "#line 100",
        "#define LINE 100\n#line LINE",
        "#/**/line 100",
        "#li\\\nne 100",
        "\ufeff#line 100",
        "#li\\  \nne 100",
        "#li\\\t\r\nne 100",
        '# 100 "generated.c"',
        "%:line 100",
        "??=line 100",
        "#li??/\nne 100",
        "// ??/\n#line 100",
        "#\fline 100",
        "#\vline 100",
    ),
)
def test_source_line_directive_spellings_are_rejected(
    tmp_path: Path,
    node_jobs,
    directive: str,
) -> None:
    source = tmp_path / "source.c"
    source.write_text(f"{directive}\nvoid active(void) {{}}\n")

    with pytest.raises(RuntimeError, match="do not support source #line"):
        _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])


def test_external_line_directive_cannot_add_project_files(
    tmp_path: Path,
    node_jobs,
) -> None:
    root = tmp_path / "project"
    sdk = tmp_path / "sdk"
    root.mkdir()
    sdk.mkdir()
    victim = root / "victim.h"
    victim.write_text("void victim(void) {}\n")
    header = sdk / "external.h"
    clean = sdk / "clean.h"
    clean.write_text("#define CLEAN 1\n")
    header.write_text("#define VALUE 1\n")
    source = root / "source.c"
    source.write_text('#include "external.h"\nvoid active(void) {}\n')
    entry = _entry(root, source, "-I", str(sdk))

    _build_profile(root, node_jobs, [entry])
    for directive in (
        f'#line 1 "{victim}"',
        f'# 1 "{victim}" 1',
        f'# 1 "{victim}" 3',
        f'# 1 "{clean}" 1\n# 1 "{victim}" 1',
    ):
        header.write_text(f"{directive}\nvoid injected(void) {{}}\n")
        with pytest.raises(RuntimeError, match="#line directives"):
            _build_profile(root, node_jobs, [entry])


def test_cpp_raw_strings_do_not_hide_or_create_line_directives(
    tmp_path: Path,
    node_jobs,
) -> None:
    source = tmp_path / "source.cpp"
    source.write_text(
        'const char *text = R"TAG(\n" text\n#line 5\n)TAG";\nvoid active() {}\n'
    )
    _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])

    source.write_text(
        'const char *text = R"TAG(")TAG";\n'
        '#line 100 "generated.cpp"\nvoid active() {}\n'
    )
    with pytest.raises(RuntimeError, match="do not support source #line"):
        _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])


def test_multiline_tokens_preserve_coordinates_and_hide_marker_text(
    tmp_path, node_jobs
):
    source = tmp_path / "sample.cpp"
    source.write_text(
        "#define VALUE 1 /* start\nend */\n"
        'int x; /* start\n# 1 "missing.h" 1\nend */\n'
        'const char *s = R"tag(one\n# 70 "sample.cpp"\nthree)tag";\n'
        "#if VALUE\nint selected() { return VALUE; }\n"
        "#else\nint other() { return 2; }\n#endif\n"
    )
    profile = _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])
    canonical = profile.canonical_sources[source.name]
    assert canonical.split(b"# 70")[0] == source.read_bytes().split(b"# 70")[0]
    assert canonical.index(b"int selected") == source.read_bytes().index(
        b"int selected"
    )
    assert b"int other" not in canonical
    _, graph, ref = _graph(tmp_path, [source], profile)
    assert not ref.diagnostics
    assert _node(graph, "selected").line_number == 10


def test_counter_selects_compiled_branch_in_header(tmp_path, node_jobs):
    source = tmp_path / "sample.c"
    source.write_text('enum { initial = __COUNTER__ };\n#include "select.h"\n')
    (tmp_path / "select.h").write_text(
        "#define VALUE(n) n\n#if __COUNTER__ == \\\n1\n"
        "int selected(void) { return VALUE(\n  42\n); }\n"
        "#else\nvoid other(void) {}\n#endif\n"
    )
    profile = _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])
    assert b"__COUNTER__" in profile.canonical_sources[source.name]
    header = profile.canonical_sources["select.h"]
    assert b"int selected(void) { return VALUE(\n  42\n); }" in header
    assert b"void other" not in header and not header.splitlines()[2].strip()


@pytest.mark.parametrize(
    "prefix",
    [
        "int first;\n/\\\n* comment */ #if 0\n",
        "int first;\n/\\\r\n* comment\r\n*/ %:if 0\r\n",
        "int first; // continued\\  \n/*\n#if 0\n",
        "int first; // continued\\\n/*\n#if 0\n",
        "int first; // ignored trigraph ??/\n#if 0\n",
    ],
)
def test_spliced_comments_cannot_reveal_an_inactive_branch(tmp_path, node_jobs, prefix):
    source = tmp_path / "source.cpp"
    source.write_bytes(
        (prefix + "int other;\n#endif\n/* end */\nint selected;\n").encode()
    )
    profile = _build_profile(
        tmp_path, node_jobs, [_entry(tmp_path, source, "-std=c++17")]
    )
    code = profile.canonical_sources[source.name]
    assert b"int first;" in code and b"int other;" not in code
    assert code.index(b"int selected;") == source.read_bytes().index(b"int selected;")


def test_counter_with_continued_condition_keeps_only_code(tmp_path, node_jobs):
    source = tmp_path / "continued.c"
    source.write_text(
        "enum { n = __COUNTER__ };\n#if __COUNTER__ ??/\n == 1\n"
        "int selected;\n#else\nint other;\n#endif\n"
    )
    profile = _build_profile(
        tmp_path, node_jobs, [_entry(tmp_path, source, "-trigraphs")]
    )
    code = profile.canonical_sources[source.name]
    assert [line for line in code.splitlines() if line.strip()] == [
        b"enum { n = __COUNTER__ };",
        b"int selected;",
    ]


def test_multiline_directive_text_stays_with_its_own_directive(tmp_path, node_jobs):
    source = tmp_path / "source.c"
    source.write_text(
        "#define VALUE ??/\n1\n#if VALUE /* comment\n*/ && 1\n"
        "int selected;\n#else\nint other;\n#endif\n"
    )
    profile = _build_profile(
        tmp_path, node_jobs, [_entry(tmp_path, source, "-trigraphs")]
    )
    assert [
        line.strip()
        for line in profile.canonical_sources[source.name].splitlines()
        if line.strip()
    ] == [b"#define VALUE ??/", b"1", b"int selected;"]


def test_preprocessing_applies_pragma_macro_state_in_one_pass(
    tmp_path, node_jobs, monkeypatch
):
    source = tmp_path / "source.c"
    source.write_text(
        '#define MODE 1\n#pragma push_macro("MODE")\n#undef MODE\n#define MODE 0\n'
        '_Pragma("pop_macro(\\"MODE\\")")\n'
        "#if MODE\nint selected;\n#else\nint other;\n#endif\n"
    )
    run = Mock(wraps=profile_compiler._run_compiler)
    monkeypatch.setattr(profile_compiler, "_run_compiler", run)
    profile = _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])
    run.assert_called_once()
    code = profile.canonical_sources[source.name]
    assert b"int selected;" in code and b"int other;" not in code


def test_source_change_during_preprocessing_stops_profile(
    tmp_path, node_jobs, monkeypatch
):
    source = tmp_path / "source.c"
    source.write_text("int original;\n")
    preprocess = profile_compiler.preprocess

    def change_after_read(unit, **kwargs):
        result = preprocess(unit, **kwargs)
        source.write_text("int replaced;\n")
        return result

    monkeypatch.setattr(profile_compiler, "preprocess", change_after_read)
    with pytest.raises(RuntimeError, match="source changed during initialization"):
        _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])


@pytest.mark.parametrize(
    "argument",
    (
        "@flags.rsp",
        "--",
        "-save-temps=obj",
        "-ftime-trace",
        "-Xclang",
        "-Xpreprocessor",
        "-fpreprocessed",
        "-include-pch",
        "-xc++-cpp-output",
        "-Wp,-MD,deps.d,-DFEATURE=1",
        "-Wp,-unknown",
    ),
)
def test_opaque_or_side_effecting_arguments_are_rejected(
    tmp_path: Path,
    node_jobs,
    argument: str,
) -> None:
    source = tmp_path / "source.c"
    source.write_text("void active(void) {}\n")

    with pytest.raises(ValueError, match="unsupported argument"):
        _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source, argument)])


def test_multi_profile_headers_are_ambiguous_and_deterministic(
    tmp_path: Path,
    node_jobs,
) -> None:
    header = tmp_path / "variant.h"
    header.write_text(
        "#if MODE\nstatic void enabled(void) {}\n"
        "#else\nstatic void disabled(void) {}\n#endif\n"
        "static int sized(void) { return SIZE; }\n",
    )
    entries = []
    for mode, size in ((0, 4), (1, 8)):
        source = tmp_path / f"source_{mode}.c"
        source.write_text('#include "variant.h"\n')
        entries.append(
            _entry(
                tmp_path,
                source,
                f"-DMODE={mode}",
                f"-DSIZE={size}",
                "-I",
                str(tmp_path),
            )
        )

    threaded = _build_profile(tmp_path, node_jobs, entries)
    scheduler = JobScheduler(1)
    try:
        serial = _build_profile(tmp_path, scheduler.limit(1), entries[::-1])
    finally:
        scheduler.close()
    assert threaded.reference.fingerprint == serial.reference.fingerprint
    assert (
        threaded.reference.compile_commands_sha256
        != serial.reference.compile_commands_sha256
    )
    assert set(threaded.raw_sources) - set(threaded.canonical_sources) == {"variant.h"}
    assert "variant.h" not in threaded.canonical_sources
    assert "variant.h" in threaded.raw_sources
    repository, graph, _reference = _graph(tmp_path, [header], threaded)
    assert not graph.nodes
    view = repository.source_view_for_path(str(header))
    assert view is not None and not view.canonical
    (tmp_path / "other.c").write_text("void reference_only(void) {}\n")
    nav = NavigationCapability(
        codebase_path=str(tmp_path),
        timeout_seconds=8,
        max_chars=16000,
        repository=repository,
    )
    review = Mock()
    service = SimpleLlmReviewService(
        SimpleNamespace(codebase_path=str(tmp_path)), repository, lambda *_: review
    )
    for name in ("variant.h", "other.c"):
        assert service._review_file_standard(str(tmp_path / name)) is None
        assert nav.read_source_text(name) == ""
        assert nav.cat(name) == ""
        assert nav.sed(name, 1, 10) == ""
        assert nav.grep(".", name) == ""
        assert nav.find_name(name) == []
    review.review.assert_not_called()
    assert nav.grep("enabled|disabled|reference_only", ".") == ""
    assert set(json.loads(nav._search_manifest())["files"]) == set(
        threaded.canonical_sources
    )

    header.write_text(header.read_text() + "/* source drift */\n")
    changed = _build_profile(tmp_path, node_jobs, entries)
    assert changed.reference.compile_commands_sha256 == (
        threaded.reference.compile_commands_sha256
    )
    assert changed.reference.fingerprint != threaded.reference.fingerprint


def test_repeated_profile_views_expand_once_and_converge(
    tmp_path: Path,
    node_jobs,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source.c"
    source.write_bytes(b"static int value = \\\n    1;\n")

    def preprocess(unit, **_kwargs):
        body = (
            source.read_bytes()
            if "-DMODE=2" in unit.argv
            else b"static int value = 1;\n"
        )
        return profile_compiler.PreprocessedUnit(b'# 1 "source.c"\n' + body, "c")

    expand = Mock(wraps=compilation_profile._expand_active_lines)
    monkeypatch.setattr(profile_compiler, "preprocess", preprocess)
    monkeypatch.setattr(compilation_profile, "_expand_active_lines", expand)
    artifact = _build_profile(
        tmp_path,
        node_jobs,
        [_entry(tmp_path, source, f"-DMODE={mode}") for mode in range(3)],
    )

    assert expand.call_count == 2
    assert artifact.reference.source_views == 3
    assert artifact.reference.active_line_count == 2
    assert artifact.reference.ambiguous_files == 0
    assert artifact.canonical_sources[source.name] == source.read_bytes()


def test_inactive_line_mask_matches_bytewise_reference() -> None:
    random_source = random.Random(19)
    sources = [b"", bytes(range(256)), b"first\r\nsecond\rlast\n"]
    sources.extend(
        random_source.randbytes(random_source.randrange(2000)) for _ in range(200)
    )
    for source in sources:
        active = {
            line
            for line in range(source.count(b"\n") + 3)
            if random_source.randrange(2)
        }
        expected = bytearray(source)
        line = 1
        for index, value in enumerate(source):
            if value == 10:
                line += 1
            elif value != 13 and line not in active:
                expected[index] = 32
        assert compilation_profile._mask_inactive_lines(source, active) == expected


def test_profile_fingerprint_distinguishes_ambiguous_from_inactive_source() -> None:
    raw = {"variant.h": b"#if FEATURE\nvoid active(void);\n#endif\n"}

    assert compilation_profile._fingerprint(raw, {}, {}) != (
        compilation_profile._fingerprint(raw, {"variant.h": b""}, {})
    )


def test_profile_install_invalidates_raw_graph_cache_and_reuses_profiled_graph(
    tmp_path: Path,
    node_jobs,
) -> None:
    source = tmp_path / "source.c"
    source.write_text(
        "#if FEATURE\nvoid active(void) {}\n#else\nvoid inactive(void) {}\n#endif\n",
    )
    unprofiled = tmp_path / "unprofiled.c"
    unprofiled.write_text("void unprofiled(void) {}\n")
    artifact = _build_profile(
        tmp_path,
        node_jobs,
        [_entry(tmp_path, source, "-DFEATURE=1")],
    )
    _raw_repository, raw_graph, raw_reference = _graph(tmp_path, [source, unprofiled])
    repository, profiled_graph, profiled_reference = _graph(
        tmp_path,
        [source, unprofiled],
        artifact,
    )

    assert "source.c::inactive" in raw_graph.nodes
    assert "unprofiled.c::unprofiled" in raw_graph.nodes
    assert any(node.name == "active" for node in profiled_graph.nodes.values())
    assert not any(node.name == "inactive" for node in profiled_graph.nodes.values())
    assert not any(node.name == "unprofiled" for node in profiled_graph.nodes.values())
    assert repository.analysis_source_for_path(str(unprofiled)) == b""
    assert raw_reference.fingerprint != profiled_reference.fingerprint
    different = _build_profile(
        tmp_path,
        node_jobs,
        [_entry(tmp_path, source, "-DFEATURE=0")],
    )
    equivalent = _build_profile(
        tmp_path,
        node_jobs,
        [_entry(tmp_path, source, "-DFEATURE=1", "-g")],
    )
    assert different.reference.fingerprint != artifact.reference.fingerprint
    assert equivalent.reference.fingerprint == artifact.reference.fingerprint
    unprofiled.write_text("void changed_outside_the_build(void) {}\n")
    events: list[dict[str, object]] = []
    _repository, persisted, reused_reference = _graph(
        tmp_path,
        [source, unprofiled],
        equivalent,
        progress_callback=events.append,
    )
    assert reused_reference == profiled_reference
    assert persisted.nodes.keys() == profiled_graph.nodes.keys()
    assert [event["event"] for event in events] == [CODEGRAPH_REUSED]

    _, _, narrower = _graph(tmp_path, [source], equivalent)
    assert narrower.fingerprint != profiled_reference.fingerprint

    expanded = _build_profile(
        tmp_path,
        node_jobs,
        [_entry(tmp_path, source, "-DFEATURE=1"), _entry(tmp_path, unprofiled)],
    )
    _, expanded_graph, expanded_reference = _graph(
        tmp_path, [source, unprofiled], expanded
    )
    assert expanded_reference.fingerprint != profiled_reference.fingerprint
    assert "unprofiled.c::changed_outside_the_build" in expanded_graph.nodes

    source.write_text(source.read_text().replace("inactive", "changed_"))
    with pytest.raises(RuntimeError, match="changed after initialization"):
        repository.source_view_for_path(str(source))
    with pytest.raises(RuntimeError, match="changed after initialization"):
        _graph(tmp_path, [source, unprofiled], equivalent)


def test_initialize_reuses_stored_graph_until_source_changes(
    tmp_path: Path,
    dummy_backend,
    dummy_llm,
    dummy_embedding_provider,
    capability_settings,
    monkeypatch,
) -> None:
    source = tmp_path / "source.c"
    source.write_text("void target(void) {}\nvoid active(void) { target(); }\n")
    assembly = tmp_path / "startup.S"
    assembly.write_text("nop\n")
    database = tmp_path / "compile_commands.json"
    ignored = _entry(tmp_path, assembly, compiler="missing-compiler")
    ignored["directory"] = str(tmp_path / "missing-build-directory")
    database.write_text(json.dumps([_entry(tmp_path, source), ignored]))
    options = {
        "codebase_path": str(tmp_path),
        "vector_backend": dummy_backend,
        "llm_provider": dummy_llm,
        "embedding_provider": dummy_embedding_provider,
        "max_workers": 2,
        "max_token_length": 2048,
        "llama_query_model": "gpt-test",
        "similarity_top_k": 3,
        "capability_settings": capability_settings,
        "execution_config": {
            "stages": {
                "initialize": {
                    "outputs": {
                        "profiled_source": "compilation_profile.profiled_source",
                        "codegraph": "codegraph.codegraph",
                    },
                    "nodes": {
                        "compilation_profile": {},
                        "codegraph": {"depends_on": ["compilation_profile"]},
                    },
                }
            },
            "node_configuration": {
                "initialize": {
                    "compilation_profile": {
                        "compile_commands_path": database.name,
                    }
                }
            },
        },
    }
    engine = MetisEngine(**options)
    try:
        with monkeypatch.context() as patch:
            patch.setattr(
                CFamilyCodeGraphProvider,
                "__metis_cache_identity__",
                "metis.plugins.c_family.codegraph:CFamilyCodeGraphProvider:4",
            )
            legacy = engine.init_codebase()
        initialized = engine.init_codebase()
        assert (
            legacy["codegraph"]["fingerprint"]
            != initialized["codegraph"]["fingerprint"]
        )
        assert (tmp_path / ".metis" / "codegraph.sqlite3").is_file()
        with monkeypatch.context() as patch:
            rebuild = Mock(side_effect=AssertionError("Unchanged graph was rebuilt"))
            patch.setattr(CFamilyCodeGraphProvider, "build_graph", rebuild)
            repeated = engine.init_codebase()
            fresh = MetisEngine(**options)
            try:
                restored = fresh.init_codebase()
                reference = CodeGraphReference.model_validate(restored["codegraph"])
                loaded = fresh.execution._codegraphs.load(reference)
                assert _node(loaded, "active").resolved_calls == [
                    _node(loaded, "target").unique_name
                ]
            finally:
                fresh.close()
            rebuild.assert_not_called()
        source.write_text("void changed(void) {}\n")
        changed = engine.init_codebase()
    finally:
        engine.close()

    assert initialized["profiled_source"]["profiled_files"] == 1
    assert initialized["profiled_source"]["translation_units"] == 1
    assert repeated == initialized
    assert restored == initialized
    assert initialized["codegraph"]["fingerprint"]
    assert (
        changed["codegraph"]["fingerprint"] != initialized["codegraph"]["fingerprint"]
    )


@pytest.mark.parametrize("name", ["source.c", "source.inc", "source"])
def test_navigation_factory_tracks_late_profile_install_and_rejects_drift(
    tmp_path, node_jobs, name, monkeypatch
):
    source = tmp_path / name
    source.write_text("#if 0\nvoid inactive(void);\n#endif\nvoid active(void) {}\n")
    unit = tmp_path / "unit.c"
    unit.write_text(f'#include "{name}"\n')
    artifact = _build_profile(tmp_path, node_jobs, [_entry(tmp_path, unit)])
    repository = EngineRepository(
        SimpleNamespace(
            codebase_path=str(tmp_path),
            language_registry=LanguagePluginRegistry.from_config(),
        ),
        SimpleNamespace(),
    )
    registration = next(
        r
        for r in builtin_capability_registrations(Mock(), Mock(), repository)
        if r.manifest.name == "navigation"
    )
    nav = registration.factory(
        CapabilityContext(tmp_path, repository, 4, 2048),
        NavigationCapabilityConfiguration(timeout_seconds=8, max_chars=16000),
    )
    assert "inactive" in nav.cat(name)
    repository.install_profiled_source(artifact)
    graph = Mock()
    graph.review.return_value = None
    service = SimpleLlmReviewService(
        SimpleNamespace(codebase_path=str(tmp_path)), repository, lambda *_: graph
    )
    service._review_file_standard(str(source))
    snippet = graph.review.call_args.args[0]["snippet"]
    assert "void active" in snippet and "inactive" not in snippet
    assert "inactive" not in nav.cat(name)
    assert nav.sed(name, -2, -1) == nav.cat(name).rsplit("\n", 1)[0]
    assert nav.grep("inactive", name) == ""
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert (
            list(pool.map(lambda _: nav.grep("void active", name), range(4)))
            == [f"{name}:4:void active(void) {{}}"] * 4
        )
    source.write_text(source.read_text() + "void changed(void);\n")
    for operation in [
        lambda: nav.cat(name),
        lambda: nav.sed(name, 1, 4),
        lambda: nav.grep("active", name),
    ]:
        with pytest.raises(RuntimeError, match="changed after initialization"):
            operation()
    refreshed = _build_profile(tmp_path, node_jobs, [_entry(tmp_path, unit)])
    repository.install_profiled_source(refreshed)
    assert nav.grep("changed", name) == f"{name}:5:void changed(void);"
    tree = refreshed.files.root
    for records in [
        '{"source.c": ["bad", "fake"]}',
        json.dumps({"source.c": ("0" * 64, "legacy inline source")}),
        json.dumps({"source.c": ("0" * 64, 123)}),
        '{"source.c": [], "source.c": []}',
    ]:
        payload = f'{{"tree": {json.dumps(str(tree))}, "files": {records}}}'
        monkeypatch.setattr(nav, "_search_manifest", lambda **_: payload)
        with pytest.raises(RuntimeError, match="ValidationError|ValueError"):
            nav.grep("active", name)


@pytest.mark.parametrize("native", [True, False])
def test_release_navigation_only_exposes_profiled_files(tmp_path, node_jobs, native):
    for directory in ("debug", "release"):
        (tmp_path / directory).mkdir()
    (tmp_path / "debug/api.h").write_text("int debug_marker;\n" * 100)
    (tmp_path / "release/api.h").write_text("int release_marker;\n")
    (tmp_path / "extra.inc").write_text("int unbuilt_marker;\n")
    (tmp_path / "alias").symlink_to("debug/api.h")
    unit = tmp_path / "app.c"
    unit.write_text('#include "release/api.h"\n')
    repository = EngineRepository(
        SimpleNamespace(
            codebase_path=str(tmp_path),
            language_registry=LanguagePluginRegistry.from_config(),
            metisignore_file=None,
            review_code_include_paths=[],
            review_code_exclude_paths=[],
        ),
        SimpleNamespace(),
    )
    nav = NavigationCapability(
        codebase_path=str(tmp_path),
        timeout_seconds=8,
        max_chars=60,
        repository=repository,
    )
    nav._has_find = nav._has_grep = native
    assert "debug_marker" in nav.cat("debug/api.h")
    assert "debug/api.h" in nav.find_name("api.h")
    repository.install_profiled_source(
        _build_profile(tmp_path, node_jobs, [_entry(tmp_path, unit)])
    )
    assert nav.find_name("api.h", max_results=1) == ["release/api.h"]
    assert nav.grep("_marker", ".") == "release/api.h:1:int release_marker;"
    assert nav._search_manifest(target=tmp_path / "debug") == ""
    for target in ("release", "release/api.h"):
        manifest = nav._search_manifest(target=tmp_path / target)
        assert set(json.loads(manifest)["files"]) == {"release/api.h"}
    assert nav.cat("release/api.h") == "1: int release_marker;"
    for name in ("debug/api.h", "extra.inc", "alias", "compile_commands.json"):
        assert nav.cat(name) == ""
        assert nav.sed(str(tmp_path / name), 1, 1) == ""
    assert set(repository.get_code_files(include_suffixed_sources=True)) == {
        str(unit),
        str(tmp_path / "release/api.h"),
    }


def test_navigation_profile_filters_before_clipping(tmp_path, node_jobs):
    source = tmp_path / "source.c"
    source.write_text(
        "#if 0\n" + "void inactive(void);\n" * 100 + "#endif\nvoid active(void) {}\n"
    )
    artifact = _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])
    repository, _, _ = _graph(tmp_path, [source], artifact)
    nav = NavigationCapability(
        codebase_path=str(tmp_path),
        timeout_seconds=8,
        max_chars=80,
        repository=repository,
    )
    assert nav.grep("void", ".") == "source.c:103:void active(void) {}"
    assert nav.sed("source.c", 103, 103) == "103: void active(void) {}"
    assert nav.sed("source.c", 103, 10**30) == "103: void active(void) {}"
    assert nav.sed("source.c", 10**30, 10**30) == ""


def test_profile_switch_revokes_header_review_evidence(engine, node_jobs):
    root = Path(engine.codebase_path)
    header = root / "api.h"
    header.write_text("int implementation(void);\n")
    (root / "release.c").write_text('#include "api.h"\n')
    (root / "debug.c").write_text("int implementation(void) { return 9001; }\n")
    release = _entry(root, "release.c")
    debug = _entry(root, "debug.c")
    nav = engine.capabilities["navigation"]
    graph = engine._get_review_graph(navigation=nav)
    graph.max_token_length = 20_000
    service = SimpleLlmReviewService(
        engine._config, engine.repository, engine._get_review_graph
    )
    session = ReviewCheckpointSession("simple_llm_review", NodeCallbacks())
    arguments = {"path": "debug.c", "start_line": 1, "end_line": 1}
    original = nav.sed(**arguments)
    checkpoint = {
        "navigation_evidence": [
            {
                "name": "sed",
                "arguments": arguments,
                "output_sha256": sha256(original.encode()).hexdigest(),
            }
        ]
    }
    evidence = SourceEvidence(
        root,
        [{"tool": "sed", "arguments": arguments, "output": original}],
        source_reader=nav.read_source_text,
    )
    decision = TriageDecisionModel(
        status="valid", reason="Test", evidence=["debug.c:1"], resolution_chain=["test"]
    )
    observed = []

    def respond(request):
        tools = {tool.name: tool for tool in request.model_tools}
        assert "index_search" not in tools
        assert "int implementation(void);" in request.variables["body_text"]
        output = tools["sed"].invoke(arguments)
        request.on_tool_result("sed", arguments, output)
        observed.append(output)
        return []

    graph._prompt_runner.invoke_reusing_tool_reply = Mock(side_effect=respond)

    def review():
        run = service.run_files(
            (str(header),),
            jobs=node_jobs,
            index=engine.capabilities["index"],
            navigation=nav,
            checkpoint_session=session,
        )
        assert not run.diagnostics

    engine.repository.install_profiled_source(
        _build_profile(root, node_jobs, [release, debug])
    )
    review()
    assert graph.checkpoint_evidence_valid(checkpoint)
    assert not evidence.validate(decision)
    engine.repository.install_profiled_source(
        _build_profile(root, node_jobs, [release])
    )
    assert not graph.checkpoint_evidence_valid(checkpoint)
    assert evidence.validate(decision)
    review()
    review()
    assert observed == [original, ""]


def test_profiled_patch_uses_only_active_checkout_lines(engine, node_jobs, tmp_path):
    root = Path(engine.codebase_path)
    (root / "release.c").write_text("#if 1\nint kept;\n#else\nint inactive;\n#endif\n")
    (root / "debug.c").write_text("int unbuilt;\n")
    engine.repository.install_profiled_source(
        _build_profile(root, node_jobs, [_entry(root, "release.c")])
    )
    graph = Mock()
    graph.review.return_value = None
    service = SimpleLlmReviewService(
        engine._config, engine.repository, lambda *_: graph
    )
    patch = tmp_path / "changes.patch"
    patch.write_text(
        "--- a/debug.c\n+++ b/debug.c\n@@ -0,0 +1 @@\n+int unbuilt;\n"
        "--- a/release.c\n+++ b/release.c\n@@ -1,5 +1,5 @@ inactive header\n"
        " #if 1\n-int removed;\n+int kept;\n #else\n-int previous;\n+int inactive;\n #endif\n"
    )
    service.review_patch(str(patch))
    graph.review.assert_called_once()
    request = graph.review.call_args.args[0]
    assert "+int kept;" in request["snippet"]
    assert "int kept;" in request["original_file"]
    assert all(
        name not in str(request)
        for name in ("inactive", "removed", "previous", "unbuilt")
    )
    patch.write_text(patch.read_text().replace("+int kept;", "+int different;"))
    with pytest.raises(ValueError, match="profiled checkout"):
        service.review_patch(str(patch))
    graph.review.assert_called_once()
    (root / "release.c").write_text("int changed;\n")
    with pytest.raises(RuntimeError, match="Source changed during review"):
        engine._get_review_graph().review(
            request, source_map=graph.review.call_args.kwargs["source_map"]
        )


def test_reachability_report_snippets_cannot_restore_inactive_lines(engine, node_jobs):
    root = Path(engine.codebase_path)
    (root / "release.c").write_text("#if 1\nint kept;\n#else\nint inactive;\n#endif\n")
    engine.repository.install_profiled_source(
        _build_profile(root, node_jobs, [_entry(root, "release.c")])
    )
    finding = VulnerabilityFinding(
        "test", "other", "medium", 0.9, "f", "release.c", 2, "f", "release.c", 2
    )
    backend = Mock()
    backend.analyze_codebase.return_value = ReachabilityAnalysis(findings=(finding,))
    service = ReachabilityReviewService(
        engine._config,
        engine.repository,
        backend,
        None,
        {},
        supports_file=lambda _: True,
    )
    groups, _ = service.codebase_reviews(jobs=node_jobs, codegraph=Mock())
    snippet = groups[0]["reviews"][0]["code_snippet"]
    assert "int kept" in snippet and "inactive" not in snippet


@pytest.mark.parametrize("relative", [False, True], ids=["absolute", "dot-slash"])
@pytest.mark.parametrize(
    "name, flags, macro, language",
    [
        ("arm-none-eabi-clang", (), "__arm__", "c"),
        ("clang++", (), "__cplusplus", "cpp"),
        ("clang", ("--driver-mode=g++",), "__cplusplus", "cpp"),
    ],
)
def test_profile_preserves_driver_invocation_name(
    tmp_path, node_jobs, relative, name, flags, macro, language
):
    clang = _compiler("clang")
    if sys.platform == "darwin" and Path(clang).samefile("/usr/bin/clang"):
        # The macOS launcher looks up its own name, so alias the actual compiler.
        clang = subprocess.check_output(
            ["/usr/bin/xcrun", "--find", "clang"], text=True, timeout=30
        ).strip()
    driver = tmp_path / name
    driver.symlink_to(clang)
    source = tmp_path / "target.c"
    source.write_text(
        f"#ifdef {macro}\nvoid target(void) {{}}\n#else\nvoid host(void) {{}}\n#endif\n"
    )
    command = f"./{driver.name}" if relative else str(driver)
    expected = subprocess.run(
        [command, *flags, "-E", source.name],
        cwd=tmp_path,
        timeout=30,
        stdout=subprocess.PIPE,
        check=True,
    )
    assert b"void target" in expected.stdout
    profile = _build_profile(
        tmp_path, node_jobs, [_entry(tmp_path, source.name, *flags, compiler=command)]
    )
    assert b"void target" in profile.canonical_sources[source.name]
    assert profile.reference.compiler_names == (driver.name,)
    assert profile.source_languages[source.name] == language


def test_profile_preserves_gcc_diagnostics(tmp_path, node_jobs):
    compiler = _compiler("arm-none-eabi-gcc", "gcc")
    source = tmp_path / "record.c"
    source.write_text("int run(void) { int unused; return 1; }\n")
    flags = ("-Wall", "-fdiagnostics-format=sarif-file")
    build = subprocess.run(
        [compiler, *flags, "-c", source.name],
        cwd=tmp_path,
        timeout=30,
        capture_output=True,
    )
    report = tmp_path / "record.c.sarif"
    if build.returncode or not report.is_file():
        pytest.skip("Compiler does not produce GCC SARIF reports")
    before = report.read_bytes()
    assert json.loads(before)["runs"][0]["results"]
    _build_profile(
        tmp_path, node_jobs, [_entry(tmp_path, source.name, *flags, compiler=compiler)]
    )
    assert report.read_bytes() == before


def test_profile_accepts_generated_unit_and_keeps_project_headers(tmp_path, node_jobs):
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.c").write_text("void run(void) {}\n")
    (root / "config.h").write_text("#define ENABLED 1\n")
    (tmp_path / "glue.c").write_text('#include "project/config.h"\n')
    (tmp_path / "metadata.c").write_text("int version(void) { return 1; }\n")
    profile = _build_profile(
        root,
        node_jobs,
        [
            _entry(tmp_path, "project/app.c"),
            _entry(tmp_path, "glue.c"),
            _entry(tmp_path, "metadata.c"),
        ],
    )
    assert set(profile.canonical_sources) == {"app.c", "config.h"}
    with pytest.raises(ValueError, match="no source under the codebase"):
        _build_profile(root, node_jobs, [_entry(tmp_path, "metadata.c")])


@pytest.mark.parametrize(
    "filename, args",
    [("mode.c", ("-x", "c++")), ("mode.c", ("-xc++",)), ("mode.C", ())],
)
def test_profile_uses_compiled_language_for_graph(tmp_path, node_jobs, filename, args):
    source = tmp_path / filename
    source.write_text(
        "namespace A { class C { public: static void run() {} }; }\n"
        "void begin() { A::C::run(); }\n"
    )
    profile = _build_profile(tmp_path, node_jobs, [_entry(tmp_path, filename, *args)])
    repository, graph, reference = _graph(tmp_path, [source], profile)
    assert repository.get_language_name_for_path(filename) == "cpp"
    assert repository.source_view_for_path(str(source)).language == "cpp"
    assert not reference.diagnostics
    assert _node(graph, "run")


def test_profile_language_changes_cache_and_conflicting_modes_are_ambiguous(
    tmp_path, node_jobs
):
    source = tmp_path / "mode.c"
    source.write_text("void common(void) {}\n")
    c = _entry(tmp_path, source, "-xc++", "-x", "c")
    cpp = _entry(tmp_path, source, "-xc++")
    as_c = _build_profile(tmp_path, node_jobs, [c])
    as_cpp = _build_profile(tmp_path, node_jobs, [cpp])
    assert as_c.canonical_sources == as_cpp.canonical_sources
    assert as_c.source_languages == {source.name: "c"}
    assert as_cpp.source_languages == {source.name: "cpp"}
    assert as_c.reference.fingerprint != as_cpp.reference.fingerprint
    repository, _, c_graph = _graph(tmp_path, [source], as_c)
    _, _, cpp_graph = _graph(tmp_path, [source], as_cpp)
    assert c_graph.fingerprint != cpp_graph.fingerprint

    graph = Mock()
    graph.checkpoint_key.return_value = "same-content"
    session = Mock()
    session.get.return_value = None
    service = SimpleLlmReviewService(
        SimpleNamespace(codebase_path=str(tmp_path)), repository, lambda *_: graph
    )
    for profile in (as_c, as_cpp):
        repository.install_profiled_source(profile)
        service._review_file_standard(
            str(source), checkpoint_session=session, cache_only=True
        )
    c_lookup, cpp_lookup = session.get.call_args_list
    assert c_lookup != cpp_lookup

    mixed = _build_profile(tmp_path, node_jobs, [c, cpp])
    assert mixed.reference.ambiguous_files == 1
    assert mixed.view_for_path(str(tmp_path), source.name) is None
    repository.install_profiled_source(mixed)
    assert repository.analysis_source_for_path(source.name) == b""
    nav = NavigationCapability(
        codebase_path=str(tmp_path),
        timeout_seconds=8,
        max_chars=16000,
        repository=repository,
    )
    assert nav.cat(source.name) == ""
    assert nav.grep("common", ".") == ""
    assert nav.find_name(source.name) == []


@pytest.mark.parametrize(
    "filename, prefix, condition",
    [
        ("raw.cpp", 'const char *s = R"(one\ntwo\nthree)";\n', "1"),
        ("comment.c", "int x; /* first\nsecond\n*/\n", "1"),
        ("counter.c", "enum { a = __COUNTER__ };\n", "__COUNTER__ > 0"),
        (
            "paste.c",
            "#define CAT(a,b) a##b\nenum { n = CAT(__COUNT,ER__) };\n",
            "__COUNTER__ == 1",
        ),
    ],
    ids=["raw-string", "block-comment", "stateful-macro", "pasted-counter"],
)
def test_clang_profile_keeps_compiled_function(
    tmp_path, node_jobs, filename, prefix, condition
):
    clang = _compiler("clang")
    source = tmp_path / filename
    source.write_text(
        f"{prefix}#if {condition}\n"
        "int selected(void) { return 1; }\n#else\n"
        "int other(void) { return 2; }\n#endif\n"
    )
    expected = subprocess.run(
        [clang, "-E", filename],
        cwd=tmp_path,
        timeout=30,
        capture_output=True,
        check=True,
    )
    assert b"int selected" in expected.stdout and b"int other" not in expected.stdout
    profile = _build_profile(
        tmp_path, node_jobs, [_entry(tmp_path, filename, compiler=clang)]
    )
    _, graph, _ = _graph(tmp_path, [source], profile)
    assert {node.name for node in graph.nodes.values()} == {"selected"}


@pytest.fixture
def profiled_review(tmp_path, dummy_backend, dummy_llm, monkeypatch):
    example = (
        Path(__file__).parents[1] / "examples/compilation_profile/metis-build.yaml"
    )
    monkeypatch.setenv("OPENAI_API_KEY", "offline-test-only")
    runtime = load_runtime_config(example)
    runtime["llm_provider"] = dummy_llm
    build = tmp_path / "build"
    build.mkdir()
    entries = []
    for stem in ("first", "second"):
        source = tmp_path / stem / "app.c"
        source.parent.mkdir()
        header = tmp_path / f"{stem} config.h"
        header.write_text("#define ENABLED 1\n")
        source.write_text(
            f'#include "../{header.name}"\n#if ENABLED\nint {stem}(void) {{ return 1; }}\n'
            "#else\nint disabled(void) { return 0; }\n#endif\n"
        )
        entries.append(_entry(tmp_path, source, "-MD", "-MF", f"build/{stem}.d"))
    database = build / "compile_commands.json"
    database.write_text(json.dumps(entries))
    for stem in ("first", "second"):
        (build / f"{stem}.d").write_text(
            f"obj.o: {stem}/app.c \\\n {stem}\\ config.h\n"
        )
    engines = []

    def make_engine(*, request=None, graph=False, navigation=False, standalone=False):
        execution = runtime["execution_config"]
        if request:
            execution["inputs"]["review_request"] = request
        if graph:
            init = execution["stages"]["initialize"]
            init["nodes"]["codegraph"] = {"depends_on": ["compilation_profile"]}
            init["outputs"]["codegraph"] = "codegraph.codegraph"
        if navigation:
            execution["stages"]["review"]["nodes"]["simple_llm_review"][
                "capabilities"
            ] = ["navigation"]
        if standalone:
            execution["stages"]["review"].pop("depends_on")
            execution["stages"]["triage"] = {
                "inputs": {"sarif": "review.sarif"},
                "nodes": {
                    "triage": {"capabilities": ["navigation"]},
                    "result": {"formats": ["sarif"]},
                },
            }
        engine = MetisEngine(
            codebase_path=str(tmp_path), vector_backend=dummy_backend, **runtime
        )
        engines.append(engine)
        engine._get_review_graph(
            navigation=engine.capabilities["navigation"] if navigation else None
        ).review = Mock(return_value={"reviews": []})
        return engine

    try:
        yield make_engine
    finally:
        for engine in engines:
            engine.close()


@pytest.mark.parametrize(
    "mode,target,expected",
    [
        (
            "code",
            None,
            {"first/app.c", "second/app.c", "first config.h", "second config.h"},
        ),
        ("dir", "first", {"first/app.c"}),
        ("file", "first/app.c", {"first/app.c"}),
        ("file", "first config.h", {"first config.h"}),
        ("file", "unbuilt.c", set()),
        ("patch", "changes.diff", {"first/app.c"}),
    ],
)
def test_temporary_profile_follows_review_request(
    profiled_review, tmp_path, mode, target, expected
):
    (tmp_path / "unbuilt.c").write_text("int excluded;\n")
    if mode == "patch":
        patch = tmp_path / target
        patch.write_text(
            "--- a/first/app.c\n+++ b/first/app.c\n@@ -3 +3 @@\n-int old;\n"
            "+int first(void) { return 1; }\n"
            "--- a/second/app.c\n+++ b/second/app.c\n@@ -4 +3,0 @@\n-int removed;\n"
        )
        target = str(patch)
    engine = profiled_review()
    trees = []
    calls = []

    def inspect(result):
        if "review" in result.outputs:
            return
        profile = engine.repository.profiled_source
        tree = Path(profile.temporary_tree.name)
        trees.append(tree)
        assert {
            p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file()
        } == expected
        assert tree != tmp_path
        assert stat.S_IMODE(tree.stat().st_mode) == 0o700
        assert not any(
            b"disabled" in p.read_bytes() for p in tree.rglob("*") if p.is_file()
        )
        assert profile.reference.translation_units == (
            2 if mode == "code" else int(bool(expected))
        )

    def progress(event):
        if event["event"] == "compilation_profile_progress":
            calls.append(event["file"])

    engine.execute_review(
        mode,
        target=target,
        callbacks={"stage_completed_callback": inspect, "progress_callback": progress},
    )
    assert sorted(calls) == (
        ["first/app.c", "second/app.c"]
        if mode == "code"
        else ["first/app.c"]
        if expected
        else []
    )
    assert len(trees) == 1 and not trees[0].exists()
    assert engine.repository.profiled_source is None
    assert engine._get_review_graph().review.call_count == len(expected)


def test_focused_source_keeps_all_variants_and_skips_unrelated_entries(
    profiled_review, tmp_path
):
    source = tmp_path / "first/app.c"
    source.write_text("#if MODE\nint release;\n#else\nint other;\n#endif\n")
    entries = [_entry(tmp_path, source, f"-DMODE={mode}") for mode in (0, 1)]
    entries.append(_entry(tmp_path, "unrelated.c", compiler="unavailable"))
    (tmp_path / "build/compile_commands.json").write_text(json.dumps(entries))
    engine = profiled_review(request={"mode": "file", "target": "first/app.c"})
    summary = engine.execute_graph().outputs["initialize"]["profiled_source"]
    assert summary["translation_units"] == 2
    assert summary["ambiguous_files"] == 1 and summary["profiled_files"] == 0
    engine._get_review_graph().review.assert_not_called()


@pytest.mark.parametrize("system", [False, True])
def test_header_review_checks_all_owners_including_system_includes(
    profiled_review, tmp_path, system
):
    build = tmp_path / "build"
    header = tmp_path / "first config.h"
    header.write_text("#ifdef SECOND\nint other;\n#else\nint first;\n#endif\n")
    (tmp_path / "second/app.c").write_text("#include <first config.h>\n")
    entries = [
        _entry(tmp_path, "first/app.c", "-MD", "-MFbuild/first.d"),
        _entry(
            tmp_path,
            "second/app.c",
            "-DSECOND",
            "-isystem",
            ".",
            "-MMD" if system else "-MD",
            "-o",
            "build/second.o",
        ),
    ]
    (build / "compile_commands.json").write_text(json.dumps(entries))
    (build / "first.d").write_text(
        "first.o: first/app.c first\\ config.h\nfirst\\ config.h:\n"
    )
    dependency = "" if system else " first\\ config.h"
    (build / "second.d").write_text(f"second.o: second/app.c{dependency}\n")
    engine = profiled_review(request={"mode": "file", "target": header.name})
    summary = engine.execute_graph().outputs["initialize"]["profiled_source"]
    assert summary["translation_units"] == 2
    assert summary["ambiguous_files"] == 1 and summary["profiled_files"] == 0
    engine._get_review_graph().review.assert_not_called()


@pytest.mark.parametrize("problem", ["missing", "stale", "malformed"])
def test_header_selection_falls_back_to_complete_build(
    profiled_review, tmp_path, problem
):
    dependency = tmp_path / "build/second.d"
    if problem == "stale":
        os.utime(dependency, (1, 1))
    elif problem == "missing":
        dependency.unlink()
    else:
        dependency.write_text("invalid dependency rule")
    engine = profiled_review(request={"mode": "file", "target": "first config.h"})
    result = engine.execute_graph()
    assert result.outputs["initialize"]["profiled_source"]["translation_units"] == 2


@pytest.mark.parametrize("need", ["graph", "navigation"])
def test_focused_review_with_cross_file_context_keeps_full_build(
    profiled_review, tmp_path, need
):
    engine = profiled_review(
        request={"mode": "file", "target": "first/app.c"},
        graph=need == "graph",
        navigation=need == "navigation",
    )
    result = engine.execute_graph()
    assert result.outputs["initialize"]["profiled_source"]["translation_units"] == 2
    if need == "graph":
        graph = engine.execution._codegraphs.load(
            CodeGraphReference.model_validate(result.outputs["initialize"]["codegraph"])
        )
        assert {(node.name, node.file_path) for node in graph.nodes.values()} == {
            ("first", "first/app.c"),
            ("second", "second/app.c"),
        }


@pytest.mark.parametrize("format_name", ["memory", "sarif", "json", "node"])
def test_profiled_reports_keep_original_location_without_raw_context(
    profiled_review, tmp_path, monkeypatch, format_name
):
    engine = profiled_review()
    path = "first/app.c"
    snippet = "int first(void) { return 1; }"
    engine._get_review_graph().review.return_value = {
        "reviews": [{"issue": "Check", "line_number": 3, "code_snippet": snippet}]
    }
    raw_read = Mock(side_effect=AssertionError("SARIF read the unfiltered checkout"))
    monkeypatch.setattr("metis.sarif.writer.read_file_lines", raw_read)
    report = tmp_path / "review.sarif"
    if format_name == "node":
        result = engine.execution.execute_review(
            ReviewCommand(mode="file", target=path)
        )
        sarif = result.outputs["review"]["sarif"].model_dump()
    elif format_name == "memory":
        sarif = engine.execute_review("file", target=path)["sarif"]
    else:
        output = report.with_suffix(f".{format_name}")
        engine.execute_review("file", target=path, output_path=output)
        if format_name == "json":
            group = json.loads(output.read_text())["reviews"][0]
            assert group["profiled_source_fingerprint"]
            assert group["file_path"] == str(tmp_path / path)
            save_output(report, None, json_path=output, quiet=True)
        sarif = json.loads(report.read_text())
    location = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == path
    assert location["region"]["startLine"] == 3
    assert location["contextRegion"]["snippet"]["text"] == snippet
    assert "disabled" not in json.dumps(sarif)
    raw_read.assert_not_called()


@pytest.mark.parametrize("replace_with_link", [True, False])
def test_changed_checkout_cannot_silently_change_profiled_review(
    profiled_review, tmp_path, replace_with_link
):
    engine = profiled_review()
    trees = []

    def change_source(_result):
        if trees:
            return
        trees.append(Path(engine.repository.profiled_source.temporary_tree.name))
        path = tmp_path / "first/app.c"
        path.unlink()
        if replace_with_link:
            path.symlink_to(tmp_path / "second/app.c")

    with pytest.raises(ExecutionGraphError, match="profiled source|Profiled source"):
        engine.execute_review(
            "code", callbacks={"stage_completed_callback": change_source}
        )
    assert trees and not trees[0].exists()


def test_concurrent_profiles_are_isolated_and_cleaned(profiled_review):
    engine = profiled_review()
    ready = Barrier(2, timeout=10)

    def run(target):
        observed = []

        def inspect(result):
            if "review" not in result.outputs:
                ready.wait()
                profile = engine.repository.profiled_source
                assert set(profile.canonical_sources) == {target}
                observed.append(Path(profile.temporary_tree.name))
                ready.wait()

        engine.execute_review(
            "file", target=target, callbacks={"stage_completed_callback": inspect}
        )
        assert not observed[0].exists()
        return observed[0]

    with ThreadPoolExecutor(2) as pool:
        paths = list(pool.map(run, ("first/app.c", "second/app.c")))
    assert paths[0] != paths[1]


def test_standalone_commands_cannot_bypass_profile(
    profiled_review, tmp_path, monkeypatch
):
    engine = profiled_review(standalone=True, graph=True)
    (tmp_path / "debug.c").write_text("int unbuilt;\n")
    engine.execute_review("file", target="debug.c")
    engine._get_review_graph().review.assert_not_called()
    trees = []

    def classify(_finding, *args, navigation, **kwargs):
        trees.append(Path(engine.repository.profiled_source.temporary_tree.name))
        assert navigation.cat("debug.c") == ""
        assert "disabled" not in navigation.cat("first/app.c")
        assert "first(void)" in navigation.cat("first/app.c")
        return {"status": "inconclusive", "reason": "Checked"}

    monkeypatch.setattr(engine._triage_classifier, "classify", classify)
    report = {"reviews": [{"file": "first/app.c", "reviews": [{"issue": "Check"}]}]}
    source = tmp_path / "input.json"
    source.write_text(json.dumps(report))
    engine.execute_triage_file(source, tmp_path / "triaged.sarif")
    engine.execute_triage(generate_sarif(report, read_source=False))
    assert len(set(trees)) == 2 and not any(tree.exists() for tree in trees)
    assert not (tmp_path / ".metis/codegraph.sqlite3").exists()
    (tmp_path / "build/compile_commands.json").unlink()
    with pytest.raises(
        ExecutionGraphError, match="Compilation database does not exist"
    ):
        engine.execute_review("file", target="first/app.c")
    engine._get_review_graph().review.assert_not_called()


@pytest.mark.parametrize("error", [RuntimeError, CancelledError])
def test_temporary_tree_cleanup_after_stage_failure(profiled_review, error):
    engine = profiled_review()
    trees = []

    def interrupt(result):
        trees.append(Path(engine.repository.profiled_source.temporary_tree.name))
        assert trees[-1].is_dir()
        raise error("interrupted")

    with pytest.raises(error, match="interrupted"):
        engine.execution.execute_initialize(
            callbacks={"stage_completed_callback": interrupt}
        )
    assert not trees[0].exists()
    assert engine.repository.profiled_source is None


@pytest.mark.parametrize("error", [RuntimeError, CancelledError])
def test_temporary_tree_cleanup_after_preprocessor_failure(
    tmp_path, node_jobs, monkeypatch, error
):
    trees = []
    folder = compilation_profile.TemporaryDirectory

    def create(**kwargs):
        resource = folder(**kwargs)
        trees.append(Path(resource.name))
        return resource

    monkeypatch.setattr(compilation_profile, "TemporaryDirectory", create)
    monkeypatch.setattr(
        profile_compiler, "preprocess", Mock(side_effect=error("failed"))
    )
    source = tmp_path / "source.c"
    source.write_text("int value;\n")
    with pytest.raises(error):
        _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])
    assert trees and not any(tree.exists() for tree in trees)


def test_profile_rejects_paths_outside_the_temporary_tree(tmp_path, node_jobs):
    source = tmp_path / "main.c"
    source.write_text("int active;\n")
    artifact = _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])
    outside = tmp_path / "outside.c"
    supplied = {str(outside): b"int outside;"}
    try:
        with pytest.raises(ValueError, match="Invalid profiled source path"):
            replace(
                artifact,
                raw_sources=supplied,
                canonical_sources=supplied,
                source_languages={},
                temporary_tree=None,
            )
        assert not outside.exists()
    finally:
        artifact.close()


def test_navigation_reads_verified_disk_files_not_serialized_content(
    tmp_path, node_jobs
):
    source = tmp_path / "data.c"
    source.write_text("int visible;\n#if 0\nint hidden;\n#endif\n")
    artifact = _build_profile(tmp_path, node_jobs, [_entry(tmp_path, source)])
    repository, _, _ = _graph(tmp_path, [source], artifact)
    nav = NavigationCapability(
        codebase_path=str(tmp_path),
        timeout_seconds=8,
        max_chars=200,
        repository=repository,
    )
    snapshot = nav._search_manifest()
    assert "visible" not in snapshot and "hidden" not in snapshot
    tree = Path(artifact.temporary_tree.name)
    (tree / source.name).write_text("int replaced;\n")
    for read in (lambda: nav.cat(source.name), lambda: nav.grep("replaced", ".")):
        with pytest.raises(
            RuntimeError, match="changed after initialization"
        ) as changed:
            read()
        assert str(tree) not in str(changed.value)
    (tree / source.name).unlink()
    (tree / source.name).symlink_to(source)
    for read in (lambda: nav.cat(source.name), lambda: nav.grep("hidden", source.name)):
        with pytest.raises(RuntimeError, match="Unable to verify profiled source"):
            read()
    repository.close()
    assert not tree.exists()
