# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock


from metis.engine.codegraph import CodeGraph
from metis.engine.codegraph import FunctionNode


def test_triage_runtime_uses_the_granted_navigation_capability(engine):
    navigation = engine.capabilities["navigation"]

    workflow = engine._triage_classifier._workflow(navigation, 6)

    assert workflow.toolbox is navigation
    assert workflow.model_tool_max_rounds == 6
    assert workflow.max_input_tokens == engine._config.max_token_length


def test_triage_plugin_lookup_uses_manifest_filename_patterns(engine):
    plugin = engine._triage_classifier._get_plugin_for_path("rtl/cache_ctrl.sv.pp")

    assert plugin is not None
    assert plugin.get_name() == "systemverilog"


def test_triage_ignores_non_text_navigation_prompts(engine, monkeypatch):
    plugin = Mock()
    plugin.get_prompts.return_value = {"triage_navigation": ["bad prompt"]}
    classifier = engine._triage_classifier
    monkeypatch.setattr(classifier, "_get_plugin_for_path", lambda _: plugin)

    assert classifier._language_guidance("source.c") == ""


def test_triage_adds_available_codegraph_evidence(engine, monkeypatch):
    graph = CodeGraph()
    graph.add_node(
        FunctionNode(
            "src/example.c::target",
            "src/example.c",
            "target",
            10,
            end_line=20,
            resolved_calls=["src/example.c::sink"],
        )
    )
    graph.add_node(
        FunctionNode(
            "src/example.c::sink",
            "src/example.c",
            "sink",
            30,
        )
    )
    workflow = Mock()
    monkeypatch.setattr(
        engine._triage_classifier,
        "_workflow",
        lambda _navigation, _rounds, _model=None: workflow,
    )

    classifier = engine._triage_classifier
    finding = SimpleNamespace(
        message="issue",
        file_path="src/example.c",
        line=12,
        rule_id="R1",
        snippet="target();",
    )
    navigation = engine.capabilities["navigation"]
    lookup = classifier.prepare_codegraph(graph, ())
    classifier.classify(
        finding, [], None, navigation=navigation, codegraph_context=lookup
    )
    request = workflow.triage.call_args.args[0]
    assert "target: src/example.c::target" in request["codegraph_context"]
    assert "direct callees: src/example.c::sink" in request["codegraph_context"]

    failed = str(Path(engine.codebase_path) / "src/example.c")
    unavailable = classifier.prepare_codegraph(graph, (failed,))
    classifier.classify(
        finding, [], None, navigation=navigation, codegraph_context=unavailable
    )
    assert "codegraph_context" not in workflow.triage.call_args.args[0]
    assert "direct callers: src/example.c::target" in lookup("src/example.c", 30)
    assert lookup("missing.c", 12) == ""
