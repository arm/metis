# SPDX-FileCopyrightText: Copyright 2025 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

import re

import pytest

from metis.configuration import load_plugin_config
from metis.engine.nodes.simple_llm_review.graph import _normalize_reviews
from metis.engine.nodes.simple_llm_review.graph import review_node_llm
from metis.engine.nodes.simple_llm_review.prompt import build_review_system_prompt
from metis.engine.nodes.simple_llm_review.prompt import review_system_prompt
from metis.engine.nodes.simple_llm_review.prompt import sanitize_review_payload
from metis.engine.nodes.simple_llm_review.schema import review_schema_prompt
from metis.plugins.registry import LanguagePluginRegistry


def test_unmatched_file_uses_packaged_guidance_without_explicit_config():
    registry = LanguagePluginRegistry.from_config()
    prompts = registry.get_plugin_for_path("firmware.unknown").get_prompts()
    general = load_plugin_config()["general_prompts"]
    assert prompts["security_review_checks"] == general["security_review_report"]


@pytest.mark.parametrize("key", ["security_review_file", "security_review"])
def test_packaged_review_guidance_is_exclusive_per_language(key):
    config = load_plugin_config()
    config["general_prompts"]["security_review_report"] = "GLOBAL REVIEW ONLY"
    registry = LanguagePluginRegistry.from_config(config)
    schema = review_schema_prompt()
    for name in registry.supported_language_names():
        prompts = registry.get_plugin(name).get_prompts()
        system = review_system_prompt(config, prompts, key, None, "", schema)
        assert ("GLOBAL REVIEW ONLY" in system) == (name == "default"), name
        assert prompts[key] in system and prompts["security_review_checks"] in system
        assert system.count(schema) == 1
        assert _normalize_reviews(system.rsplit("return: ", 1)[1]) == []
        if name in {"c", "cpp", "verilog", "systemverilog"}:
            assert "navigation" in system
            assert not re.search(r"CWE-\d+", system)
            assert "CWE" not in prompts["snippet_security_summary"]
        if name in {"verilog", "systemverilog"}:
            assert "module instances" in system
            assert "fully justified by FILE" not in system


@pytest.mark.parametrize("placeholder", ["", " [[REVIEW_SCHEMA_FIELDS]]"])
def test_review_uses_language_guidance_and_one_schema(placeholder):
    prompt = build_review_system_prompt(
        {
            "security_review_file": "Review locally." + placeholder,
            "security_review_checks": "Inspect guards.",
        },
        "security_review_file",
        report_prompt="Global guidance.",
        custom_prompt_text="Project guidance.",
        custom_guidance_precedence="Project first.",
        schema_prompt_section='- "issue": desc',
    )
    assert "Review locally." in prompt and "Inspect guards." in prompt
    assert "Global guidance." not in prompt
    assert (
        prompt.index("Project first.")
        < prompt.index("Project guidance.")
        < prompt.index("Review locally.")
    )
    assert prompt.count('- "issue": desc') == 1
    assert "[[REVIEW_SCHEMA_FIELDS]]" not in prompt


@pytest.mark.parametrize("key", ["security_review_file", "security_review"])
@pytest.mark.parametrize("missing", ["task", "checks"])
def test_incomplete_language_review_uses_only_global_guidance(key, missing):
    prompts = {
        key: " " if missing == "task" else "Partial task",
        "security_review_checks": "" if missing == "checks" else "Partial checks",
    }
    prompt = build_review_system_prompt(
        prompts, key, "Global guidance.", None, "", '- "issue": desc'
    )
    assert "Global guidance." in prompt and "Partial" not in prompt
    assert ("FILE_CHANGES" in prompt) == (key == "security_review")
    assert '{"reviews": []}' in prompt
    assert prompt.count('- "issue": desc') == 1


def test_review_rejects_missing_schema_fields():
    with pytest.raises(ValueError, match="schema fields"):
        build_review_system_prompt({}, "security_review_file", "Global", None, "", "")


def test_sanitize_review_payload_fills_missing_fields():
    payload = {
        "reviews": [
            {
                "issue": "Missing fields",
                "code_snippet": "secret = 'abc'",
                # reasoning / mitigation / cwe / severity / confidence absent
            }
        ]
    }

    sanitized = sanitize_review_payload(payload)

    assert len(sanitized) == 1
    entry = sanitized[0]
    assert entry["issue"] == "Missing fields"
    assert entry["reasoning"] == ""
    assert entry["mitigation"] == ""
    assert entry["cwe"] == "CWE-Unknown"
    assert entry["severity"] == ""
    assert entry["confidence"] == 0.0


@pytest.mark.parametrize(
    "payload", [None, "", {"reviews": None}, {"reviews": "[]"}, {"unrelated": []}]
)
def test_review_normalization_rejects_missing_collection(payload):
    assert _normalize_reviews(payload) is None


@pytest.mark.parametrize("payload", [{"reviews": []}, '{"reviews": []}'])
def test_review_normalization_accepts_explicit_empty_collection(payload):
    assert _normalize_reviews(payload) == []


def test_review_node_llm_keeps_partial_reviews():
    payload = {
        "reviews": [
            {
                "issue": "Partial",
                "code_snippet": "foo = 1",
            }
        ]
    }

    state = {
        "file_path": "foo.py",
        "snippet": "print('hello')",
        "context": "",
        "mode": "file",
        "system_prompt": "",
    }

    result_state = review_node_llm(
        state,
        invoke_review=lambda _system, _body: sanitize_review_payload(payload),
    )

    parsed = result_state["parsed_reviews"]
    assert len(parsed) == 1
    issue = parsed[0]
    assert issue["issue"] == "Partial"
    assert issue["reasoning"] == ""
    assert issue["mitigation"] == ""
    assert issue["cwe"] == "CWE-Unknown"
    assert issue["severity"] == ""
    assert issue["confidence"] == 0.0
