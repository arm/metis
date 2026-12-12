# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import Mock

from metis.cli import session
from metis.cli.entry import main
from metis.usage.context import current_operation
from metis.usage.context import current_scope
from metis.usage.runtime import UsageRuntime


class _DummyProvider:
    def __init__(self, _config):
        pass


class _DummyEngine:
    def __init__(self, codebase_path=".", **_kwargs):
        self.codebase_path = codebase_path
        self.usage_runtime = UsageRuntime(codebase_path)
        self.closed = False
        self.indexing = self
        configuration = _kwargs["execution_config"]
        self.execution = SimpleNamespace(
            configuration=configuration,
            _stages=dict(configuration.stages.configured()),
        )

    def usage_command(self, command_name, target=None, display_name=None):
        return self.usage_runtime.command(
            command_name,
            target=target,
            display_name=display_name,
        )

    def finalize_usage_command(self, command):
        return self.usage_runtime.finalize_command(command)

    def usage_totals(self):
        return self.usage_runtime.snapshot_total()

    def has_usage(self):
        return self.usage_runtime.has_usage()

    def save_usage_summary(self, output_path=None):
        return self.usage_runtime.save_run_summary(output_path)

    def ask_question(self, _question):
        self.usage_runtime.collector.record(
            scope_id=current_scope(),
            operation=current_operation(),
            model="gpt-4o-mini",
            input_tokens=10,
            output_tokens=4,
            total_tokens=14,
        )
        return {"code": "ctx", "docs": "docs"}

    def execute_review(self, mode, **_kwargs):
        assert mode == "code"
        self.usage_runtime.collector.record(
            scope_id=current_scope(),
            operation=current_operation(),
            model="gpt-4o-mini",
            input_tokens=12,
            output_tokens=6,
            total_tokens=18,
        )
        report = {
            "reviews": [
                {
                    "file": "src/example.py",
                    "reviews": [
                        {
                            "issue": "Example issue",
                            "severity": "medium",
                            "line_number": 10,
                            "suggestion": "Fix it",
                        }
                    ],
                }
            ]
        }
        return {
            "formats": ("sarif", "json", "html", "csv"),
            "findings": report,
            "sarif": {"version": "2.1.0", "runs": []},
        }

    def execute_triage(self, _payload, **_kwargs):
        self.usage_runtime.collector.record(
            scope_id=current_scope(),
            operation=current_operation(),
            model="gpt-4o-mini",
            input_tokens=5,
            output_tokens=3,
            total_tokens=8,
        )
        return {"formats": ("sarif", "json"), "sarif": {"version": "2.1.0", "runs": []}}

    def close(self):
        self.closed = True


def _run_interactive(monkeypatch, tmp_path, command, *flags):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        session,
        "load_runtime_config",
        lambda *, config_path=None, enable_psql=False: {
            "llm_provider_name": "dummy",
            "llm_provider": {"model": "gpt-test"},
            "embedding_provider_raw_config": {
                "name": "ollama",
                "code_embedding_model": "embed-code-test",
                "docs_embedding_model": "embed-docs-test",
            },
            "max_workers": 2,
            "max_token_length": 2048,
            "llama_query_model": "gpt-test",
            "similarity_top_k": 3,
        },
    )
    monkeypatch.setattr(session, "get_chat_provider", lambda _name: _DummyProvider)
    monkeypatch.setattr(session, "get_embedding_provider", lambda _name: _DummyProvider)
    monkeypatch.setattr(
        session, "build_chroma_backend", lambda *args, **kwargs: object()
    )
    monkeypatch.setattr(session, "build_pg_backend", lambda *args, **kwargs: object())
    monkeypatch.setattr(session, "MetisEngine", _DummyEngine)
    captured = []
    monkeypatch.setattr(
        "metis.cli.utils.console.print",
        lambda *args, **kwargs: captured.append(" ".join(str(arg) for arg in args)),
    )
    monkeypatch.setattr(session, "prompt", Mock(side_effect=[command, EOFError]))
    monkeypatch.setattr(
        "sys.argv", ["metis", "--interactive", *flags, "--codebase-path", str(tmp_path)]
    )
    main()
    return captured


def test_interactive_command_prints_usage_and_persists_run(monkeypatch, tmp_path):
    captured = _run_interactive(monkeypatch, tmp_path, "ask explain", "--verbose")

    assert any("Token usage (ask)" in line for line in captured)
    assert any("Session token usage" in line for line in captured)
    assert any("Usage saved to" in line for line in captured)
    usage_files = sorted((tmp_path / "results").glob("metis_usage_*.json"))
    assert usage_files
    payload = json.loads(usage_files[-1].read_text(encoding="utf-8"))
    assert payload["totals"]["total_tokens"] == 14
    assert payload["commands"][0]["command_name"] == "ask"


def test_interactive_help_does_not_persist_usage(monkeypatch, tmp_path):
    captured = _run_interactive(monkeypatch, tmp_path, "help")

    assert not any("Token usage (help)" in line for line in captured)
    assert not any("Session token usage" in line for line in captured)
    assert not (tmp_path / "results").exists()


def test_interactive_eof_finalizes_usage(monkeypatch, tmp_path):
    captured = _run_interactive(monkeypatch, tmp_path, "ask explain")

    assert any("Token usage (ask)" in line for line in captured)
    assert any("Session token usage" in line for line in captured)
    assert any("Bye!" in line for line in captured)


def test_review_code_with_triage_prints_operation_breakdown(monkeypatch, tmp_path):
    captured = _run_interactive(
        monkeypatch, tmp_path, "review_code", "--verbose", "--triage"
    )

    assert any("Token usage (review_code)" in line for line in captured)
    assert any("Breakdown by operation" in line for line in captured)
    assert any("review_code (input: 12" in line for line in captured)
    assert any("triage (input: 5" in line for line in captured)
    assert any("Session token usage" in line for line in captured)
