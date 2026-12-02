# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from types import SimpleNamespace

from metis.cli import entry
from metis.usage.context import current_operation, current_scope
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


def _setup_cli(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        entry,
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
    monkeypatch.setattr(entry, "get_chat_provider", lambda _name: _DummyProvider)
    monkeypatch.setattr(entry, "get_embedding_provider", lambda _name: _DummyProvider)
    monkeypatch.setattr(entry, "build_chroma_backend", lambda *args, **kwargs: object())
    monkeypatch.setattr(entry, "build_pg_backend", lambda *args, **kwargs: object())
    monkeypatch.setattr(entry, "MetisEngine", _DummyEngine)
    captured = []
    monkeypatch.setattr(
        "metis.cli.utils.console.print",
        lambda *args, **kwargs: captured.append(" ".join(str(arg) for arg in args)),
    )
    return captured


def test_interactive_command_prints_usage_and_persists_run(monkeypatch, tmp_path):
    captured = _setup_cli(monkeypatch, tmp_path)
    prompts = iter(["ask explain"])

    def prompt(*_args, **_kwargs):
        try:
            return next(prompts)
        except StopIteration as exc:
            raise EOFError from exc

    monkeypatch.setattr(entry, "prompt", prompt)
    monkeypatch.setattr(
        "sys.argv",
        [
            "metis",
            "--interactive",
            "--verbose",
            "--codebase-path",
            str(tmp_path),
        ],
    )

    entry.main()

    assert any("Token usage (ask)" in line for line in captured)
    assert any("Session token usage" in line for line in captured)
    assert any("Usage saved to" in line for line in captured)
    usage_files = sorted((tmp_path / "results").glob("metis_usage_*.json"))
    assert usage_files
    payload = json.loads(usage_files[-1].read_text(encoding="utf-8"))
    assert payload["totals"]["total_tokens"] == 14
    assert payload["commands"][0]["command_name"] == "ask"
    assert payload["totals"]["requests"] >= 1
    assert payload["commands"][0]["summary"]["requests"] >= 1
    assert payload["commands"][0]["elapsed_seconds"] >= 0
    assert any(line.startswith("Stats (requests: ") for line in captured)


def test_interactive_help_does_not_persist_usage(monkeypatch, tmp_path):
    captured = _setup_cli(monkeypatch, tmp_path)
    prompts = iter(["help"])

    def prompt(*_args, **_kwargs):
        try:
            return next(prompts)
        except StopIteration as exc:
            raise EOFError from exc

    monkeypatch.setattr(entry, "prompt", prompt)
    monkeypatch.setattr(
        "sys.argv",
        [
            "metis",
            "--interactive",
            "--codebase-path",
            str(tmp_path),
        ],
    )

    entry.main()

    assert not any("Token usage (help)" in line for line in captured)
    assert not any("Session token usage" in line for line in captured)
    results_dir = tmp_path / "results"
    usage_files = (
        sorted(results_dir.glob("metis_usage_*.json")) if results_dir.exists() else []
    )
    assert not results_dir.exists()
    assert not usage_files


def test_interactive_eof_finalizes_usage(monkeypatch, tmp_path):
    captured = _setup_cli(monkeypatch, tmp_path)
    prompts = iter(["ask explain"])

    def _fake_prompt(*_args, **_kwargs):
        try:
            return next(prompts)
        except StopIteration as exc:
            raise EOFError from exc

    monkeypatch.setattr(entry, "prompt", _fake_prompt)
    monkeypatch.setattr(
        "sys.argv",
        ["metis", "--interactive", "--codebase-path", str(tmp_path)],
    )

    entry.main()

    assert any("Token usage (ask)" in line for line in captured)
    assert any("Session token usage" in line for line in captured)
    assert any("Bye!" in line for line in captured)


def test_review_code_with_triage_prints_operation_breakdown(monkeypatch, tmp_path):
    captured = _setup_cli(monkeypatch, tmp_path)
    prompts = iter(["review_code"])

    def prompt(*_args, **_kwargs):
        try:
            return next(prompts)
        except StopIteration as exc:
            raise EOFError from exc

    monkeypatch.setattr(entry, "prompt", prompt)
    monkeypatch.setattr(
        "sys.argv",
        [
            "metis",
            "--interactive",
            "--verbose",
            "--triage",
            "--codebase-path",
            str(tmp_path),
        ],
    )

    entry.main()

    assert any("Token usage (review_code)" in line for line in captured)
    assert any("Breakdown by operation" in line for line in captured)
    assert any("review_code (input: 12" in line for line in captured)
    assert any("triage (input: 5" in line for line in captured)
    assert any("Session token usage" in line for line in captured)


def test_collector_counts_requests_per_scope_and_operation():
    from metis.usage.collector import UsageCollector

    collector = UsageCollector()
    for _ in range(3):
        collector.record(
            scope_id="s",
            operation="review",
            model="m",
            input_tokens=1,
            output_tokens=1,
        )
    snap = collector.snapshot_scope("s")
    assert snap["requests"] == 3
    assert snap["by_model"]["m"]["requests"] == 3
    assert snap["by_operation"]["review"]["requests"] == 3
    assert collector.snapshot()["requests"] == 3
