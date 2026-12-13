# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

import json
import os
import shutil
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

from metis.engine.capabilities.navigation import NavigationCapability
from metis.engine.nodes.triage.workflow import TriageWorkflow
from metis.engine.nodes.triage.workflow.applicability import ProfiledTriageDecisionModel
from metis.sarif.writer import generate_sarif
from test_openai_flows import openai_cli as openai_cli

_SOURCE = """#define FIXED 9
#define DYNAMIC 22
int compute(int x) {
    return x + FIXED;
}
int main(void) {
    int count = DYNAMIC;
    return compute(count);
}
"""


def _decision(**changes):
    return {
        "status": "valid",
        "reason": "The program calls compute with the configured count.",
        "evidence": ["main.c:1-9"],
        "resolution_chain": ["main calls compute with 22. The fixed count is 9."],
        "unresolved_hops": [],
        "production_entry": "main.c:6",
        "production_path": ["main.c:8"],
        "trigger_evidence": ["main.c:7"],
        "input_control": "not_required",
        "configuration": "matches",
        "configuration_evidence": [
            {"name": "FIXED", "citation": "main.c:1", "actual": 9, "required": 9},
            {"name": "DYNAMIC", "citation": "main.c:2", "actual": 22, "required": 22},
        ],
        **changes,
    }


def _triage(root, payload, *, source=_SOURCE, language="c"):
    (root / "main.c").write_text(source)
    nav = NavigationCapability(
        codebase_path=str(root), timeout_seconds=5, max_chars=5000
    )
    workflow = TriageWorkflow(
        object(), "offline", nav, language_for_path=lambda _: language
    )

    def reply(request):
        assert request.response_model is ProfiledTriageDecisionModel
        assert "production_path" in request.system_prompt
        return request.parse(payload)

    workflow._prompt_runner.invoke_reusing_tool_reply = Mock(side_effect=reply)
    return workflow.triage(
        {
            "profiled": True,
            "finding_message": "Check the configured count",
            "finding_file_path": "main.c",
            "finding_line": 4,
            "finding_rule_id": "R1",
            "finding_snippet": "return x + FIXED;",
        },
    )


@pytest.mark.parametrize(
    "changes,missing",
    [
        ({"production_entry": None}, "production_path"),
        ({"production_entry": "main.c:3"}, "production_path"),
        (
            {"production_path": [], "reason": "No production caller is known."},
            "production_path",
        ),
        ({"production_path": ["main.c:3"]}, "production_path"),
        ({"production_path": ["main.c:1"]}, "production_path"),
        ({"production_path": ["unseen.c:1"]}, "production_path"),
        ({"trigger_evidence": []}, "trigger"),
        ({"input_control": "unknown"}, "trigger"),
        ({"trigger_evidence": ["main.c:4"]}, "trigger"),
        ({"configuration": "unknown"}, "configuration"),
        (
            {"configuration": "independent", "configuration_evidence": []},
            "configuration",
        ),
        ({"configuration": "contradicted"}, "configuration"),
        ({"configuration_evidence": []}, "configuration"),
        (
            {
                "configuration_evidence": [
                    {
                        "name": "FIXED",
                        "citation": "main.c:1",
                        "actual": 9,
                        "required": 0,
                    },
                    {
                        "name": "DYNAMIC",
                        "citation": "main.c:2",
                        "actual": 22,
                        "required": 27,
                    },
                ]
            },
            "configuration",
        ),
        (
            {
                "configuration_evidence": [
                    {
                        "name": "DYNAMIC",
                        "citation": "main.c:2",
                        "actual": 2,
                        "required": 2,
                    },
                ]
            },
            "configuration",
        ),
        ({"unresolved_hops": ["Unverified production input"]}, "resolved_hops"),
        ({"evidence": ["main.c:1-2", "main.c:7-8"]}, "operation"),
    ],
)
def test_profiled_positive_needs_verified_applicability(tmp_path, changes, missing):
    result = _triage(tmp_path, _decision(**changes))
    assert result["status"] == "inconclusive"
    assert result["decision_source"] == "validation_failure"
    assert result["evidence_coverage"][missing] == 0
    assert missing in result["missing_evidence"]
    assert f"UNVERIFIED_{missing.upper()}" in result["validation_errors"]
    assert result["evidence"]


def test_active_source_can_support_a_verdict_on_its_own(tmp_path):
    decision = _decision()
    result = _triage(tmp_path, decision)
    assert result["status"] == "valid"
    assert result["evidence_coverage"]["configuration"] == 2
    assert not result["missing_evidence"]
    source = _SOURCE.replace("x + FIXED", "x + 9").replace(
        "count = DYNAMIC", "count = 22"
    )
    assert (
        _triage(
            tmp_path,
            _decision(configuration="independent", configuration_evidence=[]),
            source=source,
        )["status"]
        == "valid"
    )
    for field in (
        "production_entry",
        "production_path",
        "trigger_evidence",
        "input_control",
        "configuration",
        "configuration_evidence",
    ):
        decision.pop(field)
    assert _triage(tmp_path, decision)["status"] == "inconclusive"
    refutation = {
        "status": "invalid",
        "reason": "The reported zero count is ruled out by FIXED being 9.",
        "evidence": ["main.c:1"],
        "resolution_chain": ["The definition sets FIXED to 9."],
    }
    assert _triage(tmp_path, refutation)["status"] == "invalid"
    refutation["unresolved_hops"] = ["Uncertain whether this definition applies"]
    assert _triage(tmp_path, refutation)["status"] == "inconclusive"


@pytest.mark.parametrize(
    "site",
    [
        "int compute(int);",
        "int other(int x) { return x; } /* compute(x); */",
        "int other(int x) { return compute_extra(x); }",
    ],
)
def test_declaration_comment_or_other_symbol_cannot_prove_a_caller(tmp_path, site):
    source = _SOURCE.replace("int main(void) {", site + "\nint main(void) {")
    result = _triage(tmp_path, _decision(production_path=["main.c:6"]), source=source)
    assert result["status"] == "inconclusive"
    assert "production_path" in result["missing_evidence"]


@pytest.mark.parametrize(
    "site",
    [
        "int compute(int);",
        "(void)compute;",
        "return sizeof(compute(count));",
        "return compute == 0;",
        "return count; /* compute(count) */",
    ],
)
def test_only_calls_or_bindings_support_a_production_hop(tmp_path, site):
    source = _SOURCE.replace("return compute(count);", site)
    result = _triage(tmp_path, _decision(), source=source)
    assert result["status"] == "inconclusive"
    assert result["missing_evidence"] == ["production_path"]


@pytest.mark.parametrize(
    "site",
    [
        "return noexcept(compute(count));",
        "return requires { compute(count); };",
        "using Result = decltype(compute(count));",
        "auto unused = [count] { return compute(count); };",
    ],
)
def test_unevaluated_cpp_expressions_do_not_prove_production_use(tmp_path, site):
    source = _SOURCE.replace("return compute(count);", site)
    result = _triage(tmp_path, _decision(), source=source, language="cpp")
    assert result["status"] == "inconclusive"
    assert result["missing_evidence"] == ["production_path"]


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize(
    ("replacement", "expected"),
    [("", "inconclusive"), (" (b)", "inconclusive"), (" (a)", "valid")],
)
def test_only_referenced_macro_arguments_can_support_a_call(
    tmp_path, language, replacement, expected
):
    source = _SOURCE.replace(
        "    return compute(count);",
        f"#define SELECT(a, b){replacement}\n    SELECT(compute(count), count); return 0;",
    )
    result = _triage(
        tmp_path,
        _decision(production_path=["main.c:9"]),
        source=source,
        language=language,
    )
    assert result["status"] == expected


@pytest.mark.parametrize(
    "language,binding",
    [
        ("c", "int (*handler)(int) = &compute;"),
        ("c", "struct { int (*run)(int); } table[] = { { .run = &compute } };"),
        ("cpp", "namespace app { auto handler = &compute; }"),
    ],
)
def test_production_entry_accepts_a_callback_binding(tmp_path, language, binding):
    source = _SOURCE.split("int main")[0] + f"{binding}\nint initial_count = DYNAMIC;\n"
    decision = _decision(
        evidence=["main.c:1-7"],
        production_path=["main.c:6"],
        trigger_evidence=["main.c:7"],
    )
    result = _triage(tmp_path, decision, source=source, language=language)
    assert result["status"] == "valid"


@pytest.mark.parametrize("name", ["Reset_Handler", "start_application"])
def test_annotated_entry_needs_the_definition_and_exact_call_sites(tmp_path, name):
    source = _SOURCE.replace("int main(void)", f"int __preserve_symbol {name}(void)")
    assert _triage(tmp_path, _decision(), source=source)["status"] == "valid"
    for change in (
        {"production_entry": "main.c:8"},
        {"production_path": ["main.c:8", "main.c:8"]},
        {"production_path": ["main.c:7", "main.c:8"]},
    ):
        result = _triage(tmp_path, _decision(**change), source=source)
        assert result["status"] == "inconclusive"
        assert "production_path" in result["missing_evidence"]


@pytest.mark.parametrize(
    "site",
    [
        "return compute(count);",
        "register_handler(&compute);",
        "int (*local)(int) = &compute;",
    ],
)
def test_unresolved_function_cannot_supply_its_own_entry(tmp_path, site):
    source = _SOURCE.replace("int main(void)", "main(void)").replace(
        "return compute(count);", site
    )
    result = _triage(tmp_path, _decision(production_entry="main.c:8"), source=source)
    assert result["status"] == "inconclusive"
    assert "UNVERIFIED_PRODUCTION_PATH" in result["validation_errors"]
    assert "UNVERIFIED_FUNCTION_SCOPE" in result["validation_errors"]
    assert result["decision_source"] == "validation_failure"


def test_undefined_macro_cannot_hide_a_later_call(tmp_path):
    source = _SOURCE.replace(
        "    return compute(count);",
        "#define compute(x) 0\n#undef compute\n    return compute(count);",
    )
    decision = _decision(evidence=["main.c:1-10"], production_path=["main.c:10"])
    assert _triage(tmp_path, decision, source=source)["status"] == "valid"


def test_profiled_roles_accept_verified_path_aliases(tmp_path):
    (tmp_path / "alias.c").symlink_to("main.c")
    decision = _decision(
        evidence=["./main.c:1-9"],
        production_entry="alias.c:6",
        production_path=["./main.c:8"],
        trigger_evidence=["alias.c:7"],
    )
    decision["configuration_evidence"][0]["citation"] = "./main.c:1"
    result = _triage(tmp_path, decision)
    assert result["status"] == "valid"
    assert result["evidence"] == ["main.c:1-9"]
    decision["trigger_evidence"] = ["alias.c:4"]
    assert _triage(tmp_path, decision)["missing_evidence"] == ["trigger"]


def test_ambiguous_single_line_cannot_transfer_a_call_between_functions(tmp_path):
    source = _SOURCE.split("int main")[0] + (
        "int count = DYNAMIC;\n"
        "int unused(void) { return compute(count); } int main(void) { return 0; }\n"
    )
    decision = _decision(
        evidence=["main.c:1-7"],
        production_entry="main.c:7",
        production_path=["main.c:7"],
        trigger_evidence=["main.c:6"],
    )
    result = _triage(tmp_path, decision, source=source)
    assert result["status"] == "inconclusive"
    assert "production_path" in result["missing_evidence"]


def test_omitting_inspected_macros_cannot_make_a_claim_independent(tmp_path):
    result = _triage(
        tmp_path,
        _decision(
            evidence=["main.c:3-9"],
            configuration="independent",
            configuration_evidence=[],
        ),
    )
    assert result["status"] == "inconclusive"
    assert result["missing_evidence"] == ["configuration"]


def test_punctuation_alone_cannot_establish_a_trigger(tmp_path):
    result = _triage(tmp_path, _decision(trigger_evidence=["main.c:5"]))
    assert result["status"] == "inconclusive"
    assert result["missing_evidence"] == ["trigger"]


@pytest.mark.parametrize(
    ("setting", "status"),
    [
        ("const int FIXED = 1, OTHER = 9;", "inconclusive"),
        ("#define FIXED (9 + 1)", "inconclusive"),
        ("#define FIXED -9", "inconclusive"),
        ("#define FIXED 9.5", "inconclusive"),
        ("#define FIXED (9U)", "valid"),
        ("#define FIXED 0x09UL", "valid"),
        ("enum { FIXED = 9, OTHER = 0 };", "valid"),
    ],
)
def test_setting_values_must_belong_to_the_named_definition(tmp_path, setting, status):
    source = _SOURCE.replace("#define FIXED 9", setting)
    result = _triage(tmp_path, _decision(), source=source)
    assert result["status"] == status
    if status == "inconclusive":
        assert result["missing_evidence"] == ["configuration"]


def test_every_cited_production_hop_must_connect(tmp_path):
    source = _SOURCE.replace("compute(count)", "forward(count)").replace(
        "int main(void)", "int forward(int x) { return compute(x); }\nint main(void)"
    )
    path = ["main.c:9", "main.c:6"]
    valid = _decision(
        production_entry="main.c:7", production_path=path, trigger_evidence=["main.c:8"]
    )
    assert _triage(tmp_path, valid, source=source)["status"] == "valid"
    valid["production_path"] = path[::-1]
    assert _triage(tmp_path, valid, source=source)["status"] == "inconclusive"


@pytest.mark.parametrize("citation", [None, "main.c:2", "unseen.h:1"])
def test_uncorroborated_settings_cannot_support_a_verdict(tmp_path, citation):
    decision = _decision()
    decision["configuration_evidence"][0]["citation"] = citation
    result = _triage(tmp_path, decision)
    assert result["status"] == "inconclusive"
    assert result["missing_evidence"] == ["configuration"]


@pytest.mark.parametrize(
    "disabled,structured", [(True, False), (False, False), (True, True)]
)
def test_cli_profiled_retriage_checks_tool_and_structured_verdicts(
    openai_cli, disabled, structured
):
    compiler = shutil.which("gcc") or shutil.which("clang")
    if not compiler or os.name == "nt":
        pytest.skip("GNU-compatible compiler unavailable")
    root, _, config, run = openai_cli
    source = root / "main.c"
    source.write_text(
        _SOURCE.replace("int main(void)", "int __preserve_symbol main(void)").replace(
            "    return compute(count);",
            "#if ENABLED\n    return compute(count);\n#else\n    return count;\n#endif",
        )
    )
    (root / "compile_commands.json").write_text(
        json.dumps(
            [
                {
                    "file": source.name,
                    "directory": str(root),
                    "arguments": [
                        compiler,
                        f"-DENABLED={int(not disabled)}",
                        "-D__preserve_symbol=__attribute__((used))",
                        "-c",
                        source.name,
                    ],
                }
            ]
        )
    )
    finding = {
        "issue": "Check count",
        "line_number": 4,
        "metisTriaged": True,
        "metisTriageStatus": "valid",
    }
    sarif = generate_sarif(
        {"reviews": [{"file": source.name, "reviews": [finding]}]}, read_source=False
    )
    graph = config["metis_engine"]["execution"]
    triage = graph["stages"]["triage"]
    triage["inputs"] = {"sarif": "$inputs.sarif"}
    triage["nodes"]["triage"]["capabilities"] = ["navigation"]
    graph.update(
        inputs={"sarif": sarif},
        stages={
            "initialize": {
                "outputs": {"profiled_source": "compilation_profile.profiled_source"},
                "nodes": {"compilation_profile": {}},
            },
            "triage": triage,
        },
        node_configuration={
            "initialize": {
                "compilation_profile": {
                    "compile_commands_path": "compile_commands.json"
                }
            }
        },
    )
    draft = _decision(production_path=["main.c:9"])
    responses = (
        [(None, draft)]
        if not structured
        else [(None, "No decision"), ("ProfiledTriageDecisionModel", draft)]
    )
    run(responses, arguments=("--quiet", "--include-triaged"))
    result = json.loads((root / "report.sarif").read_text())["runs"][0]["results"][0][
        "properties"
    ]
    assert result["metisTriaged"]
    assert result["metisTriageStatus"] == ("inconclusive" if disabled else "valid")
    assert result["metisEvidenceCoverage"]["production_path"] == int(not disabled)
    assert result["metisMissingEvidence"] == (["production_path"] if disabled else [])
    assert not (root / ".metis/codegraph.sqlite3").exists()


def test_example_rechecks_saved_report_with_only_a_compilation_database(
    openai_cli, monkeypatch
):
    compiler = shutil.which("gcc") or shutil.which("clang")
    if not compiler or os.name == "nt":
        pytest.skip("GNU-compatible compiler unavailable")
    root, _, config, run = openai_cli
    example = (
        Path(__file__).resolve().parents[1]
        / "examples/compilation_profile/metis-release-triage.yaml"
    )
    config["metis_engine"]["execution"] = yaml.safe_load(example.read_text())[
        "metis_engine"
    ]["execution"]
    build = root / "build"
    build.mkdir()
    (root / "main.c").write_text(_SOURCE)
    db = build / "compile_commands.json"
    db.write_text(
        json.dumps(
            [
                {
                    "directory": str(root),
                    "file": "main.c",
                    "arguments": [compiler, "-c", "main.c"],
                }
            ]
        )
    )
    saved = root / "saved.sarif"
    original = json.dumps(
        generate_sarif(
            {
                "reviews": [
                    {
                        "file": "main.c",
                        "reviews": [
                            {
                                "issue": "Check count",
                                "line_number": 4,
                                "metisTriaged": True,
                                "metisTriageStatus": "valid",
                            }
                        ],
                    }
                ]
            },
            read_source=False,
        )
    )
    saved.write_text(original)
    commands = iter(("triage saved.sarif --output-file checked.sarif", "exit"))
    monkeypatch.setattr("prompt_toolkit.prompt", lambda *a, **kw: next(commands))
    run(
        [(None, _decision())],
        arguments=("--quiet", "--interactive", "--include-triaged"),
    )
    assert saved.read_text() == original
    props = json.loads((root / "checked.sarif").read_text())["runs"][0]["results"][0][
        "properties"
    ]
    assert props["metisTriageStatus"] == "valid"
    assert props["metisTriageEvidence"] == ["main.c:1-9"]
    assert props["metisMissingEvidence"] == []
    assert set(props["metisEvidenceCoverage"]) == {
        "operation",
        "production_path",
        "trigger",
        "configuration",
        "resolved_hops",
    }
    assert not (root / ".metis/codegraph.sqlite3").exists()


def test_caller_in_another_file_must_have_been_inspected(tmp_path):
    (tmp_path / "main.c").write_text("\n".join(_SOURCE.splitlines()[:5]) + "\n")
    (tmp_path / "entry.c").write_text(
        "int compute(int);\nint start(void) {\n    int count = 22;\n    return compute(count);\n}\n"
    )
    nav = NavigationCapability(
        codebase_path=str(tmp_path), timeout_seconds=5, max_chars=5000
    )
    workflow = TriageWorkflow(object(), "offline", nav)
    inspected = True

    def reply(request):
        if inspected:
            output = nav.cat("entry.c")
            request.on_tool_result("cat", {"path": "entry.c"}, output)
        return request.parse(
            _decision(
                evidence=["main.c:1-5", "entry.c:2-4"],
                production_entry="entry.c:2",
                production_path=["entry.c:4"],
                trigger_evidence=["entry.c:3"],
            )
        )

    workflow._prompt_runner.invoke_reusing_tool_reply = Mock(side_effect=reply)
    request = {
        "finding_message": "Check count",
        "profiled": True,
        "finding_file_path": "main.c",
        "finding_line": 4,
        "finding_rule_id": "R1",
        "finding_snippet": "return x + FIXED;",
    }
    assert workflow.triage(request)["status"] == "valid"
    inspected = False
    result = workflow.triage(request)
    assert result["status"] == "inconclusive"
    assert result["validation_errors"] == ["UNOBSERVED_CITATION:entry.c:2-4"]
