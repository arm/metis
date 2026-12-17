# SARIF Triage Flow

Triage accepts SARIF from Metis or other tools and annotates existing findings;
it does not discover new findings. The packaged graph supplies Review's SARIF.
A triage-only run uses existing SARIF without running Review.

For standalone triage, set `metis_engine.execution.inputs.sarif` to either an
inline SARIF mapping or a local JSON filepath, and bind the triage stage's
`inputs.sarif` to `$inputs.sarif`. Paths may be absolute or relative to the
current working directory. Metis loads and validates the file before execution
without modifying it. To consume an earlier stage's output, bind directly to
`review.sarif` instead. See the [Triage graph example](execution-graph.md#triage).

The interactive command also accepts Metis review and SARIF `.json` files,
preserving their structure, decisions, and evidence. Completed findings are skipped
unless `--include-triaged` is set. Invalid input fails before model calls or output
replacement; source reads stay within the codebase.

JSON/SARIF imports and exports have no size, count, or
nesting caps. JSON validation and atomic writes remain enforced. Available memory
and parser limits still apply. External stages use the same uncapped file handling.

## Large JSON reports

The built-in `triage` and `result` nodes always stream JSON/SARIF through the
same persisted workflow, including when Triage follows Review in the packaged
graph. HTML and CSV are derived from that persisted report at export time. The
file API returns paths and counts rather than a whole-report dictionary:

```python
result = engine.execute_triage_file("findings.sarif", "triaged.sarif")
print(result["sarif_path"], result["processed"], result["total"])
```

Metis review JSON written to JSON uses `json_path`. Unknown fields and existing
annotations survive; whitespace may change. Reads retain at most the node's
worker limit in pending and active findings.
Each finding is a separate job; completed jobs release slots immediately so a
slow finding does not block the next batch of work.

The same models, grants, callbacks and worker limits apply to the file API.
This API bypasses prerequisite stages and external nodes.
If you specify [`compilation_profile`](config/compilation_profile.md), Metis
starts the node separately to prepare the active source for Triage.
Metis rejects incompatible graphs before execution.

The dictionary APIs do not change. Callbacks
receive `SarifFinding` values with exported SARIF coordinates.

Completed decisions are appended to the shared journal automatically. There are
no periodic full-report rewrites or configurable checkpoint intervals.

## Output

`--output-file` selects destinations and formats. Otherwise Metis uses the
result node's `filename` if configured. Without either setting, graph runs
write to `.metis/results/` under the codebase and the interactive `triage`
command updates its input file. No separate
`.checkpoint.sarif` is produced. Remove `triage_checkpoint_every` from existing
configuration files. Journal batching is automatic.

Journal write failures propagate without replacing a prior readable report.
Post-review triage failure or cancellation also preserves completed Review output.

## End-to-end flow
1. Read SARIF findings.
2. Read a bounded source window, with optional CodeGraph context.
3. Let the model inspect missing context with navigation tools and decide.
4. Validate the decision and its citations, then annotate SARIF:
   - `metisTriaged`
   - `metisTriageStatus`
   - `metisTriageReason`
   - `metisTriageTimestamp`
   - conditional `metisEvidenceRequirements` (list),
     `metisEvidenceCoverage` (mapping), `metisMissingEvidence` (list), and
     `metisThreatModelPolicy` (mapping) when available
   - optional `metisTriageEvidence`, `metisTriageResolutionChain`, and
     `metisTriageUnresolvedHops` (lists)
   - optional `metisTriageDecisionSource` (`model`, `validation_failure`,
     `execution_failure`, or `policy`) and `metisTriageValidationErrors` (list)

## Evidence collection

Each finding starts with one bounded `sed` window around its reported location.
The model chooses further source reads or symbol searches to follow the reported
path and check relevant defenses. Navigation can correct an inaccurate location;
missing source alone does not refute a finding.

For each finding, the language or family `triage_navigation` prompt replaces
the global triage instructions. Missing or blank guidance falls back to the
global prompts. The source citation and decision requirements apply in both
cases. When the optional CodeGraph
covers the finding, the evidence pack also includes the containing function,
its direct callers and callees, unresolved calls, and available entrypoint,
source, and sink annotations. The same workflow runs without that section when
the graph does not cover the file.

## Source-aware behavior (Metis SARIF vs external SARIF)
Metis findings can reuse their original explanation (`reasoning/why/mitigation`)
and start with a slightly wider source window. External SARIF uses a narrower
window. Finding text is context, not verified source evidence.

## Model decisions and source validation

Triage uses the supplied evidence and the source code that the model
examined for each finding.

| Status | What the evidence shows |
| --- | --- |
| `valid` | The problem can occur. The evidence shows how each necessary condition can occur. |
| `invalid` | The problem cannot occur. The evidence shows what prevents it. |
| `inconclusive` | Necessary evidence is missing or the facts disagree. |

An unknown caller or an empty search result alone cannot make a finding
`invalid`. If a necessary step is unknown, the status is `inconclusive`.
The model records these steps in `metisTriageUnresolvedHops`.
Missing optional build data alone does not change the status.

Metis uses the decision fields. It does not search the explanation for keywords.

Both decisive statuses require citations and a resolution chain in the built-in
workflow. Citations use `file:line` or `file:start-end`. They must refer to source
lines actually displayed in the initial evidence or successful navigation-tool
results for that finding, remain inside the codebase, and match current source.

Metis rejects a citation if the range contains only white space.
With a compilation profile, Metis accepts only active source in that profile.
After a profile change, Metis rejects citations to files that the new
profile excludes.

These checks verify provenance, not the semantic truth of the model's reasoning.
Validated citations are exported as sorted, deduplicated codebase-relative paths;
single-line ranges use `file:line`.
Triage enforces `max_token_length` and the configured tool-round limit.

Unusable citations produce `inconclusive` with
`metisTriageDecisionSource: validation_failure` and machine-readable errors.
The finding remains in SARIF. Validated model decisions use source `model`.
Provider errors and exhausted retries use source `execution_failure`, leave
`metisTriaged: false`, and emit `triage.finding_failed`. Reruns retry these findings.
The CLI saves partial annotations and reports failure; graph runs exit nonzero.
Missing evidence or unusable citations alone do not fail the command.
`MetisEngine.execute_triage()` raises `ExecutionGraphError` with partial SARIF in
`result.outputs["triage"]["sarif"]` on execution failure.
Existing document-backed threat-model scope exclusions retain their policy
behavior, are attributed with source `policy`, and preserve
`metisThreatModelPolicy`.

Citation validation applies to the built-in workflow; external classifiers use
their own response schemas.

## Profiled release triage

A [compilation profile](config/compilation_profile.md#release-scope) identifies
active source lines. It cannot show which code the linker kept or which
functions the program calls. You can use Triage without a CodeGraph, a binary
file or a linker report.

For `valid`, the model must supply the evidence in the table.
This rule also applies to decisions from navigation sessions.

| Item | Necessary evidence in the active source |
| --- | --- |
| Operation | A citation to the reported operation |
| Production path | The entry point or registration and the sequence of calls or bindings to the operation |
| Trigger | The input or state that can cause the problem. If applicable, the evidence must show who controls the input. |
| Configuration | The applicable settings. The model must compare them with the values necessary for the problem to occur. |

A function definition, prototype or exported symbol alone cannot show that
the program calls a function. A recommendation for more tests cannot show
that a problem occurs in production.

Metis uses Tree-sitter to examine definitions, calls and callback bindings.
For example, `sizeof(compute(x))` does not call `compute`.
A reference in `noexcept` or a C++ `requires` expression does not show that a
call occurs. Metis ignores arguments that a macro in the same file discards.

Each entry in `production_path` must identify a call or binding.
List the sites once, in order from the entry point to the affected function.
Put other evidence in `evidence` and explain the steps in `resolution_chain`.
An extra step can cause Metis to reject the path.

If a C annotation such as `__preserve_symbol` hides a function definition,
Metis can ignore the annotation in memory. The source and line numbers stay the same.
If Metis cannot identify the function that contains a call, it reports
`UNVERIFIED_FUNCTION_SCOPE` and sets the status to `inconclusive`.
A callback binding at file or namespace scope can identify an entry point.

If two functions share a line, the line number alone cannot identify the
applicable function. The paths `./main.c` and `main.c` identify the same file.

If the configuration cannot change the result, no setting values are necessary.
If the operation, call or trigger uses a macro that the model examined, the
model must include that setting.

| Example | Result |
| --- | --- |
| `const int FIXED = 1, OTHER = 9;` | The value of `FIXED` is 1. The value of `OTHER` is 9. |
| `(9U)` or `0x09UL` | Each literal gives the value 9. A compound expression alone is insufficient. |
| The problem occurs only with 0 slots. The build specifies 9 slots. | The values disagree. Metis cannot accept `valid` for this configuration. |

The model examines production calls, input control, guards and limits on values.
If a necessary condition is unknown, the status is `inconclusive`.
Refer to `metisMissingEvidence` for missing evidence and
`metisTriageValidationErrors` for validation errors.

### Recheck a saved report

The [release triage example](../examples/compilation_profile/metis-release-triage.yaml)
uses `build/compile_commands.json` in the project directory.
It starts Triage without a new review.
Use `--include-triaged` to examine findings that have a decision.

1. In the build environment, set `OPENAI_API_KEY`.
2. Replace `/path/to/project` with the path to the project root.
3. From the Metis directory, enter this command.

```sh
metis --config examples/compilation_profile/metis-release-triage.yaml \
  --codebase-path /path/to/project --interactive --include-triaged
```

4. To keep the input report, select a different output path.
5. At the Metis prompt, enter the `triage` command with your SARIF or JSON report.

```text
triage original.sarif --output-file release-triaged.sarif
```

### Reuse a validated verdict

Built-in triage reuses the navigation session's final JSON verdict when it passes
the verdict schema and source-citation checks. If the provider supplies a stop
reason, it must indicate normal completion. At the tool-round limit,
OpenAI-compatible models can [finish in the same conversation](capabilities/navigation.md#model-calls-and-input-limits)
with further tool calls disabled. If navigation finishes without a usable
verdict, triage makes a structured call with the collected evidence and
checks the citations again.

If you used the earlier opt-in patch, delete the `reuse_validated_verdict` key
under `metis_engine.execution.node_configuration.triage.triage` before upgrading.
Built-in triage enables verdict reuse automatically.

## Analyzer support
- Packaged CodeGraph support currently covers C and C++ through their shared
  Tree-sitter provider. Other files follow the same triage workflow without
  graph evidence.
- Macro expansion and concurrency semantics are not standalone triage stages.
  A model may identify an unresolved macro, wrapper, or build gate and use
  available navigation tools to inspect it, but Metis does not currently claim
  a separate deterministic macro-expansion or concurrency-semantics analyzer.
