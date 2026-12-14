# Navigation Capability

The `navigation` capability owns read-only source navigation under the codebase
root. It exposes focused model-callable tools to nodes that need source
evidence.

Current operations:

- `grep(pattern, path)`
- `find_name(name, max_results)`
- `cat(path)`
- `sed(path, start_line, end_line)`

`grep` results retain matching source and line numbers but use paths relative to
the codebase root, including when the input path is absolute. Native grep may
prefix relative paths with `./`.

Simple review prompts and the `cat` and `sed` tools use unpadded, absolute
line numbers. Blank lines keep their own numbers. For example, a window
starting at line 9 with a blank line between two statements shows
`9: first();`, `10: ` and `11: second();` on separate lines.

Navigation uses native `grep` and `find` when they support the required options.
With a profile or active `.metisignore` rules, or if a tool or option is missing,
Metis uses the time-limited Python fallback.

The packaged graph grants navigation to `simple_llm_review` and `triage`.
Discovery uses it to resolve missing evidence in callers, definitions,
shared state, and lifecycle paths. Supporting evidence may come from other files;
findings remain anchored in the assigned review scope. Reachability's generic
fallback receives the same grant. A custom execution graph must explicitly grant
`navigation` to each review node that should use it.

Triage uses these operations only to validate the reported finding:

- Start from the reported file and line with `sed`.
- Follow only concrete symbols, imports, wrappers, guards, or call sites that
  affect the finding.
- Use `grep` for exact identifiers and `find_name` for exact basenames.
- Prefer narrow `sed` windows to whole-file or repository-wide searches.
- Treat tool output as evidence to interpret, not semantic proof.
- Return an inconclusive decision when a critical hop cannot be resolved.

The model-facing contract contains the detailed search and evidence rules. It
is packaged at `src/metis/engine/tools/contracts/navigation.md` and supplied to
the model once for all tools that share it. When tools are callable, their
descriptions appear in the tool definitions. A structured retry without those
tools includes their descriptions in the system prompt.

Execution boundaries:

- Paths must remain inside the codebase root. Prefix literal names beginning
  with `~` with `./` to avoid home-directory expansion.
- Recursive searches do not follow symlinks. Direct paths may resolve symlinks
  only within the codebase root.
- Navigation rejects direct reads when the requested path or its resolved target
  matches `.metisignore`. Recursive searches apply the same rules before reading
  files and limiting results. Review path filters still allow navigation to
  supporting evidence outside the review selection.
- `.metis` state and unchanged registered reports are excluded from reads and
  searches; edited reports remain available. Unreadable registry data fails the operation.
- Concurrent callers share up to four `grep` and `find_name` subprocesses per
  engine. The limit cannot exceed `max_workers`. Where the system reports a
  file descriptor limit, Metis reserves half for other work and budgets eight
  descriptors per search, allowing at least one search. Queue time counts
  toward the search timeout. Metis kills and drains timed-out searches and
  clips returned text to the output limit.
- Tool failures remain visible as errors rather than empty evidence.
- With a [compilation profile](../config/compilation_profile.md#release-scope),
  navigation uses only the active source in the profile.
  This can include `.inc` files and headers without an extension.
  Metis replaces inactive bytes with spaces to keep the line numbers.

  If the profile excludes a file, `cat` and `sed` return no text.
  The `grep` command returns no matches. The `find_name` command does not show the path.
  Triage rejects citations to the file.

  Navigation uses the full database to examine calls between files.
  Each search worker receives only the paths and hashes for that search.
  For example, `grep` sends only one set of hashes for one file.
  The worker reads one filtered file at a time in the temporary directory.
  The results give paths relative to the project root.

## Model calls and input limits

Simple review and triage accept a completed navigation reply only after schema
and evidence validation. If the last allowed round requests tools, Metis runs
them and asks OpenAI-compatible models for a final answer with
`tool_choice: none`. The prior messages and tool definitions stay in place so
the provider can reuse its prompt cache. This adds no further tool round.

If the answer fails validation or the final conversation exceeds the input
budget, Metis tries structured output with the original task and collected
evidence. Other providers and schema requests without reply reuse go directly
to structured output at the round limit. Retries keep completed tool evidence.

Each request must fit `max_token_length`. Within a conversation Metis counts
new messages and adds them to the previous total. It counts a rebuilt prompt
from scratch. Simple review splits an oversized chunk and retries the smaller
pieces. Graph review splits overflowing multi-function batches. A single
function that still exceeds the limit remains incomplete.

With a profile, patch review keeps target offsets and active lines.
Without a profile, it keeps the offsets and context lines from the unified diff.
When a tool-assisted patch prompt cannot fit the whole original file, it omits
that full-file context and uses the diff and navigation instead. Finding anchors
identify locations in the applicable source file.

Simple review reuses checkpoints only after replaying navigation reads and verifying
unchanged evidence. See [checkpoint compatibility](../execution-graph.md#review-checkpoints-and-resume).

## Configuration

The selected `metis.yaml` owns navigation execution limits and shared
model-tool prompt limits. This is the navigation-related fragment; retain the
other configured capability sections:

```yaml
metis_engine:
  model_tools:
    max_rounds: 6
    max_contract_chars: 6000
  capabilities:
    navigation:
      timeout_seconds: 8
      max_chars: 16000
```

These settings configure navigation wherever it is used. An execution node's
`capabilities` list only controls whether that node receives navigation access.
An explicit `execution` mapping replaces the packaged graph; start from the
[complete example](../execution-graph.md#default-graph).
