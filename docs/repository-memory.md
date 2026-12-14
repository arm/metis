# Repository Memory

Repository memory is the small persistence layer Metis uses for facts that are
worth carrying across commands. It keeps structured records outside the model
context window so later workflows can reload them when they are still fresh.

Repository memory uses SQLite.

## What It Is For

- Keeping reusable repository facts in a local store
- Tracking where a fact came from and whether it is still fresh
- Looking up records by namespace and key
- Searching explicit recall text in a bounded way
- Keeping local development and CI free of new service dependencies

## What It Is Not For

- It is not a vulnerability database
- It is not a broad search layer for bug classes or CWE names
- It does not replace current source evidence
- SQLite memory is not a shared team service

## Record Shape

Records use `MemoryRecord` in `src/metis/memory/schemas.py`.

Each record has identity fields, freshness fields, payload fields, and retrieval
text.

- `namespace` and `key` identify a record
- `artifact_type` names the stored artifact
- `schema_version` and `tool_version` help callers understand compatibility
- `repo_fingerprint` ties a record to repository state
- `input_fingerprint` ties a record to the source input that produced it
- `namespace`, `key`, `artifact_type`, `summary_text`, and `search_text` are the
  fields used by local full-text recall
- `body_json` and `body_markdown` hold the actual payload
- `metadata` holds source specific attributes

- `memory_type` groups records as semantic, episodic, or procedural
- `authority` captures the trust level of the source
- `source_kind` records where the memory came from

## Memory Types

Metis uses repository memory as long term memory. It is for reusable repository
facts and lessons. It is not for per run graph state, message history, streaming
progress, or checkpoint replay.

Metis maps common memory categories onto `memory_type`.

| `memory_type` | What Metis stores | Examples | Retrieval posture |
| --- | --- | --- | --- |
| `semantic` | Stable repository facts and profiles | threat model summaries, trust boundaries, entry points, deployment assumptions, source inventory, build facts | Load early to ground analysis, then verify against current source and freshness fingerprints |
| `episodic` | Prior review experience | user confirmed false positives, benchmark outcomes, corrective commit lessons, past examples used as guidance | Load narrowly when a new task resembles the old one |
| `procedural` | Project specific rules for how Metis should work | approved review policy, repository specific triage rules, prompt and tool routing guidance | Use only when the source is authoritative and current |

Authority matters. A record from project security guidance can constrain
triage. A record inferred from history is useful context, but it should not beat
current code or authoritative project input.

## Storage

`SQLiteMemoryStore` implements the LangGraph store interface used by Metis. It
stores the record payload as JSON. The table keeps only the record identity and
store timestamps outside that JSON payload.

The `MemoryRecord` model owns the JSON shape. SQLite does not project freshness
fields into separate columns.

Store timestamps live in SQLite metadata columns. They are not duplicated inside
the JSON payload.

SQLite FTS keeps a separate text index over the explicit recall fields. That
lets local search use `artifact_type`, `summary_text`, and `search_text` without
turning every structured field into a SQL column.

SQLite opens the database in WAL mode and uses a busy timeout. That is enough
for normal local read and write overlap. It is still a local store.

### Schema evolution

The JSON record schema and the physical SQLite/FTS schema are separate contracts.
`MemoryRecord.create()` currently defaults `schema_version` to `1`; reads accept
other versions and ignore unknown fields. SQLite `PRAGMA user_version` remains
`0`, with no physical migration path yet. A record-shape change must keep old
records readable through defaults or add centralized upgrade/rejection logic
before rewritten records are mutated.

Physical table or FTS changes belong in `MemoryRecordsTable` and
`SQLiteMemoryStore._ensure_schema()`. Add a `PRAGMA user_version` migration only
when a physical schema change actually requires one. Migrations and namespace
replacement must remain transactional, with the old snapshot readable after a
failure.

## Custom Backend Compatibility

Custom backends keep the existing `put`, `get`, `search`, `delete`, `batch`, and
namespace-listing interface for ordinary reads and writes. Every backend other
than LangGraph's `InMemoryStore` additionally needs this operation for namespace
replacement and reset:

```python
def replace_records(
    namespace_prefix: tuple[str, ...], records: Iterable[PutOp]
) -> int: ...
```

Each `PutOp` supplies a namespace, key, and non-null record value under the given
prefix. The backend must atomically delete the previous subtree and insert the
replacement, returning the number of records removed. An empty replacement
resets the subtree. Concurrent replacements must produce one complete snapshot;
a failed replacement must preserve the previous snapshot. SQLite performs the
entire operation in one write transaction, including its search-index updates.

`MemoryService.replace_records()` and `reset_records()` raise `TypeError` with
`Memory backend must support atomic namespace replacement` when another backend
lacks this operation. Other reads and writes remain available. There is no
fallback that enumerates and deletes persistent records in separate transactions.

LangGraph's `InMemoryStore`, used for temporary candidate records, remains
supported without that extra backend method. Only this fallback is serialized
by `MemoryService` with one shared lock per store. SQLite uses its own lock and
transaction; other custom backends own their concurrency and atomicity.

A backend may expose `close()` for resource cleanup. Engine shutdown delegates to
it through `MemoryService.close()`; backends without `close()` need no change.

## Retrieval

The store supports exact lookup and bounded search by namespace prefix, text
query, and exact filters.

Text search uses SQLite FTS5 over `namespace`, `key`, `artifact_type`,
`summary_text`, and `search_text`. Other structured payload fields are stored for
lookup and audit but are not implicitly indexed for recall.

Raw store-level `search()` does not mutate records, although first access may
create and initialize the local database.

Freshness checks are caller-driven. `get`, `search`, and iteration do not reject
records based on repository/input fingerprints automatically; a consumer that
requires current data must call the freshness APIs before use.

## Engine Access

Metis opens repository memory from the top-level `memory` configuration and
keeps access inside the engine. The engine registers a `MemoryService`
capability; a node receives it only when its execution-YAML `capabilities`
allowlist includes `memory`. Workflows decide what to retrieve, then pass
curated context to the model. The model does not receive a general memory
search tool.

This keeps retrieval policy in Metis code, keeps writes orchestration-owned, and
keeps stored facts tied to explicit provenance and freshness metadata.

## Source Authority

Threat-model collection is authority-aware. Only files matched by the selected
configuration's `metis_engine.threat_model.source_patterns` are collected and
stored as authoritative project data. The packaged configuration includes
generic patterns that match names such as `SECURITY.md` and `THREAT_MODEL.md`;
those names are configuration defaults, not an additional implicit discovery
path. Collection follows the [source visibility rules](config/review_code_paths.md)
and skips ignored files, Metis state and unchanged registered reports.

Select authoritative files or globs explicitly for a deterministic source set.

Authority is not a confidence score. It tells Metis how strongly a record may
affect analysis:

- `authoritative`: explicit project policy from configured
  threat-model/security files.

Example records:

```json
{
  "memory_type": "semantic",
  "authority": "authoritative",
  "source_kind": "repo_file",
  "metadata": {"binding": true, "source": {"kind": "repo_file", "path": "SECURITY.md"}},
  "summary_text": "Callers must validate micro-kernel buffers."
}
```

## Source Metadata

Threat-model sources must resolve to files inside the repository whose extension
is listed under `docs.supported_extensions` in the plugin configuration. PDF
remains supported by repository indexing but is excluded from threat-model
initialization, which reads text sources directly. Configured sources with
unsupported extensions are ignored.

Use top-level `source_kind` for indexed coarse provenance and
`metadata.source` for richer source details. Source envelopes use this shape:

```json
{
  "kind": "repo_file",
  "uri": "file:threat-models/firmware-threat-model.md",
  "path": "threat-models/firmware-threat-model.md",
  "display_name": "Firmware Threat Model",
  "content_type": "text/plain",
  "text_origin": "repo_file",
  "input_fingerprint": "<sha256 hex digest>",
  "source_method": "configured_pattern"
}
```

Configured threat-model files are authoritative and binding in this
initialization path.

## Init Flow

When the configured execution graph includes the `threat_model` node in the
Initialize stage, Metis gathers threat-model memory and prepares other
repository context:

1. Load authoritative threat-model sources from
   `metis_engine.threat_model.source_patterns`.
2. Store source records with authoritative provenance.
3. Ask the configured LLM to distill concise threat-model claims and compile
   explicit policy and caller contracts from the source files.
4. Build the vector index when `initialize.nodes` contains `index`.

Successful snapshots, including empty ones, are reused across restarts while their
inputs and processing configuration remain unchanged. Failed distillation is
retried on the next initialization.

Memory is a capability rather than a mandatory edge between every node. A node
uses it only when its contract declares or its existing service owns that
dependency. Indexing is a separate initialization child and is not required
for repository memory.

## Claim Distillation and Deduplication

Metis splits each threat-model document into bounded evidence batches and asks
the configured LLM for structured claims. LangChain validates a structured
response when the provider supports it and falls back to parsing JSON text
otherwise.
Prompts must fit `max_token_length`, excluding provider-specific framing. If even
one source fragment cannot fit, initialization fails without replacing memory.

Deduplication happens in two stages:

1. Metis removes claims with the same statement after case and whitespace
   normalization. This step is deterministic.
2. The LLM merges semantically overlapping claims across authoritative sources.
   Each merged claim must identify the input claim indexes that support it.
   Metis uses those indexes to preserve source references and fingerprints.

If semantic reduction fails validation, omits source indexes, or returns no
usable claims, Metis keeps all deterministically deduplicated input claims.
Over-budget reduction also keeps the input claims. Exhausted distillation retries
retain source excerpts without compiled scope clauses. Provider, discovery, and
read errors abort initialization. Replacement is atomic; failed initialization or
writes preserve previous memory.

## Configuration

Repository memory backend and location are configured under top-level `memory`.
Threat-model collection is configured under `metis_engine.threat_model`.
SQLite locations are resolved from the repository selected by
`--codebase-path` and must remain inside that repository.

```yaml
memory:
  backend: sqlite
  location: .metis/memory/metis_memory.sqlite3

metis_engine:
  threat_model:
    source_patterns:
      - "SECURITY.*"
      - "THREAT_MODEL.*"
      - "THREATMODEL.*"
      - "threat_model.*"
      - ".github/SECURITY.*"
      - "docs/SECURITY.*"
      - "docs/THREAT_MODEL.*"
      - "docs/threat_model.*"
      - "docs/**/*threat*model*.*"
    history:
      enabled: false
      max_commits: 500
```

Use `--config PATH` to select a different threat-model source set. Metis distills
the matching documents into memory and refreshes that context when inputs change.
If no documents exist, it does not generate a threat model from source code.

Opt-in `history` distills commit messages and changed paths into advisory lessons;
it requires Git and a readable history with at least one commit. Lessons cannot
create binding scope or invalidate findings. Git errors, invalid provenance, or
distillation failures abort initialization and preserve the previous snapshot.

## Review And Triage

Review uses threat-model memory to calibrate project scope before asking for
findings. Authoritative project policy can prevent out-of-scope issues from
being reported as project vulnerabilities.

Triage uses the same authoritative contract when it evaluates a SARIF finding.
An explicit binding out-of-scope policy can mark a finding invalid and store the
applied policy in the SARIF result. Caller contracts and integration-risk
clauses guide semantic review and triage instead of automatically invalidating
a finding.

`applies_to` uses repository-relative paths and globs; `repository` means global
scope. Directories include descendants, `src/*.c` matches direct files, and
`src/**/*.c` also matches nested files. Invalid or out-of-repository patterns are ignored.

## Testing

Use `tests/test_memory_contracts.py` for record shape, defensive copies, and
backend-independent behavior; `tests/test_memory_backend.py` for SQLite CRUD and
search; and the memory cases in `tests/test_persistence_e2e.py` for reopen,
concurrent replacement, and rollback. A JSON-shape change needs old-record
compatibility coverage; a physical migration needs old-database upgrade and
rollback/reopen coverage.

## Current Limits

- SQLite is the only implemented repository memory backend
- SQLite FTS5 is required for text search
- Vector retrieval is not part of the memory store
- Configured backend locations are currently resolved as repository-contained
  filesystem paths, including for custom backends
