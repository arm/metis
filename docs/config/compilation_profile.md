# Build-profiled C/C++ analysis

Use the optional `compilation_profile` node to review the source lines that
the preprocessor selects for a build. These are the *active lines*.
Simple Review can read these lines without a CodeGraph.
Reachability uses a CodeGraph.

Use the compilation database (`compile_commands.json`) from your build.
Each entry gives the compiler, working directory, include paths and options
for one source file.

> **CAUTION**
>
> Use only a database from a trusted source. Metis starts the programs in
> the database. These programs can change or delete files.

For each selected command, Metis starts the preprocessor in the specified
working directory. It uses compiler line markers to identify files and
active lines. It writes filtered copies to a private temporary directory.
The copies keep the project paths, macro calls, line numbers and byte
offsets. Metis does not compile object files or link the project.

## Release scope

For a release review, use a database that contains only commands for
that release. Review, navigation, Triage and CodeGraph use only files in
the profile. These can include `.inc` files and headers without an extension.

For example, a release header can declare a function that only the debug
build includes. Navigation can show the declaration. It cannot show the
debug implementation.

The profile cannot show which code the linker kept or which functions the
program calls. [Release triage](../triage-flow.md#profiled-release-triage)
uses source evidence. You do not have to supply binary files or linker reports.

Simple Review does not use `index_search` because the index cannot identify
active lines. To review other languages, start a review without
`compilation_profile`.

With a profile, each file group in the JSON report contains
`profiled_source_fingerprint`. When you export SARIF, Metis uses the
recorded snippet for each finding. It does not read adjacent inactive
lines from the project files.

### Patch review

Apply the patch before the review. Metis compares the active lines in the
patch with the project files. It reviews only sections of the patch (hunks)
that add active lines. It hides deleted text, inactive lines and hunk
descriptions. To examine deleted text, review the patch without a profile.

## Simple Review with a compilation database

The [Simple Review example](../../examples/compilation_profile/metis-build.yaml)
uses OpenAI `gpt-6.1`. It does not use CodeGraph, Reachability or Triage.

1. Install Metis in the build environment.
2. Make sure that the compilers, wrappers, SDKs and generated headers are available.
3. Set the `OPENAI_API_KEY` environment variable.
4. If necessary, change `compile_commands_path` in the example.
   The example uses `build/compile_commands.json` relative to the project root.
5. Replace `/path/to/project` with the path to the project root.
6. From the Metis directory, enter this command.

```bash
metis --config examples/compilation_profile/metis-build.yaml \
  --codebase-path /path/to/project --verbose --output-file review.sarif
```

Metis starts the compiler or wrapper for each selected entry.
The setting `review.depends_on: [initialize]` makes Simple Review wait for
the profile. Metis removes duplicate findings and writes `review.sarif`.

### Exclusions in the example

The example uses [review path filters](review_code_paths.md) to skip direct
review of files in `build/`, `cmake-build-*/`, `out/` and `CMakeFiles/`.
Metis does not set these filters by default.

The preprocessor still reads generated headers such as `build/config.h`.
These headers can determine which lines are active in the source files.
To review generated code in a directory, remove the applicable pattern.

## Which commands run

The example reviews the full build by default. Each review prepares a new
profile. The `init` command is optional.

To change the scope, set `metis_engine.execution.inputs.review_request` in
the YAML file. For interactive operation, add `--interactive` to the
Metis command.

| Interactive command | YAML `review_request` | Commands that Metis selects in the example |
| --- | --- | --- |
| `review_code` | `{mode: code}` | All C and C++ entries |
| `review_file src/main.c` | `{mode: file, target: src/main.c}` | All entries for that file |
| `review_dir src` | `{mode: dir, target: src}` | Entries for selected files in the directory and its subdirectories |
| `review_patch /tmp/applied.diff` | `{mode: patch, target: /tmp/applied.diff}` | Entries for files with added lines |

If you select only C and C++ source files, Metis first selects the applicable
`file` entries. Then it finds the compiler for each build variant.
In this case, Metis ignores source files without an entry.

### Headers and other include files

For a header, Metis can use Make dependency files (`.d`) to find the
applicable commands. Use dependency files from the same trusted build.

| Compiler options | Dependency file |
| --- | --- |
| `-MD -MF file` | The path after `-MF` |
| `-MD -o file.o` | The object path with the extension `.d` |
| `-Wp,-MD,file` | The path in the option |

Metis compares the timestamps of the database, dependency files and
dependencies. If the data is insufficient for any target or command,
Metis preprocesses all C and C++ entries. This can occur in these conditions.

- A dependency file is missing, out of date, shared or unreadable.
- A command gives different paths for the same dependency file.
- A command uses `-MMD`. This option can exclude project headers that the
  compiler treats as system headers.

In this example, Metis keeps copies only for the selected files.

### Full database

The `init` command, CodeGraph, Reachability and navigation use the full
database. This lets Metis examine calls between files. The review request
specifies which files can have findings.

If a direct review or triage command bypasses Initialize, Metis starts
`compilation_profile` first. If the node depends on other nodes, start
the full graph with Initialize.

## Temporary files and memory

Make sure that the temporary directory has space for the database and the
selected files at full size. Metis validates a copy of the database and
reads one entry at a time. It deletes the copy before it starts the compilers.

Metis keeps one copy of each file with one set of active lines.
After each command, Metis maps the lines and releases the compiler output.
Review, navigation and CodeGraph read files when necessary.

Metis compares the files and copies with their recorded hashes.
Simple Review repeats this check on the project files before a file or patch
review. Reports use the project paths. Metis does not change the project files.

After the workers stop, Metis deletes the temporary directory.
This also occurs after an error, a cancellation or an `init` command.
The `init` command returns a summary. Metis makes a new profile for the next review.

Commands, file data, compiler output and source files use memory.
CodeGraph uses more memory. To use less memory, decrease `max_concurrency`
on the `compilation_profile` node.

## Adding Reachability

Keep the `llm_provider` section in your YAML file.
Replace the `metis_engine` section with this example.
In Initialize, `compilation_profile` starts before `codegraph`.
This example does not start Triage.

```yaml
metis_engine:
  execution:
    inputs:
      review_request: {mode: code}
    stages:
      initialize:
        outputs:
          threat_model: threat_model.threat_model
          codegraph: codegraph.codegraph
        nodes:
          threat_model: {capabilities: [memory]}
          compilation_profile:
            max_concurrency: 16
          codegraph:
            depends_on: [compilation_profile]
      review:
        inputs:
          codegraph: initialize.codegraph
        nodes:
          simple_llm_review: {capabilities: [memory]}
          reachability: {capabilities: [memory]}
          finding_dedup: {}
          result: {formats: [sarif]}
    node_configuration:
      initialize:
        compilation_profile:
          compile_commands_path: build/compile_commands.json
          timeout_seconds: 60
```

The explicit dependency guarantees that the source profile is installed before
Tree-sitter reads any source. `node_configuration` holds node settings; it is
not another stage.

Set `max_concurrency` on the `compilation_profile` node to choose how many
compiler processes may run at once. It cannot exceed `metis_engine.max_workers`.
If you do not set `max_concurrency`, Metis uses `metis_engine.max_workers`.

| Limit | Function |
| --- | --- |
| `timeout_seconds` | Time limit for each command. The default is 60 seconds. |
| 128 MiB | Maximum total for standard output and diagnostics from one command. |
| 4 KiB | Metis shows the first 4 KiB of diagnostics for a compiler error. |

On POSIX systems, a timeout or cancellation stops the compiler process group.
This includes child processes that a wrapper starts in the same group.

For ordinary Tree-sitter analysis, remove `compilation_profile`, its
configuration, and the `codegraph.depends_on` entry. Keep `codegraph` for
Reachability; a Simple Review-only graph does not require it.

## Data flow

```text
compile_commands.json → recorded preprocessor → filtered temporary tree
                                                ├─ Simple Review
                                                └─ CodeGraph → Reachability
```

Without a profile, Simple Review and CodeGraph read the project files directly.

## Compiler and source contract

- Metis keeps the driver name in the command. Examples of symbolic links
  are `arm-none-eabi-clang` and `clang++`. Metis resolves `./cc` from the
  working directory in the entry. It uses `PATH` for names without a path.
- The current preprocessing invocation requires a GCC-compatible driver, such
  as GCC, Clang, or an Arm GNU cross-compiler. Compilers with different command
  interfaces are not supported by this node.
- A relative `compile_commands_path` resolves from the codebase root. Each
  entry's `directory` remains its working directory.
- Metis uses the `arguments` array. An incorrect array stops initialization.
  If the key is missing, Metis parses the quoted `command` string.
- Metis removes output options for object files, dependencies and diagnostics.
  Examples are `-fdiagnostics-format=sarif-file` and `-gen-cdb-fragment-path`.
- Metis keeps build inputs such as `CPATH`. It removes `DEPENDENCIES_OUTPUT`
  and `SUNPRO_DEPENDENCIES` from the compiler environment. It also removes
  Clang switches for header, option, statistics and diagnostic logs.
- The `-x` option overrides the driver and file extension.
  Permitted values are `c`, `c++`, `c-header`, `c++-header` and `none`.
  The commands `clang -x c++ main.c` and `clang main.C` select C++.
- For each selected command, Metis makes one preprocessor pass with `-E -dD -o -`.
  The compiler expands macros and writes their definitions.
  Token pasting, `__COUNTER__` and `_Pragma` can change the result of a condition.
  Metis maps multiline macros, comments, joined lines and raw strings to
  the source files.
- Forwarded `-Wp,...` arguments are supported only for the dependency-only
  forms `-Wp,-MD,file` and `-Wp,-MMD,file`. Use separate compiler flags for other
  groups. Unsupported groups are rejected without executing the command.
- Use source files and headers. Metis rejects `-fpreprocessed`,
  `-x cpp-output`, `-fpch-preprocess`, `-include-pch` and `-include-pth`.
  These options can hide source lines or bypass branch selection.
- Compiler, source, included-header, generated-header, and sysroot paths must
  exist in the runtime environment. Object files and linked outputs are not
  required.
- The database can include generated source files in an external build
  directory. These files can include project headers.
  Metis keeps only files in the project directory.
  For a full review, the database must cover at least one project file.
  A review of selected files can have zero applicable commands or files.
- Inactive source bytes are replaced with spaces while line endings and byte
  positions remain unchanged. Tree-sitter and finding anchors therefore keep
  using original-source coordinates.
- Source files and included headers must use LF or CRLF line endings. Bare
  carriage returns are rejected because compilers and Tree-sitter count them
  differently, which would otherwise select the wrong source lines.
- Metis excludes a file if two commands select different lines in that file.
  It also excludes a file if one command selects C and another selects C++.
  Initialize records the number of ambiguous files in `ambiguous_files`.
  If this number is more than zero, Metis gives the
  `compilation_profile.ambiguous_files` warning.
  Use one database for each build variant.
- An incorrect database, a prohibited option, a preprocessor error or a
  `#line` directive stops initialization.
  Metis records the hash of each primary source file before preprocessing.
  It compares the hashes after preprocessing.
  If Metis finds a change during initialization or review, it stops the operation.

Finish builds and header generation before starting Initialize, and keep the
source files unchanged while it runs. Preprocessing and reading the source files
are separate operations; the profile is not an atomic filesystem snapshot.

The effective source profile is part of the persisted graph fingerprint.
If the source bytes, active lines or language change, Metis makes a new graph.
Edits to files excluded from the profile do not invalidate the graph. Changes
to the selected file set still invalidate it so stored file coverage stays current.
Metis makes new filtered copies before it reuses a stored CodeGraph.
