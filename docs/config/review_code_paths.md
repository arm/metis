# Selective Code Review: Include/Exclude Paths

Metis now supports fine-grained control over which files are targeted during a code review. By utilizing `review_code_include_paths` and `review_code_exclude_paths` in your configuration, you can focus the engine on critical business logic while skipping boilerplate, definitions, and tests.

## Overview

These settings allow you to filter files **specifically for the review process** without removing them from the project's broader context. This ensures that Metis stays fast and the results remain relevant.

CodeGraph includes supported source files outside the review paths so cross-file
calls remain available as context. It still respects `.metisignore`. Changing only
review paths does not rebuild an otherwise unchanged CodeGraph.

A [compilation profile](compilation_profile.md#release-scope) specifies which
files Review and navigation can read. A review path filter can remove files
from the review. It cannot add files that the profile excludes.

In the [Simple Review example](../../examples/compilation_profile/metis-build.yaml),
`review_dir` uses the filters to select files for the temporary directory.
For `review_code`, Metis preprocesses all C and C++ entries.
This lets Metis find generated headers and differences between build variants.

- **`review_code_include_paths`**: Limits the review to specific directories or files.
- **`review_code_exclude_paths`**: Explicitly skips specific files or patterns during the review phase.

The **`review_code_include_paths`** and **`review_code_exclude_paths`** configurations utilize standard **gitignore-style** pattern matching.

Compiled review patterns are reused across file selection and rebuilt when the
ordered pattern lists change. Review patterns and `.metisignore` use pathspec's
Python backend for consistent filename matching during concurrent discovery,
including when optional native matching backends are installed.

Codebase roots and directory targets must exist; empty directories are valid.
Targets resolve from the codebase root and cannot escape it through symlinks or
`..`. These checks apply to CLI, YAML, and direct engine calls. Discovery and read
errors fail the review rather than producing a clean result.
Discovery skips `.metis` directories case-insensitively, including explicit
targets. Filters cannot re-include them.
Prefix literal names beginning with `~` with `./` to avoid home-directory expansion.

---

## Why use this instead of `.metisignore`?

It is important to distinguish between these configuration options and the global `.metisignore` file:

| Feature | Scope | Impact on Context |
| :--- | :--- | :--- |
| **`.metisignore`** | **Global** | Files are excluded from Metis visibility, including review traversal and index construction (for example, `.venv`, `dist`, `node_modules`). |
| **Review Paths** | **Command-Specific** | Files are skipped only by `review_code`; they remain available to targeted commands and local evidence tools. |

**The Logic:** You generally don't want Metis to spend review time on generated types, declarations, or interface-only files. Review paths let you narrow what `review_code` audits without making those files globally invisible.

---

## Configuration

Add these options under `metis_engine` in the configuration file selected with
`--config PATH`. Metis does not automatically load repository-local configuration.

### Example Configuration

```yaml
metis_engine:
  # Only run reviews within the backend folder
  # Where the Core Logic resides
  review_code_include_paths:
    - 'backend/'

  # Skip files that don't require logic analysis
  review_code_exclude_paths:
    - 'dto/'
    - '*.d.ts'
    - '*.spec.ts'
    - '*.fixture.ts'
    - '*.dto.ts'
    - '*.interface.ts'
    - '*.type.ts'
    - '*.schema.ts'
    - 'backend/test/'
    - 'e2e/'
```

View other examples for focused review at the `examples/focused_review_code` folder.

## Key Benefits

- **Focused Reviews**: Configure Metis to only review Core Logic, suchs as specific apps inside your big monorepo.
- **Significant Speed Increase**: Metis avoids reviewing definition files and tests.
- **Noise Reduction**: Prevents "false positive" issues or irrelevant suggestions on generated code, type interfaces, or DTOs where logic-based review is unnecessary.
- **Preserved Context**: Unlike a global ignore, the AI still has access to these files to provide better context for the logic it is actually reviewing.
