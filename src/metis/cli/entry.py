# SPDX-FileCopyrightText: Copyright 2025-2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

import argparse
import logging


logging.captureWarnings(True)
logging.getLogger().setLevel(logging.ERROR)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Metis: AI security focused code review.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("--project-schema", default="myproject-main")
    parser.add_argument(
        "--config",
        help="Path to a Metis config file (default: packaged configuration; no repository config discovery).",
    )
    parser.add_argument("--chroma-dir", default="./chromadb")
    parser.add_argument(
        "--qdrant-url",
        help="Qdrant server URL (default: http://localhost:6333).",
    )
    parser.add_argument("--codebase-path", default=".")
    parser.add_argument(
        "--backend",
        default="chroma",
        choices=["chroma", "postgres", "qdrant"],
    )
    parser.add_argument("--log-file")
    parser.add_argument(
        "--log-level",
        type=str.upper,
        choices=logging.getLevelNamesMapping(),
        default="ERROR",
    )
    parser.add_argument(
        "--log-workflow-debug",
        action="store_true",
        help="Emit a full local NDJSON workflow trace.",
    )
    parser.add_argument(
        "--log-workflow-debug-path",
        help="Directory or new .ndjson path for the workflow trace.",
    )
    parser.add_argument(
        "--custom-prompt",
        help="Path to a custom prompt file (.md or .txt) used to guide analysis",
    )
    parser.add_argument("--version", action="store_true", help="Show program version")
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="Enable verbose output"
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true", help="Suppress output in CLI"
    )
    parser.add_argument(
        "--output-file",
        action="append",
        help=(
            "Save analysis results to this file "
            "(repeatable, supports .json/.html/.csv/.sarif)"
        ),
    )
    parser.add_argument(
        "--output-files",
        nargs="+",
        help="Alternative syntax to provide multiple output files",
    )
    parser.add_argument(
        "--interactive", action="store_true", help="Run the interactive prompt"
    )
    parser.add_argument(
        "--triage",
        action="store_true",
        help=(
            "In the interactive prompt, triage findings after review commands "
            "and annotate SARIF output."
        ),
    )
    parser.add_argument(
        "--include-triaged",
        action="store_true",
        help="Include findings already triaged by Metis when running triage.",
    )
    parser.add_argument("--tools", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.tools is not None:
        parser.error(
            "--tools has been removed; configure execution nodes and capability grants in YAML"
        )
    if args.output_files:
        args.output_file = (args.output_file or []) + args.output_files
        args.output_files = None
    return args


def main():
    args = _parse_args()
    from .console import print_console
    from .console import show_version

    if args.quiet and args.verbose:
        print_console(
            "[red]Error:[/red] --quiet and --verbose cannot be used together."
        )
        raise SystemExit(1)
    if args.version:
        show_version(args)
        return

    # Help and version work without importing the engine or model providers.
    from .session import run_cli

    run_cli(args)
