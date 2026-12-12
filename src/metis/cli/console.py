# SPDX-FileCopyrightText: Copyright 2025-2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from importlib.metadata import version as package_version
from itertools import chain
from itertools import groupby
from pathlib import Path

from rich.console import Console
from rich.errors import MarkupError
from rich.markup import escape

from metis.json_io import JsonSnapshot
from metis.sarif.triage import _to_finding

from .exporters import cwe_url

console = Console()


def print_console(message, quiet=False, **kwargs):
    if quiet:
        return
    try:
        console.print(message, **kwargs)
    except MarkupError:
        kwargs["markup"] = False
        console.print(str(message), **kwargs)


def show_version(args=None):
    print_console(f"Metis [green]{package_version('metis')}[/green]")


def print_execution_diagnostic(diagnostic, quiet):
    color = "yellow" if diagnostic.severity == "warning" else "red"
    print_console(f"[{color}]{escape(diagnostic.message)}[/{color}]", quiet)


def print_error(exc, quiet):
    print_console(f"[bold red]Error:[/bold red] {escape(str(exc))}", quiet)


def _usage_triplet(summary):
    if not isinstance(summary, dict):
        return 0, 0, 0
    input_tokens = int(summary.get("input_tokens") or 0)
    output_tokens = int(summary.get("output_tokens") or 0)
    total_tokens = int(summary.get("total_tokens") or (input_tokens + output_tokens))
    return input_tokens, output_tokens, total_tokens


def _format_usage_triplet(summary):
    input_tokens, output_tokens, total_tokens = _usage_triplet(summary)
    return (
        f"(input: {input_tokens:,} · "
        f"output: {output_tokens:,} · "
        f"total: {total_tokens:,})"
    )


def _print_operation_breakdown(summary, quiet=False):
    operations = summary.get("by_operation") if isinstance(summary, dict) else None
    if not isinstance(operations, dict):
        return
    items = [
        (str(name), values)
        for name, values in operations.items()
        if isinstance(values, dict) and _usage_triplet(values)[2] > 0
    ]
    if len(items) <= 1:
        return
    items.sort(key=lambda item: (-_usage_triplet(item[1])[2], item[0]))
    print_console("[bold]Breakdown by operation[/bold]", quiet)
    for name, values in items:
        print_console(f"- {escape(name)} {_format_usage_triplet(values)}", quiet)


def print_usage_summary(command_label, current_summary, total_summary, quiet=False):
    print_console(
        f"[bold cyan]Token usage ({escape(str(command_label))})[/bold cyan]",
        quiet=quiet,
    )
    print_console(
        f"Current {_format_usage_triplet(current_summary)}",
        quiet=quiet,
    )
    _print_operation_breakdown(current_summary, quiet=quiet)


def print_final_usage_summary(
    total_summary,
    saved_path=None,
    quiet=False,
    *,
    include_totals=True,
):
    if include_totals:
        print_console("[bold cyan]Session token usage[/bold cyan]", quiet=quiet)
        print_console(
            f"Run total {_format_usage_triplet(total_summary)}",
            quiet=quiet,
        )
        _print_operation_breakdown(total_summary, quiet=quiet)
    if saved_path:
        print_console(
            f"[blue]Usage saved to {escape(str(saved_path))}[/blue]",
            quiet=quiet,
        )


def _file_review_groups(snapshot, sarif):
    if sarif:

        def records():
            for path, result in snapshot.items(("runs", None, "results", None)):
                finding = _to_finding(
                    path[1], path[3], result, source_tool="Metis", is_metis_source=True
                )
                properties = result.get("properties") or {}
                yield (
                    (path[1], finding.file_path),
                    {
                        **properties,
                        "issue": finding.message,
                        "code_snippet": finding.snippet,
                        "line_number": properties.get(
                            "reportedLineNumber", finding.line
                        ),
                    },
                )

        for (_run, file_path), entries in groupby(records(), key=lambda item: item[0]):
            yield {"file": file_path, "reviews": (item[1] for item in entries)}
        return

    grouped = groupby(
        snapshot.items(("reviews", None, "reviews", None)),
        key=lambda item: item[0][1],
    )
    current = next(grouped, None)
    for path, name in snapshot.items(("reviews", None, "file")):
        if current is not None and current[0] == path[1]:
            yield {"file": name, "reviews": (item[1] for item in current[1])}
            current = next(grouped, None)
        else:
            yield {"file": name, "reviews": ()}


def pretty_print_reviews(results, quiet=False):
    if quiet:
        return
    if isinstance(results, str | Path):
        with JsonSnapshot(results) as snapshot:
            pretty_print_reviews(
                {
                    "reviews": _file_review_groups(
                        snapshot, Path(results).suffix.lower() == ".sarif"
                    )
                }
            )
        return
    groups = iter((results.get("reviews") or ()) if results else ())
    first = next(groups, None)
    if first is None:
        print_console("[bold green]No security issues found![/bold green]")
        return

    for file_review in chain((first,), groups):
        name = escape(file_review.get("file", "UNKNOWN FILE"))
        reviews = iter(file_review.get("reviews") or ())
        first_review = next(reviews, None)
        if first_review is None:
            print_console(f"[green]No issues in {name}[/green]")
            continue
        print_console(f"\n[bold blue]File: {name}[/bold blue]")
        for index, issue in enumerate(chain((first_review,), reviews), 1):
            _print_issue(index, issue)


def _print_issue(index, issue):
    title = escape(issue.get("issue", "-"))
    print_console(f" [yellow]Identified issue {index}:[/yellow] [bold]{title}[/bold]")
    if snippet := issue.get("code_snippet"):
        print_console(f"    [cyan]Snippet:[/cyan] [dim]{snippet}")
    if line := issue.get("line_number"):
        print_console(f"    [cyan]Line number:[/cyan] {line}")
    cwe = issue.get("cwe")
    severity = issue.get("severity")
    confidence = issue.get("confidence")
    if cwe:
        text = str(cwe)
        link = cwe_url(text)
        label = escape(text)
        if link:
            label = f"[link={link}]{label}[/link]"
        print_console(f"    [red]CWE:[/red] {label}")
    if severity:
        color = {
            "Low": "green",
            "Medium": "yellow",
            "High": "red",
            "Critical": "magenta",
        }.get(severity, "bright_black")
        print_console(
            f"    [bright_black]Severity:[/bright_black] [bold {color}]{escape(severity)}[/bold {color}]"
        )
    if reasoning := issue.get("reasoning"):
        print_console(f"    [white]Why:[/white] {escape(reasoning)}")
    if mitigation := issue.get("mitigation"):
        print_console(f"    [green]Mitigation:[/green] {escape(mitigation)}")
    if confidence:
        print_console(f"    [magenta]Confidence:[/magenta] {escape(str(confidence))}")
    if confidence or severity or cwe:
        print_console("")
