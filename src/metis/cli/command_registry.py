# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from typing import Literal

from prompt_toolkit.completion import WordCompleter
from rich.markup import escape

from .command_runtime import CommandRuntime
from .commands import run_ask
from .commands import run_dir_review
from .commands import run_file_review
from .commands import run_index
from .commands import run_init
from .commands import run_review
from .commands import run_review_code
from .commands import run_triage
from .commands import run_update
from .commands import show_help
from .commands import show_version
from .console import print_console

InvocationMode = Literal["none", "path", "question", "index", "args", "meta"]


@dataclass(frozen=True)
class CommandSpec:
    handler: Callable[..., object] | None
    tracked: bool = False
    invocation_mode: InvocationMode = "none"
    include_target_in_display_name: bool = False
    prepares_output_file: bool = False

    def usage_target(self, cmd_args: list[str]) -> str | None:
        if self.invocation_mode == "path" and cmd_args:
            return cmd_args[0]
        return None

    def usage_display_name(self, cmd: str, cmd_args: list[str]) -> str:
        target = self.usage_target(cmd_args)
        if not self.include_target_in_display_name or not target:
            return cmd
        return f"{cmd} {Path(target).name}"

    def validate(self, cmd: str, cmd_args: list[str], args) -> bool:
        if self.invocation_mode == "path" and len(cmd_args) != 1:
            error = "requires exactly one file path argument."
        elif self.invocation_mode == "question" and not any(
            arg.strip() for arg in cmd_args
        ):
            error = "requires a question."
        elif self.invocation_mode not in {"path", "question"} and cmd_args:
            error = "does not accept positional arguments."
        else:
            return True
        print_console(f"[red]Error:[/red] Command '{escape(cmd)}' {error}", args.quiet)
        return False

    def invoke(
        self, engine, cmd_args: list[str], args, runtime: CommandRuntime
    ) -> None:
        if self.handler is None:
            return
        if self.invocation_mode == "path":
            self.handler(engine, cmd_args[0], args, runtime)
        elif self.invocation_mode == "question":
            self.handler(engine, " ".join(cmd_args), args, runtime)
        elif self.invocation_mode == "index":
            self.handler(engine, args.verbose, args.quiet)
        elif self.invocation_mode == "args":
            self.handler(engine, args, runtime)
        elif self.invocation_mode == "meta":
            self.handler(args)
        else:
            self.handler()


def _tracked(handler: Callable[..., object], mode: InvocationMode) -> CommandSpec:
    return CommandSpec(
        handler,
        tracked=True,
        invocation_mode=mode,
        include_target_in_display_name=mode == "path",
        prepares_output_file=True,
    )


COMMANDS = {
    "init": _tracked(run_init, "args"),
    "index": _tracked(run_index, "index"),
    "review_patch": _tracked(run_review, "path"),
    "review_code": _tracked(run_review_code, "args"),
    "update": CommandSpec(
        run_update, invocation_mode="path", prepares_output_file=True
    ),
    "review_file": _tracked(run_file_review, "path"),
    "review_dir": _tracked(run_dir_review, "path"),
    "ask": _tracked(run_ask, "question"),
    "triage": _tracked(run_triage, "path"),
    "help": CommandSpec(show_help, invocation_mode="meta"),
    "version": CommandSpec(show_version, invocation_mode="meta"),
    "exit": CommandSpec(None),
}

completer = WordCompleter(list(COMMANDS), ignore_case=True)
