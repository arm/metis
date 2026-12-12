# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from dataclasses import dataclass
from typing import Callable
from typing import Literal

from rich.markup import escape

from . import commands
from .console import print_console


@dataclass(frozen=True)
class CommandSpec:
    handler: Callable[..., object] | None
    mode: Literal["args", "path", "question", "meta"] = "args"
    tracked: bool = True

    def validate(self, cmd: str, cmd_args: list[str], args) -> bool:
        if self.mode == "path" and len(cmd_args) != 1:
            error = "requires exactly one file path argument."
        elif self.mode == "question" and not any(arg.strip() for arg in cmd_args):
            error = "requires a question."
        elif self.mode not in {"path", "question"} and cmd_args:
            error = "does not accept positional arguments."
        else:
            return True
        print_console(f"[red]Error:[/red] Command '{escape(cmd)}' {error}", args.quiet)
        return False

    def invoke(self, engine, cmd_args: list[str], args) -> None:
        if self.handler is None:
            return
        if self.mode == "meta":
            self.handler(args)
        elif self.mode == "question":
            self.handler(engine, " ".join(cmd_args), args)
        elif self.mode == "path":
            self.handler(engine, cmd_args[0], args)
        else:
            self.handler(engine, args)


COMMANDS = {
    "init": CommandSpec(commands.run_init),
    "index": CommandSpec(commands.run_index),
    "review_patch": CommandSpec(commands.run_review, "path"),
    "review_code": CommandSpec(commands.run_review_code),
    "update": CommandSpec(commands.run_update, "path", tracked=False),
    "review_file": CommandSpec(commands.run_file_review, "path"),
    "review_dir": CommandSpec(commands.run_dir_review, "path"),
    "ask": CommandSpec(commands.run_ask, "question"),
    "triage": CommandSpec(commands.run_triage, "path"),
    "help": CommandSpec(commands.show_help, "meta", tracked=False),
    "version": CommandSpec(commands.show_version, "meta", tracked=False),
    "exit": CommandSpec(None, "meta", tracked=False),
}
