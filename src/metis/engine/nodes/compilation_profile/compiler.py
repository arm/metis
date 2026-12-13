# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

"""Run a compilation database entry through its recorded GCC-style preprocessor."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import time
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

from metis.engine.concurrency import _cancellation_checkpoint

from .database import CompilationUnit

_MAX_COMPILER_BYTES = 128 * 1024 * 1024
_DIAGNOSTIC_BYTES = 4096
_OUTPUT_ENV_VARS = (
    "DEPENDENCIES_OUTPUT",
    "SUNPRO_DEPENDENCIES",
    "CC_PRINT_HEADERS",
    "CC_PRINT_OPTIONS",
    "CC_PRINT_PROC_STAT",
    "CC_PRINT_INTERNAL_STAT",
    "CC_LOG_DIAGNOSTICS",
)
_CPP_DRIVER = re.compile(r"\+\+(?:-[\d.]+)?(?:\.exe)?$")

_DROP_FLAGS = frozenset(
    """
    -c -S -E -P -M -MM -MD -MMD -MG -MP
    --dependencies --user-dependencies --write-dependencies
    --write-user-dependencies --print-missing-file-dependencies --no-line-commands
    -dD -dI -dM -dN -C -CC -fuse-line-directives -fminimize-whitespace
    -fkeep-system-includes -fdirectives-only -fsyntax-only -frewrite-includes
    -save-stats -save-temps --save-temps
    """.split()
)
_KEEP_WITH_VALUE = frozenset(
    """
    -D -U -A -I -F -B -x --language -include -imacros -iquote -isystem
    -idirafter -iprefix -iwithprefix -iwithprefixbefore -isysroot -imultilib
    -imultiarch -iframework -iframeworkwithsysroot -target --target -arch
    --sysroot -resource-dir --gcc-toolchain -Xassembler -Xlinker
    --define-macro --undefine-macro --include --imacros --include-directory
    --include-directory-after --include-prefix --include-with-prefix
    --include-with-prefix-after --include-with-prefix-before
    """.split()
)

# Also strip attached operands such as -ofile and --output=file.
_SHORT_OUTPUTS = ("-o", "-MF", "-MT", "-MQ", "-MJ")
_LONG_OUTPUTS = (
    "--output",
    "-gen-cdb-fragment-path",
    "-dependency-file",
    "-serialize-diagnostics",
    "--serialize-diagnostics",
    "--dump",
)
_DROP_WITH_VALUE = _SHORT_OUTPUTS + _LONG_OUTPUTS
_DROP_ATTACHED = (
    *_SHORT_OUTPUTS,
    *(flag + "=" for flag in _LONG_OUTPUTS),
    "-fdiagnostics-format=",
    "-fdiagnostics-add-output=",
    "-fdiagnostics-set-output=",
    "-fdiagnostics-file=",
    "-save-stats=",
    "-fdeps-file=",
    "-fdeps-format=",
    "-fdeps-target=",
)
_UNSUPPORTED_PREFIXES = (
    "@",
    "-fpch-preprocess",
    "-fpreprocessed",
    "-include-pch",
    "-include-pth",
    "-save-temps=",
    "--save-temps=",
    "-ftime-trace",
    "-fmodule-output",
    "-fmodules",
    "-fplugin",
    "-plugin",
    "-Xclang",
    "-Xpreprocessor",
)


@dataclass(frozen=True, slots=True)
class PreprocessedUnit:
    output: bytes
    language: str


def _argument_groups(arguments: tuple[str, ...]) -> Iterator[tuple[str, ...]]:
    """Keep operands with their options even when they look like flags."""
    args = iter(arguments)
    for arg in args:
        if arg in _KEEP_WITH_VALUE or arg in _DROP_WITH_VALUE:
            value = next(args, None)
            if not value:
                raise ValueError(f"Compiler option {arg!r} requires a value")
            if value.startswith("@"):
                raise ValueError(
                    f"Compilation unit uses unsupported argument {value!r}"
                )
            yield arg, value
            continue
        yield (arg,)


@dataclass(frozen=True, slots=True)
class CompilerCommand:
    """Interpret one recorded command for both header selection and replay."""

    argv: tuple[str, ...]
    language: str
    dependency_path: Path | None

    @classmethod
    def from_unit(cls, unit: CompilationUnit) -> CompilerCommand:
        command = [unit.argv[0]]
        cpp_driver = _CPP_DRIVER.search(unit.argv[0]) is not None
        source = None
        mode = "none"
        writes_dependencies = False
        partial = False
        dependencies: set[str] = set()
        outputs: set[str] = set()
        for group in _argument_groups(unit.argv[1:]):
            arg = group[0]
            if arg == "--" or arg.startswith(_UNSUPPORTED_PREFIXES):
                raise ValueError(f"Compilation unit uses unsupported argument {arg!r}")
            if arg.startswith("-Wp,"):
                parts = arg.split(",")
                if len(parts) != 3 or parts[1] not in {"-MD", "-MMD"} or not parts[2]:
                    raise ValueError(
                        f"Compilation unit uses unsupported argument group {arg!r}; "
                        "use separate compiler flags for macros, includes, and dependencies"
                    )
                dependencies.add(parts[2])
                arg = parts[1]
            if arg in {"-MMD", "--write-user-dependencies"}:
                # These can omit project headers marked as system includes.
                partial = True
            elif arg in {"-MD", "--write-dependencies"}:
                writes_dependencies = True
            elif arg.startswith("-MF"):
                dependencies.add(group[1] if arg == "-MF" else arg[3:])
            elif arg in {"-o", "--output"}:
                outputs.add(group[1])
            elif arg.startswith("-o"):
                outputs.add(arg[2:])
            elif arg.startswith("--output="):
                outputs.add(arg.partition("=")[2])
            if (
                arg in _DROP_WITH_VALUE
                or arg in _DROP_FLAGS
                or arg.startswith(_DROP_ATTACHED)
            ):
                continue

            command.extend(group)
            if arg.startswith("--driver-mode="):
                cpp_driver = arg == "--driver-mode=g++"
            elif source is not None:
                # A later -x only affects subsequent inputs.
                continue
            elif arg in {"-x", "--language"}:
                mode = group[1]
            elif arg.startswith("-x"):
                mode = arg[2:]
            elif arg.startswith("--language="):
                mode = arg.partition("=")[2]
            elif not arg.startswith("-"):
                candidate = unit.directory / arg
                if candidate.resolve() == unit.source:
                    source = candidate
                elif _CPP_DRIVER.search(arg):
                    cpp_driver = True

        if source is None:
            source = unit.source
            command.append(str(source))
        if mode == "none":
            suffix = source.suffix
            cpp = cpp_driver or suffix == ".C" or suffix.lower() not in {".c", ".h"}
        elif mode in {"c", "c++", "c-header", "c++-header"}:
            cpp = mode.startswith("c++")
        else:
            raise ValueError(f"Compilation unit uses unsupported argument '-x {mode}'")

        dependency = None
        if writes_dependencies and not partial and len(dependencies or outputs) == 1:
            name = next(iter(dependencies or outputs))
            if name and name != "-":
                dependency = unit.directory / name
                if not dependencies:
                    dependency = dependency.with_suffix(".d")
        return cls(tuple(command), "cpp" if cpp else "c", dependency)


def _read_output(
    proc: subprocess.Popen[bytes], deadline: float, timeout: float
) -> subprocess.CompletedProcess[bytes]:
    assert proc.stdout is not None and proc.stderr is not None
    pipes = [proc.stdout, proc.stderr]
    for pipe in pipes:
        os.set_blocking(pipe.fileno(), False)
    stdout = BytesIO()
    stderr = bytearray()
    total = 0
    while pipes or proc.poll() is None:
        _cancellation_checkpoint()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(proc.args, timeout)
        idle = True
        for pipe in pipes.copy():
            chunk = pipe.read(65536)
            if chunk is None:
                continue
            idle = False
            if not chunk:
                pipes.remove(pipe)
                continue
            total += len(chunk)
            if total > _MAX_COMPILER_BYTES:
                raise RuntimeError(
                    f"Compiler output exceeded {_MAX_COMPILER_BYTES} bytes"
                )
            if pipe is proc.stdout:
                stdout.write(chunk)
            else:
                # Keep one extra byte to distinguish exact length from truncation.
                stderr.extend(chunk[: _DIAGNOSTIC_BYTES + 1 - len(stderr)])
        if idle:
            time.sleep(min(remaining, 0.002))
    return subprocess.CompletedProcess(
        proc.args, proc.returncode, stdout.getvalue(), bytes(stderr)
    )


def _run_compiler(
    argv: tuple[str, ...], *, directory: Path, timeout: float
) -> subprocess.CompletedProcess[bytes]:
    deadline = time.monotonic() + timeout
    _cancellation_checkpoint()
    if timeout <= 0:
        raise subprocess.TimeoutExpired(argv, timeout)
    # GCC and Clang can append to build reports even with all output flags removed.
    env = os.environ.copy()
    for name in _OUTPUT_ENV_VARS:
        env.pop(name, None)
    with subprocess.Popen(
        argv,
        cwd=directory,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        start_new_session=os.name == "posix",
    ) as proc:
        try:
            return _read_output(proc, deadline, timeout)
        except BaseException:
            with suppress(ProcessLookupError):
                if os.name == "posix":
                    os.killpg(proc.pid, signal.SIGKILL)
                else:
                    proc.kill()
            raise


def preprocess(
    unit: CompilationUnit, *, source_name: str, timeout_seconds: int
) -> PreprocessedUnit:
    command = CompilerCommand.from_unit(unit)
    try:
        # Macro expansion affects later directives, including _Pragma and __COUNTER__.
        result = _run_compiler(
            (*command.argv, "-E", "-dD", "-o", "-"),
            directory=unit.directory,
            timeout=timeout_seconds,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(
            f"Preprocessing failed for {source_name}: {type(exc).__name__}"
        ) from exc
    if result.returncode:
        detail = (
            result.stderr[:_DIAGNOSTIC_BYTES].decode("utf-8", errors="replace").strip()
        )
        if len(result.stderr) > _DIAGNOSTIC_BYTES:
            detail += "\n[compiler diagnostics truncated]"
        raise RuntimeError(
            f"Preprocessing failed for {source_name} with exit code {result.returncode}"
            + (f":\n{detail}" if detail else "")
        )
    return PreprocessedUnit(result.stdout, command.language)
