# SPDX-FileCopyrightText: Copyright 2025 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

import os
from codecs import escape_decode
from typing import Any

from unidiff import PatchedFile

_GIT_PREFIX_PAIRS = {
    ("a/", "b/"),
    ("c/", "i/"),
    ("c/", "w/"),
    ("i/", "w/"),
    ("o/", "w/"),
    ("1/", "2/"),
}


def patch_paths(entry: PatchedFile) -> tuple[str, str]:
    """Return both names so a rename cannot expose an excluded source."""
    source, target = entry.source_file, entry.target_file
    before = target if source == "/dev/null" else source
    after = source if target == "/dev/null" else target
    info = entry.patch_info or ()
    # Git retains both prefixes in the header when one side becomes /dev/null.
    if info and info[0].startswith("diff --git "):
        header = info[0].removeprefix("diff --git ").rstrip("\r\n")
        if source == "/dev/null":
            source = header.removesuffix(f" {target}")
        elif target == "/dev/null":
            target = header.removeprefix(f"{source} ")

    prefixes = source.removeprefix('"')[:2], target.removeprefix('"')[:2]
    strip_prefix = (
        prefixes in _GIT_PREFIX_PAIRS
        or prefixes[::-1] in _GIT_PREFIX_PAIRS
        or (source == "/dev/null" and prefixes[1] == "b/")
        or (target == "/dev/null" and prefixes[0] == "a/")
    )
    # Rename and copy metadata always names the literal repository paths.
    if strip_prefix and any(
        f"{kind} from {source}\n" in info and f"{kind} to {target}\n" in info
        for kind in ("rename", "copy")
    ):
        strip_prefix = False

    def decode(path: str) -> str:
        if path.startswith('"') and path.endswith('"'):
            path = os.fsdecode(escape_decode(os.fsencode(path[1:-1]))[0])
        return path[2:] if strip_prefix else path

    return decode(before), decode(after)


def extract_content_from_diff(file_diff: Any) -> str:
    content_lines = []
    for hunk in file_diff:
        for line in hunk:
            if line.is_added:
                content_lines.append(line.value)
    return "".join(content_lines)


def process_diff_file(file_diff: Any) -> str:
    changed_lines = []
    for hunk in file_diff:
        for line in hunk:
            if line.is_added:
                changed_lines.append("+" + line.value)
            elif line.is_removed:
                changed_lines.append("-" + line.value)
    return "".join(changed_lines)
