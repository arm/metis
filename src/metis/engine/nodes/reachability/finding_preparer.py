# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0


import re
from itertools import chain

from metis.engine.codegraph import CodeGraph
from metis.engine.codegraph.semantics import normalize_sink_type
from metis.engine.nodes.reachability.options import DEFAULT_REACHABILITY_MAX_PATH_LENGTH

from .domain import VulnerabilityFinding
from .finding_paths import FindingPathAnnotator
from .graph_utils import _normalize_file_ref


def findings_for_files(
    findings: list[VulnerabilityFinding], selected_files: set[str], graph: CodeGraph
) -> list[VulnerabilityFinding]:
    normalized = {_normalize_file_ref(path) for path in selected_files}

    def participates(finding: VulnerabilityFinding) -> bool:
        files = (finding.primary_file, finding.source_file, finding.sink_file)
        if any(_normalize_file_ref(path) in normalized for path in files):
            return True
        functions = (
            finding.primary_function,
            finding.source_function,
            finding.sink_function,
        )
        for name in chain(finding.path or (), functions):
            node = graph.get_node(name)
            if node and _normalize_file_ref(node.file_path) in normalized:
                return True
            # A qualified ID can identify a file even outside the focused graph.
            if any(
                name[: m.start()] in selected_files
                for m in re.finditer(r"(?=::)", name or "")
            ):
                return True
        return False

    return [finding for finding in findings if participates(finding)]


def prepare_findings(
    findings: list[VulnerabilityFinding],
    graph: CodeGraph,
    *,
    max_path_length: int = DEFAULT_REACHABILITY_MAX_PATH_LENGTH,
    target_file: str | None = None,
) -> list[VulnerabilityFinding]:
    annotator = FindingPathAnnotator(graph, max_path_length=max_path_length)
    prepared = []
    for finding in findings:
        annotated = annotator.annotate_one(finding, target_file or finding.primary_file)
        annotated.vulnerability_type = normalize_sink_type(annotated.vulnerability_type)
        prepared.append(annotated)
    return prepared
