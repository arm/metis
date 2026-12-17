# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0


from collections import deque
from dataclasses import replace
from functools import cached_property
from functools import partial
from itertools import chain

from metis.engine.codegraph import CodeGraph
from metis.engine.codegraph import FunctionNode
from metis.engine.codegraph.queries import _build_reverse_edges
from metis.engine.nodes.reachability.options import DEFAULT_REACHABILITY_MAX_PATH_LENGTH

from .domain import VulnerabilityFinding
from .graph_utils import _node_sort_key
from .graph_utils import _normalize_file_ref


class FindingPathAnnotator:
    def __init__(
        self,
        graph: CodeGraph,
        *,
        max_path_length: int = DEFAULT_REACHABILITY_MAX_PATH_LENGTH,
    ):
        self._graph = graph
        self._max_path_length = max(1, int(max_path_length or 1))
        self._node_sort_key = partial(_node_sort_key, graph)

    @cached_property
    def _reverse_edges(self) -> dict[str, list[str]]:
        return _build_reverse_edges(self._graph, self._node_sort_key)

    def annotate_one(
        self, finding: VulnerabilityFinding, target_file: str
    ) -> VulnerabilityFinding:
        if not target_file or len(finding.path) >= self._max_path_length:
            return finding
        target = self._finding_node(finding, _normalize_file_ref(target_file))
        if not target:
            return finding

        path = self._best_source_path_to(target)
        if len(path) <= len(finding.path):
            return finding

        source = self._graph.nodes[path[0]]
        return replace(
            finding,
            source_function=source.unique_name,
            source_file=source.file_path,
            source_line=source.line_number,
            sink_function=target.unique_name,
            sink_file=target.file_path,
            sink_line=target.line_number,
            path=path,
        )

    def _finding_node(
        self, finding: VulnerabilityFinding, target_file: str
    ) -> FunctionNode | None:
        if (
            finding.primary_file
            and _normalize_file_ref(finding.primary_file) != target_file
        ):
            return None

        functions = (
            finding.primary_function,
            finding.sink_function,
            finding.source_function,
        )
        for name in chain(functions, reversed(finding.path)):
            if not name:
                continue
            node = self._graph.get_node(name)
            if node is None:
                short_name = name.rsplit("::", 1)[-1]
                matches = (
                    candidate
                    for unique in self._graph.name_index.get(short_name, ())
                    if (candidate := self._graph.get_node(unique)) is not None
                    and _normalize_file_ref(candidate.file_path) == target_file
                )
                node = min(matches, key=self._node_sort_key, default=None)
            if node and _normalize_file_ref(node.file_path) == target_file:
                return node
        return None

    def _best_source_path_to(self, target: FunctionNode) -> list[str]:
        target_name = target.unique_name
        if target.is_source:
            return [target_name]

        queue = deque([(target_name, 1)])
        parents: dict[str, str | None] = {target_name: None}
        while queue:
            current_name, depth = queue.popleft()
            if depth >= self._max_path_length:
                break
            for caller_name in self._reverse_edges.get(current_name, ()):
                if caller_name in parents:
                    continue
                caller = self._graph.get_node(caller_name)
                if not caller:
                    continue
                parents[caller_name] = current_name
                if caller.is_source:
                    path = [caller_name]
                    parent = parents[caller_name]
                    while parent is not None:
                        path.append(parent)
                        parent = parents[parent]
                    return path
                queue.append((caller_name, depth + 1))
        return []
