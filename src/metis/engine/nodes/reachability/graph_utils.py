# SPDX-FileCopyrightText: Copyright 2026 Arm Limited and/or its affiliates <open-source-office@arm.com>
# SPDX-License-Identifier: Apache-2.0

from collections import deque
from dataclasses import replace

from metis.engine.codegraph import CodeGraph
from metis.engine.codegraph.queries import _build_reverse_edges


def _normalize_file_ref(value):
    return str(value or "").replace("\\", "/")


def _node_sort_key(graph, node_or_name):
    node = (
        graph.get_node(node_or_name) if isinstance(node_or_name, str) else node_or_name
    )
    if not node:
        return ("", 0, str(node_or_name or ""))
    return (
        _normalize_file_ref(node.file_path),
        int(node.line_number or 0),
        node.name,
        node.unique_name,
    )


def focused_graph(graph: CodeGraph, targets: set[str]) -> CodeGraph:
    if not targets:
        return CodeGraph()
    if len(targets) == graph.node_count():
        return _copy_graph_nodes(graph, targets)

    # Traverse callers and callees separately so we never follow a sibling branch.
    callers = _build_reverse_edges(graph, None)
    selected: set[str] = set()
    for reverse in (True, False):
        reached = targets.copy()
        queue = deque(targets)
        while queue:
            name = queue.popleft()
            neighbors = (
                callers.get(name, ()) if reverse else graph.nodes[name].resolved_calls
            )
            for neighbor in neighbors:
                if neighbor in graph.nodes and neighbor not in reached:
                    reached.add(neighbor)
                    queue.append(neighbor)
        selected.update(reached)
    return _copy_graph_nodes(graph, selected)


def _copy_graph_nodes(graph, node_names):
    focus = CodeGraph()
    selected = graph.nodes.keys() & node_names

    def selected_references(references):
        return [
            ref
            if all(t in selected for t in ref.target_ids)
            else ref.with_targets(tuple(t for t in ref.target_ids if t in selected))
            for ref in references
        ]

    for unique_name in sorted(selected):
        node = graph.nodes[unique_name]
        call_sites = [
            call
            if all(target in selected for target in call.target_ids)
            else replace(
                call,
                target_ids=tuple(
                    target for target in call.target_ids if target in selected
                ),
                targets_complete=False,
            )
            for call in node.call_sites
        ]
        focus.add_node(
            replace(
                node,
                calls=list(node.calls or []),
                resolved_calls=[
                    target for target in node.resolved_calls if target in selected
                ],
                call_sites=call_sites,
                references=selected_references(node.references),
                lock_events=list(node.lock_events),
                tags=dict(node.tags),
                assignments=list(node.assignments),
                loops=list(node.loops),
                returns=list(node.returns),
            )
        )
    needed_files = {node.file_path for node in focus.nodes.values()}
    for global_construct in graph.get_globals():
        if global_construct.file_path in needed_files:
            focus.add_global(
                replace(
                    global_construct,
                    referenced_functions=list(
                        global_construct.referenced_functions or []
                    ),
                    references=selected_references(global_construct.references),
                )
            )
    return focus
