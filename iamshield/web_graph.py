"""Server-side SVG rendering of the IAM privilege graph.

No client-side graph library and no CDN: the layout is computed here and emitted
as plain SVG, so the dashboard renders on an air-gapped network and can be
exported to a report as-is.
"""

from __future__ import annotations

import html
from dataclasses import dataclass

import networkx as nx

LANES = {"identity": 150, "role": 500, "resource": 850}
WIDTH = 1000
ROW = 66
TOP = 54


@dataclass
class GraphView:
    svg: str
    width: int
    height: int
    node_count: int
    edge_count: int


def _lane(node_type: str, kind: str) -> int:
    if node_type == "resource":
        return LANES["resource"]
    if kind == "role":
        return LANES["role"]
    return LANES["identity"]


def _is_admin(snapshot, arn: str) -> bool:
    principal = snapshot.principals.get(arn)
    return bool(principal and principal.is_admin)


def _is_crown(snapshot, arn: str) -> bool:
    resource = snapshot.resources.get(arn)
    return bool(resource and resource.crown_jewel)


def _short(arn: str) -> str:
    return arn.split("/")[-1].split(":")[-1]


def render_graph(
    snapshot,
    escalation_alert_paths: list[dict],
    risk_by_arn: dict[str, float],
    focus_arn: str | None = None,
) -> GraphView:
    graph = nx.DiGraph()
    for principal in snapshot.principals.values():
        graph.add_node(
            principal.arn,
            label=principal.name,
            node_type="principal",
            kind=principal.kind,
            account=principal.account_name,
            admin=principal.is_admin,
        )
    for resource in snapshot.resources.values():
        if resource.sensitivity >= 4 or resource.crown_jewel:
            graph.add_node(
                resource.arn,
                label=resource.name,
                node_type="resource",
                kind=resource.resource_type,
                account=resource.account_name,
                crown=resource.crown_jewel,
                sensitivity=resource.sensitivity,
            )

    from .analysis.graph import build_iam_graph

    full = build_iam_graph(snapshot)
    for source, target, attrs in full.edges(data=True):
        if source not in graph.nodes or target not in graph.nodes:
            continue
        kind = attrs.get("kind")
        if kind == "access":
            if risk_by_arn.get(source, 0.0) < 40 and not _is_crown(snapshot, target):
                continue
        graph.add_edge(source, target, **attrs)

    if focus_arn and focus_arn in graph.nodes:
        neighbours = nx.single_source_shortest_path_length(graph.to_undirected(), focus_arn, cutoff=1)
        keep = set(neighbours) | {focus_arn}
        graph = graph.subgraph(keep).copy()

    if graph.number_of_nodes() == 0:
        return GraphView("<svg></svg>", WIDTH, 200, 0, 0)

    lanes: dict[int, list[str]] = {}
    for node, attrs in graph.nodes(data=True):
        x = _lane(attrs.get("node_type"), attrs.get("kind"))
        lanes.setdefault(x, []).append(node)
    max_lane = max(len(nodes) for nodes in lanes.values())
    height = TOP * 2 + max_lane * ROW

    positions: dict[str, tuple[float, float]] = {}
    for x, nodes in lanes.items():
        nodes.sort()
        lane_height = len(nodes) * ROW
        offset = (height - lane_height) / 2
        for index, node in enumerate(nodes):
            positions[node] = (x, offset + index * ROW + ROW / 2)

    highlighted_nodes = set()
    highlighted_edges = set()
    for path in escalation_alert_paths:
        for step in path.get("steps", []):
            source, target = step.get("source"), step.get("target")
            if source in graph.nodes and target in graph.nodes:
                highlighted_nodes.update([source, target])
                highlighted_edges.add((source, target))

    node_svg = []
    for node, attrs in sorted(graph.nodes(data=True), key=lambda n: positions[n[0]][1]):
        x, y = positions[node]
        label = html.escape(str(attrs.get("label", _short(node))))
        account = html.escape(str(attrs.get("account", "")))
        risk = risk_by_arn.get(node, 0.0)
        # Text in the right-hand resource lane is right-aligned so it stays inside
        # the viewBox instead of running off the edge of the graph.
        right_lane = attrs.get("node_type") == "resource"
        tx = x - 22 if right_lane else x + 22
        anchor = "end" if right_lane else "start"
        if attrs.get("node_type") == "resource":
            crown = attrs.get("crown")
            fill = "#241b0d" if crown else "#14171d"
            stroke = "#e8c15a" if crown else "#3a414c"
            if node in highlighted_nodes:
                stroke = "#ff5a3c"
            shape = (
                f'<polygon points="{x},{y-17} {x+17},{y} {x},{y+17} {x-17},{y}" '
                f'fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>'
            )
            caption = "crown jewel" if crown else str(attrs.get("kind", ""))
        else:
            admin = attrs.get("admin")
            fill = "#241318" if admin else "#141a22"
            if risk >= 70:
                fill = "#2e1218"
            stroke = "#ff5a3c" if node in highlighted_nodes else ("#ff4d5e" if admin else "#33465a")
            shape = f'<circle cx="{x}" cy="{y}" r="13" fill="{fill}" stroke="{stroke}" stroke-width="1.8"/>'
            caption = "admin" if admin else str(attrs.get("kind", ""))
        node_svg.append(
            f'<g class="node" role="img" aria-label="{label} — {account} ({caption})">'
            f"{shape}"
            f'<text x="{tx}" y="{y + 4}" class="label" text-anchor="{anchor}">{label}</text>'
            f'<text x="{tx}" y="{y + 19}" class="sublabel" text-anchor="{anchor}">{account} · {caption}</text>'
            f"</g>"
        )

    edge_svg = []
    for source, target, attrs in graph.edges(data=True):
        x1, y1 = positions[source]
        x2, y2 = positions[target]
        kind = attrs.get("kind")
        colour = {
            "modify": "#ff5a3c",
            "update_trust": "#ff7a3d",
            "passrole": "#ff7a3d",
            "assume": "#e8c15a",
            "access": "#46515f",
        }.get(kind, "#46515f")
        dash = ' stroke-dasharray="4 4"' if kind == "access" else ""
        width = 2.4 if kind != "access" else 1.1
        mid_x = (x1 + x2) / 2
        path = (
            f"M {x1 + 14} {y1} C {mid_x} {y1}, {mid_x} {y2}, {x2 - 18} {y2}"
            if x2 > x1
            else f"M {x1 + 14} {y1} C {mid_x + 120} {y1}, {mid_x - 120} {y2}, {x2 + 20} {y2}"
        )
        label = html.escape(str(attrs.get("action") or kind or ""))
        edge_svg.append(
            f'<g class="edge" role="img" aria-label="{label}">'
            f'<path d="{path}" fill="none" stroke="{colour}" stroke-width="{width}"{dash}/></g>'
        )

    svg = (
        f'<svg viewBox="0 0 {WIDTH} {int(height)}" width="100%" '
        f'role="img" aria-label="IAM privilege graph" xmlns="http://www.w3.org/2000/svg" '
        f'class="iam-graph">{ "".join(edge_svg) }{ "".join(node_svg) }</svg>'
    )
    return GraphView(
        svg=svg,
        width=WIDTH,
        height=int(height),
        node_count=graph.number_of_nodes(),
        edge_count=graph.number_of_edges(),
    )
