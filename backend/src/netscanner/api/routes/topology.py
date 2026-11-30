# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Topology of the network (RF-19, RF-21; add-topology-view D6).

Read-only and computed when requested from stored data, with no SNMP query.
Nodes and links carry summaries and identifiers; the full evidence of an
entry comes from ``GET /api/devices/{id}/neighbors``. Above
``NETSCANNER_TOPOLOGY_MAX_ELEMENTS`` nodes plus links the route refuses with
``topology_limit`` instead of returning a partial map.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from fastapi import APIRouter
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse

from netscanner.api.common import Svc
from netscanner.topology import Link, Node, Topology, read_topology

router = APIRouter(prefix="/topology")


@router.get("", response_model=None)
async def get_topology(svc: Svc) -> dict[str, Any] | JSONResponse:
    topology = await read_topology(svc.store)
    ceiling = svc.settings.topology_max_elements
    count = topology.element_count
    if count > ceiling:
        return JSONResponse(
            {
                "detail": [{"field": "topology", "reason": "topology_limit"}],
                "count": count,
                "max_elements": ceiling,
            },
            status_code=422,
        )
    return jsonable_encoder(topology_body(topology, svc, ceiling))


def topology_body(topology: Topology, svc: Svc, ceiling: int) -> dict[str, Any]:
    return {
        "generated_at": svc.store.clock(),
        "stale_after_seconds": int(svc.store.stale_after.total_seconds()),
        "counts": {
            "nodes": len(topology.nodes),
            "links": len(topology.links),
            "groups": len(topology.groups),
        },
        "max_elements": ceiling,
        "nodes": [_node(n) for n in topology.nodes],
        "links": [_link(link) for link in topology.links],
        "groups": [asdict(g) for g in topology.groups],
    }


def _node(node: Node) -> dict[str, Any]:
    body = asdict(node)
    body["entry_ids"] = [e["id"] for e in body.pop("entries")]
    return body


def _link(link: Link) -> dict[str, Any]:
    body = asdict(link)
    body["class"] = body.pop("link_class")
    return body
