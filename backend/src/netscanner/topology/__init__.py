# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Topology of the network, computed when reading (topology-view spec).

Built from the neighbour view of every device; it sits outside
``netscanner.store`` for the same reason as ``netscanner.neighbors``
(add-topology-view D1).
"""

from netscanner.topology.build import (
    GROUP_MIN_MEMBERS,
    End,
    EntryRef,
    Group,
    Link,
    Node,
    Topology,
    build,
    read_topology,
)

__all__ = [
    "GROUP_MIN_MEMBERS",
    "End",
    "EntryRef",
    "Group",
    "Link",
    "Node",
    "Topology",
    "build",
    "read_topology",
]
