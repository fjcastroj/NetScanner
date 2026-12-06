# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""End hosts, port roles and locations, computed when reading (add-host-location D5-D7).

Nothing is stored for a host and no SNMP query is sent. It sits outside
``netscanner.store`` because it uses the neighbour view, as the topology does.
"""

from netscanner.hosts.inventory import (
    HOST_IP_MAC_TYPES,
    Attempt,
    HistoryEntry,
    Host,
    HostAddress,
    HostVlan,
    Source,
    hosts,
    port_roles,
    read_hosts,
    read_port_roles,
)
from netscanner.hosts.location import Candidate, Location, Sighting, locate
from netscanner.hosts.roles import (
    MacFact,
    Member,
    NeighbourFact,
    Port,
    PortRole,
    ReportFact,
    Signal,
    Signals,
    network_capabilities,
    port_role,
)

__all__ = [
    "HOST_IP_MAC_TYPES",
    "Attempt",
    "Candidate",
    "HistoryEntry",
    "Host",
    "HostAddress",
    "HostVlan",
    "Location",
    "MacFact",
    "Member",
    "NeighbourFact",
    "Port",
    "PortRole",
    "ReportFact",
    "Sighting",
    "Signal",
    "Signals",
    "Source",
    "hosts",
    "locate",
    "network_capabilities",
    "port_role",
    "port_roles",
    "read_hosts",
    "read_port_roles",
]
