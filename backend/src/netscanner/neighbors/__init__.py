# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Neighbours of a device, read from stored data (device-neighbors spec).

Built when reading, never stored, and without any SNMP query
(add-device-neighbors D2). It sits outside ``netscanner.store`` because it
uses the protocol decodings of ``netscanner.discovery`` (LLDP in ``mapping``,
CDP in its own module, RNF-08), and the store depends on neither.
"""

from netscanner.neighbors.view import (
    NEIGHBOR_TABLES,
    AddressCandidacy,
    Candidacy,
    Capabilities,
    DeviceNeighbors,
    DeviceRef,
    LocalPort,
    Match,
    MatchedDevice,
    MethodSupport,
    NeighborView,
    TableState,
    device_neighbors,
    latest_queries,
    read_all_neighbors,
    read_device_neighbors,
)

__all__ = [
    "NEIGHBOR_TABLES",
    "AddressCandidacy",
    "Candidacy",
    "Capabilities",
    "DeviceNeighbors",
    "DeviceRef",
    "LocalPort",
    "Match",
    "MatchedDevice",
    "MethodSupport",
    "NeighborView",
    "TableState",
    "device_neighbors",
    "latest_queries",
    "read_all_neighbors",
    "read_device_neighbors",
]
