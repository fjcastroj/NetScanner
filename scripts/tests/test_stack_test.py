# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Tests for scripts/stack_test.py: `docker compose port` output and neighbour checks."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import stack_test  # noqa: E402


@pytest.mark.parametrize(
    "output",
    ["", "\n", ":0", ":0\n", "0.0.0.0:0", "0.0.0.0:0\n", "[::]:0", "0.0.0.0:0\n[::]:0\n"],
)
def test_unpublished_port_forms(output: str) -> None:
    assert stack_test.port_unpublished(output)


@pytest.mark.parametrize(
    "output",
    ["0.0.0.0:5432", "0.0.0.0:5432\n", "[::]:8000", "0.0.0.0:0\n[::]:5432\n", "127.0.0.1:50"],
)
def test_published_port_fails(output: str) -> None:
    assert not stack_test.port_unpublished(output)


def test_linked_neighbours_reads_names_and_device_ids() -> None:
    def item(name: str, status: str, ids: list[int]) -> dict:
        return {
            "groups": {"entry": {"fields": {"remote_sys_name": {"value": name}}}},
            "match": {"status": status, "devices": [{"id": i} for i in ids]},
        }

    body = {
        "items": [
            item("lab-sw-02", "linked", [3]),
            item("lab-ap-01", "none", []),
            item("lab-sw-09", "conflict", [1, 3]),
            item("lab-dev-01", "linked", [1]),
        ]
    }
    assert stack_test.linked_neighbours(body) == {"lab-sw-02": [3], "lab-dev-01": [1]}
    assert stack_test.linked_neighbours({}) == {}


def test_neighbour_chassis_reads_value_and_subtype_name() -> None:
    body = {
        "items": [
            {
                "groups": {
                    "entry": {
                        "fields": {
                            "remote_sys_name": {"value": "lab-ph-01"},
                            "remote_chassis_id": {"value": "10.99.0.9"},
                        }
                    }
                },
                "chassis_subtype_name": "networkAddress",
            }
        ]
    }
    assert stack_test.neighbour_chassis(body, "lab-ph-01") == ("10.99.0.9", "networkAddress")
    assert stack_test.neighbour_chassis(body, "lab-cam-01") is None


def test_topology_summary() -> None:
    body = {
        "nodes": [
            {"id": "device:2", "kind": "managed", "device_id": 2, "isolated": False},
            {"id": "device:4", "kind": "managed", "device_id": 4, "isolated": False},
            {"id": "device:5", "kind": "managed", "device_id": 5, "isolated": True},
            {"id": "lldp:4:x", "kind": "unmanaged", "device_id": None, "isolated": False},
        ],
        "links": [
            {"class": "confirmed", "ends": [{"node": "device:4"}, {"node": "device:2"}]},
            {"class": "one_sided", "ends": [{"node": "device:2"}, {"node": "lldp:4:x"}]},
        ],
        "groups": [{"device_id": 4, "kind": "telephone", "members": ["a", "b", "c", "d"]}],
    }
    assert stack_test.topology_summary(body) == {
        "managed": [2, 4, 5],
        "confirmed": [[2, 4]],
        "groups": [(4, "telephone", 4)],
        "isolated": [5],
    }
    assert stack_test.topology_summary({}) == {
        "managed": [], "confirmed": [], "groups": [], "isolated": []
    }  # fmt: skip


def test_traffic_summary() -> None:
    estimate = {"bytes": 100, "origin": "inferred", "method": "sflow-sample-scaling", "samples": 42}
    usage = {
        "devices": [
            {
                "device_id": 2,
                "interfaces": [
                    {"if_index": 525, "in": {}, "intervals": []},
                    {
                        "if_index": 524,
                        "in": estimate,
                        "intervals": [
                            {"counter": None},
                            {"counter": {"in": {"origin": "observed"}}},
                        ],
                    },
                ],
            }
        ]
    }
    top = {"items": [{"key": "192.0.2.10"}, {"key": "192.0.2.11"}]}
    status = {
        "accepted": [
            {"device_id": 2, "agent_address": "10.99.0.2", "datagrams": 10},
            {"device_id": 2, "agent_address": "10.99.0.2", "datagrams": 9},
            {"device_id": 3, "agent_address": "10.99.0.3", "datagrams": 4},
        ]
    }
    assert stack_test.traffic_summary(usage, top, status, 2) == {
        "intervals": 2,
        "in_bytes": 100,
        "origin": "inferred",
        "method": "sflow-sample-scaling",
        "samples": 42,
        "counter_origin": "observed",
        "top_sender": "192.0.2.10",
        "accepted": 19,
        "agents": ["10.99.0.2"],
    }
    empty = stack_test.traffic_summary({}, {}, {}, 2)
    assert (empty["intervals"], empty["accepted"], empty["top_sender"]) == (0, 0, None)


def test_traffic_range_has_both_bounds_with_a_time_zone() -> None:
    from urllib.parse import parse_qs

    query = parse_qs(stack_test.traffic_range())
    assert all(value[0].endswith("+00:00") for value in (query["from"], query["to"]))


def test_netflow_summary() -> None:
    usage = {
        "devices": [
            {"device_id": 4, "source": "sflow", "interfaces": []},
            {
                "device_id": 4,
                "source": "netflow",
                "attribution": {"methods": ["netflow-source-address", "netflow-port-assignment"]},
                "interfaces": [
                    {
                        "if_index": 509,
                        "intervals": [
                            {"in": {"parts": [{"basis": "counted", "origin": "observed"}]}},
                            {"in": {"parts": [{"basis": "apportioned", "origin": "inferred"}]}},
                        ],
                    }
                ],
            },
        ]
    }
    status = {
        "accepted": [
            {"device_id": 4, "source": "netflow", "listen_port": 40000, "lost_flows": 30,
             "attribution": {"method": "netflow-port-assignment"}},
            {"device_id": 4, "source": "netflow", "listen_port": 40001, "lost_flows": 0,
             "attribution": {"method": "netflow-source-address"}},
            {"device_id": 2, "source": "sflow", "lost_flows": 0},
        ],
        "assignments": [{"port": 40000, "state": "resolved", "device_id": 4}],
    }  # fmt: skip
    assert stack_test.netflow_summary(usage, status, 4, 40000) == {
        "intervals": 2,
        "counted_observed": True,
        "attribution": ["netflow-port-assignment", "netflow-source-address"],
        "methods_by_port": [(40000, "netflow-port-assignment"), (40001, "netflow-source-address")],
        "lost_flows": 30,
        "assignment": ("resolved", 4),
    }
    empty = stack_test.netflow_summary({}, {}, 4, 40000)
    assert empty["intervals"] == 0 and empty["assignment"] == (None, None)
