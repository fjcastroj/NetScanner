# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""GET /api/topology and NETSCANNER_TOPOLOGY_MAX_ELEMENTS (add-topology-view D6, tasks 4.1-4.2).

The lab run through the API is in ``test_api_routes.py``; these use store
fixtures, which are faster and let the ceiling be reached.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings, format_validation_error
from netscanner.store.service import Store

from .auth_helpers import api_client, create_admin, login
from .conftest import Canaries, make_settings
from .store_lab import Lab
from .test_topology import CA, A, _pair, lldp, neighbour, switch, towards

# --- 4.1 the setting -------------------------------------------------------------------


def test_topology_ceiling_default(canaries: Canaries) -> None:
    assert make_settings(canaries).topology_max_elements == 5000


@pytest.mark.parametrize("value", [100, 50000])
def test_topology_ceiling_bounds_accepted(canaries: Canaries, value: int) -> None:
    assert make_settings(canaries, topology_max_elements=value).topology_max_elements == value


@pytest.mark.parametrize("value", [99, 50001])
def test_topology_ceiling_out_of_range_names_the_variable(canaries: Canaries, value: int) -> None:
    with pytest.raises(ValidationError) as exc:
        make_settings(canaries, topology_max_elements=value)
    [line] = format_validation_error(exc.value)
    assert line.startswith("configuration error: NETSCANNER_TOPOLOGY_MAX_ELEMENTS:")
    assert str(value) not in line


# --- 4.2 the route ---------------------------------------------------------------------


@pytest.fixture
def lab(store: Store, engine: AsyncEngine) -> Lab:
    return Lab(store, engine)


@pytest.fixture
async def client(engine: AsyncEngine, store_settings: Settings) -> AsyncIterator[TestClient]:
    await create_admin(engine)
    with api_client(store_settings) as test_client:
        login(test_client)
        yield test_client


@pytest.mark.db
async def test_topology_route(lab: Lab, client: TestClient) -> None:
    a, b = await _pair(lab)
    response = client.get("/api/topology")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["counts"] == {"nodes": 2, "links": 1, "groups": 0}
    assert body["max_elements"] == 5000 and body["stale_after_seconds"] == 7 * 86400
    nodes = {n["id"]: n for n in body["nodes"]}
    assert set(nodes) == {f"device:{a}", f"device:{b}"}
    sw_a = nodes[f"device:{a}"]
    assert (sw_a["kind"], sw_a["name"], sw_a["isolated"]) == ("managed", "sw-a", False)
    assert sw_a["management_address"] == A
    assert sw_a["neighbor_tables"] == {"lldp": "ok", "lldp_man_addr": "ok", "cdp": None}
    assert sw_a["entry_ids"] == []
    (link,) = body["links"]
    assert (link["class"], link["origin"], link["methods"]) == (
        "confirmed",
        "observed",
        ["topology-mutual-adjacency"],
    )
    assert [e["if_name"] for e in link["ends"]] == ["sw-a-p1", "sw-b-p1"]
    assert {e["device_id"] for e in link["entries"]} == {a, b}
    assert all(i["origin"] == "inferred" and i["methods"] for i in link["identity"])


@pytest.mark.db
async def test_topology_above_the_ceiling(
    lab: Lab, engine: AsyncEngine, store_settings: Settings
) -> None:
    await lab.run()
    device = await switch(lab, A, "sw-a", CA, ports=1)
    # 60 unmanaged neighbours: 61 nodes and 60 links, above a ceiling of 100.
    entries = [
        neighbour(1, i, **towards(f"02:00:00:aa:6{i // 16:x}:{i % 16:02x}", "eth0", f"x-{i}"))
        for i in range(1, 61)
    ]
    await lldp(lab, device, A, "sw-a", entries)
    await create_admin(engine)
    with api_client(store_settings.model_copy(update={"topology_max_elements": 100})) as client:
        login(client)
        response = client.get("/api/topology")
    assert response.status_code == 422
    assert response.json() == {
        "detail": [{"field": "topology", "reason": "topology_limit"}],
        "count": 121,
        "max_elements": 100,
    }


@pytest.mark.db
async def test_isolated_device_through_the_api(lab: Lab, client: TestClient) -> None:
    await lab.run()
    device = await lab.device(A, name="fw-alone")
    (only,) = client.get("/api/topology").json()["nodes"]
    assert (only["device_id"], only["isolated"], only["kind"]) == (device, True, "managed")


@pytest.mark.db
def test_topology_route_needs_a_session(store_settings: Settings) -> None:
    with api_client(store_settings) as anonymous:
        response = anonymous.get("/api/topology")
    assert response.status_code == 401
    assert response.json() == {"detail": "authentication required"}
