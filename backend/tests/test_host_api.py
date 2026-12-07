# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""End-host routes (add-host-location D10, D11; inventory-api delta; tasks 8.1, 8.2).

Host addresses come from the lab run or from the scripted agents, never from
this file; the only literal addresses are locally administered or
documentation ones that no stored entry holds.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Callable, Iterator
from ipaddress import ip_address
from typing import Any

import asyncpg
import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy import exc as sa_exc
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.api import app as api_app
from netscanner.api.routes import hosts as host_routes
from netscanner.core.config import Settings
from netscanner.core.db import create_engine
from netscanner.core.logging_setup import SQLALCHEMY_LOGGERS, configure_logging
from netscanner.hosts import Host, hosts
from netscanner.hosts.query import parse_query
from netscanner.store.service import Store

from .auth_helpers import ADMIN, ADMIN_PASSWORD, HEADERS, api_client, create_admin, login
from .conftest import Canaries
from .discovery_run import Network, discover
from .snmp_agent import Behaviour
from .store_lab import Lab as StoreLab
from .test_discovery_lab import SILENT, SRX, SW1, SW2, Lab, lab  # noqa: F401
from .test_fdb_discovery import (  # noqa: F401
    QBRIDGE,
    entry_oid,
    qbridge_fdb,
    run_on,
    secret_key,
    silent,
    switch,
)
from .test_host_inventory import device_id

SEARCH, DETAIL = "/api/hosts/search", "/api/hosts/detail"
UNKNOWN_MAC = "02:00:00:00:99:99"  # locally administered, in no stored entry
FORWARDING = (
    "BRIDGE-MIB::dot1dBasePortTable",
    "IF-MIB::ifStackTable",
    "Q-BRIDGE-MIB::dot1qTpFdbTable",
    "BRIDGE-MIB::dot1dTpFdbTable",
    "Q-BRIDGE-MIB::dot1qVlanCurrentTable",
)


@pytest.fixture
async def client(engine: AsyncEngine, store_settings: Settings) -> AsyncIterator[TestClient]:
    await create_admin(engine)
    with api_client(store_settings) as test_client:
        login(test_client)
        yield test_client


@pytest.fixture
def anonymous(store_settings: Settings) -> Iterator[TestClient]:
    with api_client(store_settings) as test_client:
        yield test_client


def search(client: TestClient, **body: Any) -> Any:
    response = client.post(SEARCH, json=body)
    assert response.status_code == 200, response.text
    return response.json()


def detail(client: TestClient, mac: str) -> Any:
    response = client.post(DETAIL, json={"mac": mac})
    assert response.status_code == 200, response.text
    return response.json()


def mac_forms(mac: str) -> list[str]:
    """The colon, hyphen, dotted and bare forms, in both cases."""
    digits = mac.replace(":", "")
    forms = [mac, mac.replace(":", "-"), ".".join(digits[i : i + 4] for i in (0, 4, 8)), digits]
    return forms + [f.upper() for f in forms]


async def lab_hosts(lab: Lab) -> list[Host]:  # noqa: F811
    return await hosts(Store(lab.engine))


def one(found: list[Host], ports: list[tuple[str, str]], reason: str | None = None) -> Host:
    matches = [
        h
        for h in found
        if [(c.device_name, c.port_name) for c in h.location.candidates] == ports
        and (reason is None or h.location.reason == reason)
    ]
    return matches[0]


# --- 8.1 search and detail (inventory-api delta) ----------------------------------------------


@pytest.mark.db
@pytest.mark.lab
async def test_search_by_ip_and_by_every_mac_form(lab: Lab, client: TestClient) -> None:  # noqa: F811
    await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    host = one(await lab_hosts(lab), [("lab-sw-01", "ge-0/0/1")])
    [address] = [a for a in host.addresses if a.source.present]

    body = search(client, query=address.address)
    assert body["total"] == 1
    [item] = body["items"]
    assert item["mac"] == host.mac
    assert (item["location"]["kind"], item["location"]["origin"]) == ("direct", "inferred")
    assert item["location"]["method"] == "host-location-access-port"
    [found] = [a for a in item["addresses"] if a["address"] == address.address]
    assert (found["origin"], found["current"], found["stale"]) == ("observed", True, False)
    assert found["source"]["mib_object"] == "IP-MIB::ipNetToPhysicalTable"
    assert item["vlans"] and all(v["origin"] == "observed" for v in item["vlans"])
    assert item["stale"] is False and item["first_seen_at"] and item["last_seen_at"]
    assert [(c["device_name"], c["port_name"]) for c in item["location"]["candidates"]] == [
        ("lab-sw-01", "ge-0/0/1")
    ]

    for form in mac_forms(host.mac):
        assert [i["mac"] for i in search(client, query=form)["items"]] == [host.mac], form
    # Exact match only: a valid address that no host holds finds nothing.
    assert search(client, query=UNKNOWN_MAC) == {"total": 0, "limit": 100, "offset": 0,
                                                 "items": []}  # fmt: skip
    held = {a.address for h in await lab_hosts(lab) for a in h.addresses}
    free = next(ip for ip in ("203.0.113.254", "2001:db8::fe") if ip not in held)
    assert search(client, query=free)["total"] == 0


@pytest.mark.db
@pytest.mark.lab
async def test_detail_of_a_probable_host(lab: Lab, client: TestClient) -> None:  # noqa: F811
    await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    [two] = [h for h in await lab_hosts(lab) if h.location.reason == "multiple_access_ports"]
    body = detail(client, two.mac.upper().replace(":", "-"))
    location = body["location"]
    assert (location["kind"], location["origin"], location["method"], location["reason"]) == (
        "probable",
        "inferred",
        "host-location-candidates",
        "multiple_access_ports",
    )
    inputs = location["evidence"]["inputs"]
    ports = {(i["snapshot"]["port"], i["snapshot"]["vlan_id"]) for i in inputs}
    assert ports == {("ge-0/0/0", 20), ("ge-0/0/21", 10)}
    assert all(i["table"] == "fdb_entries" and i["snapshot"]["last_seen_at"] for i in inputs)
    entries = {s["entry_id"] for s in body["sightings"]}
    assert {i["id"] for i in inputs} == entries
    for s in body["sightings"]:
        assert s["confirmed"] and s["confirmed_run_id"] and s["origin"] == "observed"
        assert s["role"]["role"] == "access" and s["role"]["origin"] == "inferred"
        assert s["role"]["method"] == "host-port-role" and s["role"]["signals"] == []
    assert body["unconfirmed_sightings"] == []
    assert body["history"] and all(h["table"] in ("fdb_entries", "ip_mac_entries")
                                   for h in body["history"])  # fmt: skip
    for entry in body["ip_mac"]:
        assert entry["origin"] == "observed" and entry["source"]["query_id"]


@pytest.mark.db
@pytest.mark.lab
async def test_detail_with_an_unconfirmed_device(lab: Lab, client: TestClient) -> None:  # noqa: F811
    await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    network = Network({a: p for a, p in lab.network.ports.items() if a != SW2},
                      default=lab.silent.port)  # fmt: skip
    await discover(
        lab.engine,
        lab.secret_key,
        network,
        credential={"version": "2c", "community": "netscanner-lab"},
        seeds=[SRX, SW1, SW2, SILENT],
        max_depth=1,
    )
    sw2 = await device_id(lab.engine, "lab-sw-02")
    [behind, *_] = [h for h in await lab_hosts(lab) if h.location.unconfirmed_candidates]
    body = detail(client, behind.mac)
    [unconfirmed] = body["unconfirmed_sightings"]
    assert (unconfirmed["device_id"], unconfirmed["attempt_status"]) == (sw2, "no_response")
    assert unconfirmed["confirmed"] is False
    assert "unconfirmed_devices" in body["location"]["flags"]
    assert body["location"]["unconfirmed_devices"] == [sw2]
    [apart] = body["location"]["unconfirmed_candidates"]
    assert (apart["device_id"], apart["reason"]) == (sw2, "no_response")


@pytest.mark.db
@pytest.mark.lab
async def test_unknown_and_managed_mac_addresses(lab: Lab, client: TestClient) -> None:  # noqa: F811
    run = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    assert client.post(DETAIL, json={"mac": UNKNOWN_MAC}).status_code == 404
    # A managed device's MAC address is not a host.
    sw1 = (await run.by_address())[SW1]["device_id"]
    async with lab.engine.connect() as conn:
        from sqlalchemy import text

        managed = await conn.scalar(
            text(
                "SELECT phys_address::text FROM interfaces"
                " WHERE device_id = :d AND phys_address IS NOT NULL LIMIT 1"
            ),
            {"d": sw1},
        )
    assert managed
    assert client.post(DETAIL, json={"mac": managed}).status_code == 404
    assert search(client, query=managed)["total"] == 0


@pytest.mark.db
@pytest.mark.lab
async def test_paging_lists_every_host_most_recently_seen_first(
    lab: Lab,  # noqa: F811
    client: TestClient,
) -> None:
    await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    everyone = search(client, limit=500)
    found = await lab_hosts(lab)
    assert everyone["total"] == len(found) == len(everyone["items"]) > 10
    seen = [(i["last_seen_at"], i["mac"]) for i in everyone["items"]]
    assert seen == sorted(seen, reverse=True)
    pages = [search(client, limit=4, offset=o) for o in range(0, everyone["total"], 4)]
    assert all(p["total"] == everyone["total"] and p["limit"] == 4 for p in pages)
    assert [i["mac"] for p in pages for i in p["items"]] == [i["mac"] for i in everyone["items"]]
    assert search(client)["limit"] == 100
    assert search(client, offset=everyone["total"])["items"] == []


# --- 8.1 hosts of a device (inventory-api delta) ------------------------------------------


@pytest.mark.db
@pytest.mark.lab
async def test_hosts_of_the_lab_switches(lab: Lab, client: TestClient) -> None:  # noqa: F811
    run = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    by_address = await run.by_address()

    body = client.get(f"/api/devices/{by_address[SW1]['device_id']}/hosts").json()
    ports = {p["name"]: p for p in body["ports"]}
    access = ports["ge-0/0/1"]
    assert (access["role"], access["origin"], access["method"]) == (
        "access", "inferred", "host-port-role"
    )  # fmt: skip
    # The lab has two hosts on ge-0/0/1, one per VLAN (D14).
    assert access["host_count"] == len(access["hosts"]) == 2
    assert sorted(v for h in access["hosts"] for v in h["vlans"]) == [10, 20]
    assert all(h["kind"] == "direct" and h["addresses"] and h["confirmed"]
               for h in access["hosts"])  # fmt: skip
    assert access["evidence"]["inputs"][0]["table"] == "interfaces"
    assert "ge-0/0/23.0" not in ports
    uplink = ports["ge-0/0/23"]
    assert uplink["role"] == "infrastructure" and uplink["bridge_ports"] == [24]
    assert set(uplink["evidence"]["inputs"][0]["snapshot"]["signals"]) >= {"neighbour_managed"}
    assert set(body["tables"]) == set(FORWARDING)
    for table in ("IF-MIB::ifStackTable", "Q-BRIDGE-MIB::dot1qTpFdbTable"):
        assert body["tables"][table]["outcome"] == "ok"
        assert body["tables"][table]["run_id"] == run.run_id
    assert body["attempt"]["status"] == "complete" and body["attempt"]["run_id"] == run.run_id

    sw2 = await device_id(lab.engine, "lab-sw-02")
    body = client.get(f"/api/devices/{sw2}/hosts").json()
    outcomes = {t: s["outcome"] for t, s in body["tables"].items() if s}
    assert outcomes["Q-BRIDGE-MIB::dot1qTpFdbTable"] == "empty"
    assert outcomes["IF-MIB::ifStackTable"] == "empty"
    assert outcomes["BRIDGE-MIB::dot1dTpFdbTable"] == "ok"
    assert body["ports"]

    sw3 = await device_id(lab.engine, "lab-sw-03")
    body = client.get(f"/api/devices/{sw3}/hosts").json()
    assert body["ports"] == []
    assert body["tables"]["Q-BRIDGE-MIB::dot1qTpFdbTable"]["outcome"] == "empty"
    assert body["tables"]["BRIDGE-MIB::dot1dTpFdbTable"]["outcome"] == "empty"


@pytest.mark.db
async def test_forwarding_table_that_did_not_answer(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
    client: TestClient,
) -> None:
    first = await run_on(engine, secret_key, silent, switch(fdb=qbridge_fdb(2, port=1)))
    second = await run_on(
        engine,
        secret_key,
        silent,
        switch(fdb=qbridge_fdb(2, port=1)),
        Behaviour(silent_under=(entry_oid(QBRIDGE), 0)),
    )
    [device] = {r["device_id"] for r in (await first.by_address()).values() if r["device_id"]}
    body = client.get(f"/api/devices/{device}/hosts").json()
    fdb = body["tables"]["Q-BRIDGE-MIB::dot1qTpFdbTable"]
    assert (fdb["outcome"], fdb["run_id"]) == ("no_response", second.run_id)
    assert body["attempt"]["status"] == "no_response"
    [port] = body["ports"]
    assert port["host_count"] == 2
    assert all(not h["confirmed"] and h["last_seen_at"] for h in port["hosts"])


@pytest.mark.db
async def test_device_never_collected(
    client: TestClient, store: Store, engine: AsyncEngine
) -> None:
    device = await StoreLab(store, engine).device("192.0.2.40", name="rt-never")
    body = client.get(f"/api/devices/{device}/hosts").json()
    assert body == {
        "device_id": device,
        "attempt": None,
        "tables": dict.fromkeys(FORWARDING),
        "ports": [],
    }
    assert client.get("/api/devices/999999/hosts").status_code == 404


# --- 8.1 session, cross-site check and no-store -------------------------------------------


@pytest.mark.db
async def test_every_route_needs_a_session(engine: AsyncEngine, anonymous: TestClient) -> None:
    await create_admin(engine)
    answers = [
        anonymous.post(SEARCH, json={}),
        anonymous.post(DETAIL, json={"mac": UNKNOWN_MAC}),
        anonymous.get("/api/devices/1/hosts"),
    ]
    assert [r.status_code for r in answers] == [401, 401, 401]
    assert all("items" not in r.text and "ports" not in r.text for r in answers)
    assert all(r.headers["cache-control"] == "no-store" for r in answers)


@pytest.mark.db
async def test_cross_site_check_on_the_post_routes(
    engine: AsyncEngine, store_settings: Settings
) -> None:
    await create_admin(engine)
    with api_client(store_settings, headers={}) as raw:
        login(raw, headers=HEADERS)
        evil = {**HEADERS, "Origin": "https://evil.example"}
        for route, body in ((SEARCH, {}), (DETAIL, {"mac": UNKNOWN_MAC})):
            assert raw.post(route, json=body, headers={}).status_code == 403, route
            assert raw.post(route, json=body, headers=evil).status_code == 403, route
        assert raw.post(SEARCH, json={}, headers=HEADERS).status_code == 200
        assert raw.post(DETAIL, json={"mac": UNKNOWN_MAC}, headers=HEADERS).status_code == 404
        # A GET changes nothing and needs no header.
        assert raw.get("/api/devices/999999/hosts", headers={}).status_code == 404


@pytest.mark.db
async def test_answers_are_not_stored(
    client: TestClient, store: Store, engine: AsyncEngine
) -> None:
    device = await StoreLab(store, engine).device("192.0.2.41", name="rt-cache")
    answers = [
        client.post(SEARCH, json={}),
        client.post(DETAIL, json={"mac": UNKNOWN_MAC}),
        client.post(SEARCH, json={"query": "not-an-address"}),
        client.get(f"/api/devices/{device}/hosts"),
    ]
    assert [r.status_code for r in answers] == [200, 404, 422, 200]
    assert all(r.headers["cache-control"] == "no-store" for r in answers)


# --- 8.2 validation answers name the field and the code, never the value --------------------


INVALID = [
    (SEARCH, {"query": "host-name.example"}, "query", "invalid_query"),
    (SEARCH, {"query": "02:00:00:00:99"}, "query", "invalid_query"),
    (SEARCH, {"query": "2001:db8::99%eth9"}, "query", "invalid_query"),
    (SEARCH, {"query": 299}, "query", "invalid_query"),
    (SEARCH, {"limit": 0}, "limit", "invalid_limit"),
    (SEARCH, {"limit": 777}, "limit", "invalid_limit"),
    (SEARCH, {"limit": "77x"}, "limit", "invalid_limit"),
    (SEARCH, {"limit": True}, "limit", "invalid_limit"),
    (SEARCH, {"offset": -77}, "offset", "invalid_offset"),
    (SEARCH, {"02:00:00:00:99:98": 1}, "request", "unknown_field"),
    (SEARCH, ["192.0.2.77"], "request", "invalid_body"),
    (DETAIL, {}, "mac", "required"),
    (DETAIL, {"mac": "192.0.2.77"}, "mac", "invalid_mac"),
    (DETAIL, {"mac": "02:00:00:00:99:9"}, "mac", "invalid_mac"),
    (DETAIL, {"mac": UNKNOWN_MAC, "ip": "192.0.2.78"}, "request", "unknown_field"),
]


@pytest.mark.db
@pytest.mark.parametrize(("route", "body", "field", "code"), INVALID)
async def test_validation_names_the_field_and_code_only(
    client: TestClient, route: str, body: Any, field: str, code: str
) -> None:
    response = client.post(route, json=body)
    assert response.status_code == 422
    assert response.json() == {"detail": [{"field": field, "reason": code}]}
    values = list(body.values()) if isinstance(body, dict) else list(body)
    if code == "unknown_field":
        values += list(body)  # an unexpected field's name may itself be an address
    for value in values:
        if not isinstance(value, bool) and str(value) not in ("0", "1"):
            assert str(value) not in response.text


@pytest.mark.db
async def test_body_that_is_not_json(client: TestClient) -> None:
    response = client.post(
        SEARCH, content=b"query=192.0.2.79", headers={"Content-Type": "text/plain"}
    )
    assert response.status_code == 422
    assert response.json() == {"detail": [{"field": "request", "reason": "invalid_json"}]}
    assert "192.0.2.79" not in response.text


# --- 8.2 no host address in the logs (D10) -------------------------------------------------


def address_forms(found: list[Host]) -> set[str]:
    """Every host MAC address in every accepted form, and every host IP address."""
    forms: set[str] = set()
    for h in found:
        forms |= set(mac_forms(h.mac))
        forms |= {a.address for a in h.addresses}
    assert all(parse_query(f) is not None for f in forms)
    return forms


@pytest.mark.db
@pytest.mark.lab
async def test_no_host_address_reaches_the_logs(
    lab: Lab,  # noqa: F811
    client: TestClient,
    canaries: Canaries,
    store_settings: Settings,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    configure_logging("DEBUG", [*store_settings.secret_values(), *canaries.all()])
    # configure_logging replaces the root handlers: capture through both.
    logging.getLogger().addHandler(caplog.handler)
    caplog.set_level(logging.DEBUG)
    run = await lab.discover(seeds=[SRX, SW1, SW2, SILENT], max_depth=1)
    found = await lab_hosts(lab)
    assert len(found) > 10
    by_address = await run.by_address()
    for h in found:
        search(client, query=h.mac)
        for a in h.addresses:
            search(client, query=a.address)
        detail(client, h.mac)
    search(client, limit=500)
    for d in {r["device_id"] for r in by_address.values() if r["device_id"]}:
        assert client.get(f"/api/devices/{d}/hosts").status_code == 200
    for h in found[:3]:  # failing requests too
        client.post(SEARCH, json={"query": h.mac + "x"})
        client.post(DETAIL, json={"mac": h.mac[:-1]})
    logged = caplog.text + capsys.readouterr().err
    assert caplog.records  # the capture worked
    leaked = sorted(f for f in address_forms(found) if f in logged)
    assert leaked == []


# --- 8.1 review: ports that only see managed MAC addresses, and the HL5 timings --------------


@pytest.mark.db
@pytest.mark.lab
async def test_port_that_only_sees_managed_mac_addresses(
    lab: Lab,  # noqa: F811
    client: TestClient,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    caplog.set_level(logging.INFO)
    managed_only = []
    for name in ("lab-sw-01", "lab-sw-02"):
        device = await device_id(lab.engine, name)
        body = client.get(f"/api/devices/{device}/hosts").json()
        managed_only += [(device, p) for p in body["ports"] if p["host_count"] == 0]
        line = f"device hosts: device {device}, {len(body['ports'])} ports, "
        assert line in caplog.text
    assert managed_only
    async with lab.engine.connect() as conn:
        managed = {
            r[0]
            for r in await conn.execute(
                text(
                    "SELECT phys_address::text FROM interfaces WHERE phys_address IS NOT NULL"
                    " UNION SELECT lower(chassis_id) FROM devices WHERE chassis_id_subtype = 4"
                )
            )
        }
        for device, port in managed_only:
            assert port["hosts"] == [] and port["entry_count"] > 0
            assert port["role"] and port["method"] == "host-port-role"
            assert port["origin"] == "inferred" and port["evidence"]["inputs"]
            macs = await conn.execute(
                text(
                    "SELECT mac_address::text FROM fdb_entries WHERE device_id = :d"
                    " AND bridge_port = ANY(:b)"
                ),
                {"d": device, "b": port["bridge_ports"]},
            )
            assert {m[0] for m in macs} <= managed


@pytest.mark.db
@pytest.mark.lab
async def test_search_logs_its_duration_and_counts_without_addresses(
    lab: Lab,  # noqa: F811
    client: TestClient,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    found = await lab_hosts(lab)
    caplog.set_level(logging.INFO)
    search(client, limit=4, offset=2)
    search(client, query=found[0].mac)
    assert (
        f"host search: by all, {len(found)} hosts processed, 4 returned (limit 4, offset 2), "
        in caplog.text
    )
    assert "host search: by mac, 1 hosts processed, 1 returned (limit 100, offset 0), " in (
        caplog.text
    )
    assert not set(mac_forms(found[0].mac)) & {w.strip(",()") for w in caplog.text.split()}


# --- 8.2 review: internal errors without values (D10) ------------------------------------------

DOC_MAC = "00:00:5e:00:53:a1"  # RFC 7042 documentation range
DOC_IP, DOC_IP6 = "192.0.2.61", "2001:db8::53a1"


def doc_forms() -> set[str]:
    return {
        *mac_forms(DOC_MAC),
        DOC_IP,
        DOC_IP6,
        DOC_IP6.upper(),
        ip_address(DOC_IP6).exploded,
    }


def driver_error(cls: type[asyncpg.PostgresError], message: str) -> asyncpg.PostgresError:
    error = cls(message)
    error.detail = f"Key (mac_address, ip_address)=({DOC_MAC}, {DOC_IP}) already exists."
    return error


STATEMENT = "SELECT * FROM fdb_entries WHERE mac_address = $1::MACADDR OR ip_address = $2"
FAILURES: list[Callable[[], BaseException]] = [
    lambda: sa_exc.IntegrityError(
        STATEMENT,
        (DOC_MAC, DOC_IP),
        driver_error(asyncpg.UniqueViolationError, f"duplicate key value {DOC_MAC}"),
    ),
    lambda: sa_exc.DataError(
        STATEMENT,
        ("0000.5e00.53a1", DOC_IP6),
        driver_error(
            asyncpg.InvalidTextRepresentationError,
            'invalid input syntax for type macaddr: "0000.5E00.53A1"',
        ),
    ),
    lambda: sa_exc.ProgrammingError(
        STATEMENT, {"mac": DOC_MAC}, driver_error(asyncpg.UndefinedColumnError, DOC_IP)
    ),
    lambda: sa_exc.StatementError(
        f"invalid value {DOC_MAC}", STATEMENT, (DOC_IP,), ValueError(f"{DOC_IP6} rejected")
    ),
    lambda: sa_exc.DBAPIError(STATEMENT, (DOC_MAC,), Exception(f"server said {DOC_IP}")),
    lambda: driver_error(asyncpg.UniqueViolationError, f"duplicate key ({DOC_MAC})"),
    lambda: ValueError(f"no host {DOC_MAC} at {DOC_IP}"),
]


def logs_with_debug(
    store_settings: Settings, canaries: Canaries, caplog: pytest.LogCaptureFixture
) -> None:
    configure_logging("DEBUG", [*store_settings.secret_values(), *canaries.all()])
    logging.getLogger().addHandler(caplog.handler)
    caplog.set_level(logging.DEBUG)


@pytest.mark.db
async def test_internal_errors_of_the_host_routes_hold_no_value(
    client: TestClient,
    store: Store,
    engine: AsyncEngine,
    store_settings: Settings,
    canaries: Canaries,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    device = await StoreLab(store, engine).device("192.0.2.42", name="rt-errors")
    logs_with_debug(store_settings, canaries, caplog)
    for make in FAILURES:
        failure = make()

        async def failing(*args: Any, failure: BaseException = failure, **kwargs: Any) -> Any:
            raise failure

        monkeypatch.setattr(host_routes, "hosts", failing)
        monkeypatch.setattr(host_routes, "device_hosts", failing)
        answers = [
            client.post(SEARCH, json={"query": DOC_MAC}),
            client.post(SEARCH, json={"query": DOC_IP6}),
            client.post(DETAIL, json={"mac": DOC_MAC}),
            client.get(f"/api/devices/{device}/hosts"),
        ]
        for response in answers:
            assert response.status_code == 500, (type(failure).__name__, response.text)
            assert response.json() == {"detail": "Internal server error"}
            assert response.headers["cache-control"] == "no-store"
        # Type, category and route only.
        name = type(failure).__name__
        assert f"failed: {name} (database error)" in caplog.text or (
            f"({name}, internal error)" in caplog.text
        )
    monkeypatch.undo()
    logged = caplog.text + capsys.readouterr().err
    assert "Traceback" not in logged
    assert [f for f in doc_forms() if f in logged] == []
    # The API keeps working.
    assert client.post(SEARCH, json={"query": DOC_MAC}).json()["total"] == 0
    assert client.get(f"/api/devices/{device}/hosts").json()["ports"] == []


@pytest.mark.db
async def test_sqlalchemy_writes_no_statement_parameter_or_row_at_debug(
    store_settings: Settings,
    canaries: Canaries,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    logs_with_debug(store_settings, canaries, caplog)
    engine = create_engine(store_settings)
    try:
        assert engine.echo is False and engine.sync_engine.pool.echo is False
        assert engine.sync_engine.hide_parameters is True
        for name in SQLALCHEMY_LOGGERS:
            assert logging.getLogger(name).getEffectiveLevel() == logging.WARNING
        async with engine.connect() as conn:
            row = (await conn.execute(text("SELECT CAST(:m AS macaddr)"), {"m": DOC_MAC})).one()
            assert str(row[0]) == DOC_MAC
            with pytest.raises(sa_exc.DBAPIError) as failed:
                await conn.execute(text("SELECT CAST(:ip AS macaddr)"), {"ip": DOC_IP})
        assert DOC_IP not in str(failed.value).split("[SQL:")[1]
        assert "parameters hidden" in str(failed.value)
    finally:
        await engine.dispose()
    logged = caplog.text + capsys.readouterr().err
    assert [f for f in doc_forms() if f in logged] == []


@pytest.mark.db
async def test_http_server_logs_hold_no_address(
    engine: AsyncEngine,
    store_settings: Settings,
    canaries: Canaries,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """uvicorn's access and error logs, at DEBUG, through a real server."""
    await create_admin(engine)
    logs_with_debug(store_settings, canaries, caplog)
    config = uvicorn.Config(
        api_app.create_app(store_settings),
        host="127.0.0.1",
        port=0,
        log_config=None,
        log_level="debug",
        server_header=False,
    )
    server = uvicorn.Server(config)
    serving = asyncio.create_task(server.serve())
    try:
        while not server.started:  # noqa: ASYNC110 - uvicorn offers no event
            await asyncio.sleep(0.05)
        port = server.servers[0].sockets[0].getsockname()[1]
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", headers=HEADERS) as http:
            response = await http.post(
                "/api/auth/login", json={"username": ADMIN, "password": ADMIN_PASSWORD}
            )
            assert response.status_code == 200
            cookie = {"Cookie": response.headers["set-cookie"].split(";", 1)[0]}
            ok = await http.post(SEARCH, json={"query": DOC_MAC}, headers=cookie)
            assert ok.status_code == 200
            bad = await http.post(SEARCH, json={"query": DOC_MAC + "x"}, headers=cookie)
            assert bad.status_code == 422
            for make in FAILURES[:1] + FAILURES[-1:]:
                failure = make()

                async def failing(*a: Any, failure: BaseException = failure, **k: Any) -> Any:
                    raise failure

                monkeypatch.setattr(host_routes, "hosts", failing)
                failed = await http.post(DETAIL, json={"mac": DOC_MAC}, headers=cookie)
                assert failed.status_code == 500
            monkeypatch.undo()
            again = await http.post(DETAIL, json={"mac": DOC_MAC}, headers=cookie)
            assert again.status_code == 404
    finally:
        server.should_exit = True
        await serving
    logged = caplog.text + capsys.readouterr().err
    assert '"POST /api/hosts/search HTTP/1.1" 200' in logged  # the access log ran
    assert "Traceback" not in logged and "Exception in ASGI application" not in logged
    assert [f for f in doc_forms() if f in logged] == []
