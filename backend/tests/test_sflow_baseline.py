# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""sFlow results against a baseline recorded before add-netflow-v5-input (design D2).

The baseline was recorded from the code before the common flow record model,
with ``NETSCANNER_RECORD_SFLOW_BASELINE=1``. The same input must give the same
aggregator records, stored rows, API responses and coherence output. A field
may only be added, and every added field is named in ``ADDED`` (a dotted path,
``[]`` for any list item); a renamed table or column is named in ``RENAMED``.
Database identifiers are replaced by their order of appearance, so the
comparison does not depend on the sequences of the test database.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import os
from collections.abc import AsyncIterator
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings
from netscanner.sflow import coherence
from netscanner.sflow.aggregate import Aggregator
from netscanner.sflow.decode import Datagram, decode
from netscanner.store import models, traffic

from .auth_helpers import api_client, create_admin, login
from .sflow_db import T0, make_device
from .sflow_lab import gen

pytestmark = pytest.mark.db

BASELINE = Path(__file__).parent / "baselines" / "sflow_baseline.json"
RECORD = os.environ.get("NETSCANNER_RECORD_SFLOW_BASELINE") == "1"
INTERVAL = 60
INTERVALS = gen.SPIKE_AFTER + 2  # regular intervals, the spike and one after it
TOP_N = 5  # small, so that "other" holds several keys
TABLE_ADDRESS = "192.0.2.1"  # a second agent address of lab-sw-01
UNKNOWN_IF = 999  # an ifIndex lab-sw-01 has no interface for
DROPS = {
    ("unknown_agent", ""): 2,
    ("other_protocol", "netflow/9"): 1,
    ("other_protocol", "netflow/5"): 1,
    ("malformed", ""): 1,
    ("rate_limited", ""): 3,
}
TABLES = (
    "sflow_receptions",
    "traffic_interface_aggregates",
    "traffic_top_aggregates",
    "sflow_counter_samples",
    "sflow_drops",
)
ID_KEYS = frozenset({"id", "device_id", "reception_id", "interface_id"})

# Fields added since the baseline was recorded, and tables or columns renamed.
ADDED: frozenset[str] = frozenset(
    {
        # task 1.2: the basis of every part, and the counted flows (0 for sFlow)
        "aggregator[].records[].interfaces[].basis",
        "aggregator[].records[].interfaces[].inbound.flows",
        "aggregator[].records[].interfaces[].outbound.flows",
        "aggregator[].records[].tops[].basis",
        "aggregator[].records[].tops[].estimate.flows",
        # task 1.3: the traffic interval of every part (the reception's own for sFlow)
        "aggregator[].records[].interfaces[].interval_start",
        "aggregator[].records[].tops[].interval_start",
        # task 2.1, migration 0009: NetFlow fields of receptions, aggregates and drops
        "aggregator[].records[].interfaces[].inbound.apportioned",
        "aggregator[].records[].interfaces[].outbound.apportioned",
        "aggregator[].records[].tops[].estimate.apportioned",
        *(
            f"aggregator[].records[].reception.{name}"
            for name in (
                "protocol",
                "listen_port",
                "attribution_method",
                "attribution_evidence",
                "flows",
                "lost_flows",
                "out_of_order",
                "exporter_restarts",
                "clock_offset_ms",
                "assignment_mismatch",
            )
        ),
        *(
            f"stored.sflow_receptions[].{name}"
            for name in (
                "protocol",
                "listen_port",
                "attribution_method",
                "attribution_origin",
                "attribution_evidence",
                "flows",
                "lost_flows",
                "out_of_order",
                "exporter_restarts",
                "clock_offset_ms",
                "assignment_mismatch",
            )
        ),
        *(
            f"stored.{table}[].{name}"
            for table in ("traffic_interface_aggregates", "traffic_top_aggregates")
            for name in ("interval_start", "basis", "apportioned")
        ),
        "stored.traffic_interface_aggregates[].in_flows",
        "stored.traffic_interface_aggregates[].out_flows",
        "stored.traffic_top_aggregates[].flows",
        "stored.sflow_drops[].listen_port",
        # task 6.1 to 6.3: every API value states its source (and basis); NetFlow
        # receptions, assignments, drops per port and losses in the status
        "api.interfaces.devices[].source",
        "api.interfaces.devices[].attribution",
        *(
            f"api.interfaces.devices[].interfaces[].{where}.{name}"
            for where in ("in", "out", "intervals[].in", "intervals[].out")
            for name in ("source", "basis")
        ),
        "api.interfaces.devices[].interfaces[].intervals[].provisional",
        *(
            f"api.{query}.{name}"
            for query in ("top_sender", "top_receiver", "top_protocol", "top_sender_limit_1")
            for name in ("source", "items[].source", "items[].basis", "other.source", "other.basis")
        ),
        "api.deviations.deviations[].source",
        "api.deviations_spike.deviations[].source",
        "api.deviations.insufficient[].source",
        "api.deviations_spike.insufficient[].source",
        *(
            f"api.status.accepted[].{name}"
            for name in (
                "protocol",
                "source",
                "listen_port",
                "attribution",
                "flows",
                "lost_flows",
                "out_of_order",
                "exporter_restarts",
                "clock_offset_ms",
                "assignment_mismatch",
                "assignment_mismatch_ports",
            )
        ),
        "api.status.drops[].listen_port",
        "api.status.drops_by_port",
        "api.status.assignments",
        "api.status.lost_flows",
    }
)
# What every added field holds for sFlow. RECEPTION_INTERVAL: that record's own
# reception interval (stored as NULL, which means the same).
RECEPTION_INTERVAL = "<the reception's own interval>"


class Alternatives(tuple):
    """An added field that holds one of these values, depending on where it is."""


ADDED_VALUES: dict[str, object] = {
    "source": "sflow",
    "provisional": False,
    "attribution": Alternatives(
        (
            {"origin": "observed", "methods": ["sflow-agent-address"]},  # per device
            {"method": "sflow-agent-address", "origin": "observed"},  # per reception
        )
    ),
    "assignment_mismatch_ports": {},
    "drops_by_port": {},
    "assignments": [],
    "basis": "sampled",
    "flows": 0,
    "in_flows": 0,
    "out_flows": 0,
    "interval_start": RECEPTION_INTERVAL,
    "apportioned": False,
    "protocol": "sflow/5",
    "listen_port": None,
    "attribution_method": "sflow-agent-address",
    "attribution_origin": "observed",
    "attribution_evidence": {},
    "lost_flows": 0,
    "out_of_order": 0,
    "exporter_restarts": 0,
    "clock_offset_ms": None,
    "assignment_mismatch": 0,
}
# task 2.1, migration 0009: tables renamed, and their columns (new name: old name)
RENAMED: dict[str, str] = {"sflow_receptions": "flow_receptions", "sflow_drops": "flow_drops"}
RENAMED_COLUMNS: dict[str, dict[str, str]] = {
    "sflow_receptions": {"exporter_address": "agent_address"}
}


# --- input ---------------------------------------------------------------------


def odd_datagrams(seq: int) -> list[bytes]:
    """Samples the regular pattern does not hold, one interval's worth."""
    frame = gen.flow_frame(gen.FLOWS[0])
    rec = gen.raw_header(frame, gen.FLOWS[0].frame_length)
    samples = [
        # an ifIndex not in the inventory, and drops reported by the agent
        gen.flow_sample(seq=1, rate=512, pool=512, records=[rec], inp=("ifindex", UNKNOWN_IF),
                        drops=3),
        # "multiple" output and "discarded" output are never attributed
        gen.flow_sample(seq=2, rate=512, pool=1024, records=[rec], out=("multiple", 2)),
        gen.flow_sample(seq=3, rate=512, pool=1536, records=[rec], out=("discarded", 0)),
        # an expanded flow sample
        gen.flow_sample(seq=4, rate=2048, pool=3584, records=[rec], expanded=True),
        # a flow sample without a raw packet header record
        gen.flow_sample(seq=5, rate=512, pool=4096, records=[]),
    ]  # fmt: skip
    return [
        gen.datagram(samples, seq=seq, agent=TABLE_ADDRESS),
        gen.datagram([], seq=seq + 1, agent=TABLE_ADDRESS),  # no samples at all
    ]


def flushed_intervals(device_id: int) -> list[Any]:
    """Every closed interval of the input, through the real decoder and aggregator."""
    timeline = gen.Timeline(interval=INTERVAL, drop_every=7)
    out = []
    for k in range(INTERVALS):
        begin = T0 + timedelta(seconds=k * INTERVAL)
        agg = Aggregator(INTERVAL, TOP_N, begin)
        for e in timeline.interval_emissions(k):
            d = decode(e.payload)
            assert isinstance(d, Datagram)
            agg.add(device_id, d, T0 + timedelta(seconds=e.offset), None)
        if k == 2:
            for n, payload in enumerate(odd_datagrams(100)):
                d = decode(payload)
                assert isinstance(d, Datagram)
                at = begin + timedelta(seconds=30 + n)
                agg.add(device_id, d, at, ipaddress.ip_address("10.99.0.1"))
        for (reason, protocol), n in DROPS.items():
            for _ in range(n):
                agg.drop(reason, protocol)
        flushed = agg.rollover(begin + timedelta(seconds=INTERVAL))
        assert flushed is not None
        out.append(flushed)
    return out


# --- normalisation ---------------------------------------------------------------


class Ids:
    """Database identifiers replaced by their order of appearance."""

    def __init__(self) -> None:
        self.seen: dict[tuple[str, Any], str] = {}

    def __call__(self, kind: str, value: Any) -> Any:
        if value is None:
            return None
        key = (kind, value)
        if key not in self.seen:
            self.seen[key] = f"<{kind}:{sum(1 for k, _ in self.seen if k == kind) + 1}>"
        return self.seen[key]


def plain(value: Any, ids: Ids, key: str = "") -> Any:
    if key in ID_KEYS:
        return ids(key, value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: plain(getattr(value, f.name), ids, f.name) for f in dataclasses.fields(value)
        }
    if isinstance(value, dict):
        return {str(k): plain(v, ids, str(k)) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [plain(v, ids) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, timedelta):
        return value.total_seconds()
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else str(value)
    if isinstance(value, ipaddress.IPv4Address | ipaddress.IPv6Address):
        return str(value)
    if isinstance(value, ipaddress.IPv4Network | ipaddress.IPv6Network):
        return str(value)
    return value


# --- what is compared --------------------------------------------------------------


async def stored_rows(engine: AsyncEngine, ids: Ids) -> dict[str, list[dict[str, Any]]]:
    out = {}
    async with engine.connect() as conn:
        for name in TABLES:
            table = models.metadata.tables[RENAMED.get(name, name)]
            rows = (await conn.execute(select(table).order_by(table.c.id))).mappings().all()
            renamed = RENAMED_COLUMNS.get(name, {})
            out[name] = [plain({renamed.get(k, k): v for k, v in r.items()}, ids) for r in rows]
    return out


def api_responses(client: TestClient, ids: Ids) -> dict[str, Any]:
    whole = {"from": T0.isoformat(), "to": (T0 + timedelta(minutes=30)).isoformat()}
    spike = T0 + timedelta(seconds=gen.SPIKE_AFTER * INTERVAL)
    queries = {
        "interfaces": ("interfaces", whole),
        "top_sender": ("top", {**whole, "dimension": "sender"}),
        "top_receiver": ("top", {**whole, "dimension": "receiver"}),
        "top_protocol": ("top", {**whole, "dimension": "protocol"}),
        "top_sender_limit_1": ("top", {**whole, "dimension": "sender", "limit": 1}),
        "deviations": ("deviations", whole),
        "deviations_spike": (
            "deviations",
            {"from": spike.isoformat(), "to": (spike + timedelta(minutes=1)).isoformat()},
        ),
        "status": ("status", whole),
    }
    out = {}
    for name, (route, params) in queries.items():
        response = client.get(f"/api/traffic/{route}", params=params)
        assert response.status_code == 200, response.text
        out[name] = plain(response.json(), ids)
    return out


async def current(engine: AsyncEngine, settings: Settings) -> dict[str, Any]:
    ids = Ids()
    async with engine.begin() as conn:
        device = await make_device(
            conn,
            "lab-sw-01",
            gen.AGENT,
            table_addresses=(TABLE_ADDRESS,),
            if_names={gen.IF_IN: "ge-0/0/23", gen.IF_OUT: "ge-0/0/24"},
        )
    flushed = flushed_intervals(device)
    for f in flushed:
        async with engine.begin() as conn:
            for record in f.records:
                await traffic.store_interval(conn, record)
            await traffic.record_drops(
                conn, f.drops.interval_start, f.drops.interval_seconds, f.drops.counts
            )
    records = [
        plain(
            {
                "records": f.records,
                "drops": sorted([r, p, n] for (r, p), n in f.drops.counts.items()),
            },
            ids,
        )
        for f in flushed
    ]
    rows = await stored_rows(engine, ids)
    await create_admin(engine)
    with api_client(settings) as client:
        login(client)
        responses = api_responses(client, ids)
    report = await coherence.run(settings, T0, T0 + timedelta(minutes=30))
    return {
        "aggregator": records,
        "stored": rows,
        "api": responses,
        "coherence": coherence.render(report).splitlines(),
    }


# --- comparison ----------------------------------------------------------------------


def differences(expected: Any, actual: Any, path: str = "") -> list[str]:
    """What differs, allowing only the fields of ADDED in ``actual``."""
    if isinstance(expected, dict) and isinstance(actual, dict):
        out = []
        for key, value in expected.items():
            here = f"{path}.{key}" if path else key
            if key not in actual:
                out.append(f"{here}: missing")
            else:
                out += differences(value, actual[key], here)
        for key in actual.keys() - expected.keys():
            here = f"{path}.{key}" if path else key
            if here not in ADDED:
                out.append(f"{here}: added but not named in ADDED")
        return out
    if isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            return [f"{path}: {len(expected)} items expected, {len(actual)} found"]
        out = []
        for e, a in zip(expected, actual, strict=True):
            out += differences(e, a, f"{path}[]")
        return out
    if expected != actual or type(expected) is not type(actual):
        return [f"{path}: expected {expected!r}, found {actual!r}"]
    return []


@pytest.fixture
async def settings(store_settings: Settings) -> AsyncIterator[Settings]:
    yield store_settings.model_copy(update={"sflow_interval": INTERVAL, "sflow_top_n": TOP_N})


async def test_sflow_results_equal_the_baseline(engine: AsyncEngine, settings: Settings) -> None:
    result = json.loads(json.dumps(await current(engine, settings)))
    if RECORD:
        BASELINE.parent.mkdir(exist_ok=True)
        BASELINE.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        pytest.skip("baseline recorded; run again without NETSCANNER_RECORD_SFLOW_BASELINE")
    expected = json.loads(BASELINE.read_text(encoding="utf-8"))
    found = sorted(set(differences(expected, result)))
    assert not found, "differences from the baseline:\n" + "\n".join(found)
    unexpected = [(k, v) for k, v in added_values(result) if not allowed(k, v)]
    assert not unexpected, f"added fields with values sFlow never gives: {unexpected[:10]}"


def allowed(key: str, value: object) -> bool:
    expected = ADDED_VALUES.get(key, ...)
    if isinstance(expected, Alternatives):
        return value in expected
    return expected == value


def added_values(
    value: Any, path: str = "", reception_interval: str | None = None
) -> list[tuple[str, object]]:
    """The (field, value) pairs found at the paths of ADDED; a value equal to the
    enclosing record's reception interval is reported as RECEPTION_INTERVAL."""
    out: list[tuple[str, object]] = []
    if isinstance(value, dict):
        reception = value.get("reception")
        if isinstance(reception, dict) and "interval_start" in reception:
            reception_interval = reception["interval_start"]
        for key, item in value.items():
            here = f"{path}.{key}" if path else key
            if here in ADDED:
                same = key == "interval_start" and item == reception_interval
                out.append((key, RECEPTION_INTERVAL if same else item))
            else:
                out += added_values(item, here, reception_interval)
    elif isinstance(value, list):
        for item in value:
            out += added_values(item, f"{path}[]", reception_interval)
    return out


def test_the_comparison_names_every_difference() -> None:
    expected = {"a": [{"b": 1, "c": 2.5}], "d": "x"}
    assert differences(expected, {"a": [{"b": 1, "c": 2.5}], "d": "x"}) == []
    assert differences(expected, {"a": [{"b": 2, "c": 2.5}], "d": "x"}) == [
        "a[].b: expected 1, found 2"
    ]
    assert differences(expected, {"a": [{"b": 1, "c": 2.5, "e": 0}], "d": "x"}) == [
        "a[].e: added but not named in ADDED"
    ]
    assert differences(expected, {"a": [], "d": "x"}) == ["a: 1 items expected, 0 found"]
    assert differences({"n": 1}, {"n": 1.0}) == ["n: expected 1, found 1.0"]


def test_added_values_are_checked() -> None:
    record = {"reception": {"interval_start": "t1"}, "interfaces": [{"interval_start": "t1"}]}
    good = {"aggregator": [{"records": [record]}]}
    assert added_values(good) == [("interval_start", RECEPTION_INTERVAL)]
    bad = {"aggregator": [{"records": [{**record, "interfaces": [{"interval_start": "t0"}]}]}]}
    assert added_values(bad) == [("interval_start", "t0")]


def test_the_baseline_holds_what_the_design_asks_for() -> None:
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    assert len(baseline["aggregator"]) == INTERVALS
    assert all(baseline["stored"][t] for t in TABLES)
    assert set(baseline["api"]) >= {"interfaces", "top_sender", "deviations_spike", "status"}
    assert any(d["key"] == "192.0.2.10" for d in baseline["api"]["deviations_spike"]["deviations"])
    assert any(line.startswith("summary in:") for line in baseline["coherence"])
    receptions = baseline["stored"]["sflow_receptions"]
    assert any(r["sequence_gaps"] > 0 for r in receptions)
    assert any(r["agent_address"] == TABLE_ADDRESS for r in receptions)
    interfaces = baseline["stored"]["traffic_interface_aggregates"]
    assert any(r["if_index"] == UNKNOWN_IF and r["interface_id"] is None for r in interfaces)
    assert any(r["drops"] > 0 for r in interfaces)
