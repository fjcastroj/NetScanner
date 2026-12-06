# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Deployment invariant, checked statically in both Compose files.

The authentication and guessing-limit design of add-admin-authentication
(D3, D6, D7) assumes that external HTTP traffic reaches the API only through
nginx in ``web``: the session cookie, the allowed origins and the
``X-Forwarded-For`` entry nginx appends. So ``web`` must remain the only
service that publishes a TCP port, and no service may use the host network.

add-sflow-analysis (D2) changes the rule explicitly: besides ``web``, the
``sflow`` service publishes exactly the UDP ports of NETSCANNER_SFLOW_PORTS
(the same numbers inside), and nothing else; and the lab generator shares
``lab-sw-01``'s network namespace, never the host's. The stack test still
checks the running stack separately.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILES = ("docker-compose.yml", "docker-compose.lab.yml")
HOST_KEYS = ("ports", "network_mode")
ALLOWED = (("services", "web", "ports"), ("services", "sflow", "ports"))
# The only network_mode allowed: the lab generators in lab-sw-01's namespace
# (add-sflow-analysis D11) and, as approved for add-netflow-v5-input D13, in
# lab-srx-01's namespace.
SHARED_NAMESPACES = (
    (("services", "lab-sflow", "network_mode"), "service:lab-sw-01"),
    (("services", "lab-netflow", "network_mode"), "service:lab-srx-01"),
)


def load(name: str) -> dict:
    return yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))


def host_exposure(node: object, path: tuple[str, ...] = ()) -> list[tuple[tuple[str, ...], object]]:
    """Every ``ports`` and ``network_mode`` key anywhere in a document, anchors included."""
    found = []
    if isinstance(node, dict):
        for key, value in node.items():
            here = (*path, str(key))
            if key in HOST_KEYS:
                found.append((here, value))
            found += host_exposure(value, here)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            found += host_exposure(item, (*path, str(i)))
    return found


@pytest.mark.parametrize("name", COMPOSE_FILES)
def test_only_web_publishes_a_host_port(name: str) -> None:
    document = load(name)
    exposure = host_exposure(document)
    offending = [
        ".".join(path)
        for path, value in exposure
        if path not in ALLOWED and (path, value) not in SHARED_NAMESPACES
    ]
    assert offending == [], f"{name}: only web and sflow may publish ports: {offending}"
    for service, definition in (document.get("services") or {}).items():
        mode = str((definition or {}).get("network_mode", ""))
        assert mode != "host", f"{name}: {service} uses the host network"
    services = document.get("services") or {}
    if "api" in services:
        assert "ports" not in (services["api"] or {}), f"{name}: api must stay internal"
    published = sorted(s for s, d in services.items() if "ports" in (d or {}))
    print(f"\n{name}: services {sorted(services)}; publishing a host port: {published}")


def test_web_publishes_and_api_stays_internal_when_combined() -> None:
    base, lab = (load(n)["services"] for n in COMPOSE_FILES)
    combined = {name: {**(base.get(name) or {}), **(lab.get(name) or {})} for name in base | lab}
    published = sorted(name for name, d in combined.items() if "ports" in d)
    assert published == ["sflow", "web"]
    assert "ports" not in (lab.get("sflow") or {}), "the lab must not publish more sFlow ports"
    assert base["web"]["ports"] == ["${NETSCANNER_WEB_BIND:-127.0.0.1:8080}:8080"]
    assert "ports" not in combined["api"] and "network_mode" not in combined["api"]
    assert all(d.get("network_mode") != "host" for d in combined.values())


# --- Polling settings reach api and collector alike (add-interface-polling 8) ----

MONITOR = (
    "NETSCANNER_MONITOR_INTERVAL",
    "NETSCANNER_MONITOR_MAX_INTERFACES",
    "NETSCANNER_MONITOR_MAX_VARBINDS",
    "NETSCANNER_MONITOR_MAX_DATAGRAMS",
    "NETSCANNER_MONITOR_RETENTION",
)
VARIABLE = re.compile(r"\$\{(\w+)(?::([-?])([^}]*))?\}")
REQUIRED = {"NETSCANNER_SECRET_KEY": "s" * 48, "NETSCANNER_DB_PASSWORD": "p" * 24}


def interpolate(value: object, env: dict[str, str]) -> str:
    """Compose's ``${VAR}``, ``${VAR:-default}`` and ``${VAR:?message}``."""

    def one(match: re.Match[str]) -> str:
        name, operator, argument = match.groups()
        if env.get(name):
            return env[name]
        if operator == "?":
            raise ValueError(argument)
        return argument if operator == "-" else ""

    return VARIABLE.sub(one, str(value))


def environment(files: tuple[str, ...], env: dict[str, str]) -> dict[str, dict[str, str]]:
    """The environment of each service as Compose merges the files: later keys win."""
    merged: dict[str, dict[str, str]] = {}
    for name in files:
        for service, definition in (load(name).get("services") or {}).items():
            values = (definition or {}).get("environment") or {}
            target = merged.setdefault(service, {})
            target.update({key: interpolate(value, env) for key, value in values.items()})
    return merged


def monitor(service_env: dict[str, str]) -> dict[str, str]:
    return {key: service_env[key] for key in MONITOR}


def test_topology_ceiling_reaches_the_api() -> None:
    """add-topology-view D6: the API reads NETSCANNER_TOPOLOGY_MAX_ELEMENTS from Compose."""
    chosen = {"NETSCANNER_TOPOLOGY_MAX_ELEMENTS": "250"}
    services = environment(("docker-compose.yml",), {**REQUIRED, **chosen})
    assert services["api"]["NETSCANNER_TOPOLOGY_MAX_ELEMENTS"] == "250"
    defaults = environment(("docker-compose.yml",), REQUIRED)
    assert defaults["api"]["NETSCANNER_TOPOLOGY_MAX_ELEMENTS"] == "5000"
    assert "NETSCANNER_TOPOLOGY_MAX_ELEMENTS" not in defaults["collector"]


def test_monitor_settings_reach_api_and_collector_alike() -> None:
    chosen = {
        "NETSCANNER_MONITOR_INTERVAL": "120",
        "NETSCANNER_MONITOR_MAX_INTERFACES": "7",
        "NETSCANNER_MONITOR_MAX_VARBINDS": "17",
        "NETSCANNER_MONITOR_MAX_DATAGRAMS": "500",
        "NETSCANNER_MONITOR_RETENTION": "P3D",
    }
    services = environment(("docker-compose.yml",), {**REQUIRED, **chosen})
    assert monitor(services["api"]) == monitor(services["collector"]) == chosen
    # Without values, both get the defaults of .env.example.
    defaults = environment(("docker-compose.yml",), REQUIRED)
    assert (
        monitor(defaults["api"])
        == monitor(defaults["collector"])
        == {
            "NETSCANNER_MONITOR_INTERVAL": "300",
            "NETSCANNER_MONITOR_MAX_INTERFACES": "100",
            "NETSCANNER_MONITOR_MAX_VARBINDS": "33",
            "NETSCANNER_MONITOR_MAX_DATAGRAMS": "2000",
            "NETSCANNER_MONITOR_RETENTION": "P7D",
        }
    )
    # Only the services that use them get them.
    assert not any(key in services["migrate"] for key in MONITOR)


def test_lab_override_polls_every_60_seconds_in_both_services() -> None:
    chosen = {"NETSCANNER_MONITOR_INTERVAL": "120", "NETSCANNER_MONITOR_MAX_INTERFACES": "7"}
    services = environment(COMPOSE_FILES, {**REQUIRED, **chosen})
    api, collector = monitor(services["api"]), monitor(services["collector"])
    assert api == collector
    assert api["NETSCANNER_MONITOR_INTERVAL"] == "60"
    assert api["NETSCANNER_MONITOR_MAX_INTERFACES"] == "7"  # the rest still from .env


# --- Host settings reach api and collector alike (add-host-location D15) ------------

HOST = ("NETSCANNER_FDB_MAX_ROWS", "NETSCANNER_HOST_RETENTION")


def host(service_env: dict[str, str]) -> dict[str, str]:
    return {key: service_env[key] for key in HOST}


def test_host_settings_reach_api_and_collector_alike() -> None:
    chosen = {"NETSCANNER_FDB_MAX_ROWS": "1000", "NETSCANNER_HOST_RETENTION": "P60D"}
    services = environment(("docker-compose.yml",), {**REQUIRED, **chosen})
    assert host(services["api"]) == host(services["collector"]) == chosen
    # Without values, both get the defaults of .env.example.
    defaults = environment(("docker-compose.yml",), REQUIRED)
    expected = {"NETSCANNER_FDB_MAX_ROWS": "50000", "NETSCANNER_HOST_RETENTION": "P30D"}
    assert host(defaults["api"]) == host(defaults["collector"]) == expected
    example = env_example_values()
    assert {key: example[key] for key in HOST} == expected
    # Only the services that use them get them, with the lab override too.
    lab = environment(COMPOSE_FILES, {**REQUIRED, **chosen})
    assert host(lab["api"]) == host(lab["collector"]) == chosen
    for service, values in lab.items():
        if service not in ("api", "collector"):
            assert not any(key in values for key in HOST), service


def env_example_values() -> dict[str, str]:
    values = {}
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            values[key] = value
    return values


# --- sFlow ports (add-sflow-analysis D2) ---------------------------------------------

PORT_ENTRY = re.compile(
    r"^(?:(?P<host>[^:]+):)?(?P<published>[\d-]+):(?P<target>[\d-]+)(?:/(?P<proto>\w+))?$"
)


def expand(value: str) -> list[int]:
    first, _, last = value.partition("-")
    return list(range(int(first), int(last or first) + 1))


def sflow_port_problems(
    entries: list[str], configured: list[int], *, override: bool = False
) -> list[str]:
    """Each published entry must be UDP and end on a configured port, and every
    configured port must be published. In the Compose file each port is published
    with its own number; an operator's override may publish other host ports onto
    a configured one (ports that are not contiguous). The problems name the port."""
    problems, seen, targets = [], [], []
    for entry in entries:
        m = PORT_ENTRY.match(entry)
        if m is None:
            problems.append(f"unreadable entry {entry}")
            continue
        published, target = expand(m["published"]), expand(m["target"])
        if (m["proto"] or "tcp") != "udp":
            problems += [f"port {p} is published as TCP" for p in published]
        if not override and published != target:
            problems.append(f"ports {m['published']} published as {m['target']} inside")
        if override and len(target) not in (1, len(published)):
            problems.append(f"ports {m['published']} cannot map onto {m['target']}")
        seen += published
        targets += target
    if not override:
        problems += [
            f"port {p} is published but not configured" for p in seen if p not in configured
        ]
    problems += [f"port {p} is a target but not configured" for p in targets if p not in configured]
    problems += [
        f"port {p} is configured but not published" for p in configured if p not in targets
    ]
    return problems


def published_sflow(env: dict[str, str]) -> list[str]:
    return [interpolate(e, env) for e in load("docker-compose.yml")["services"]["sflow"]["ports"]]


# add-netflow-v5-input (approved changes): sflow publishes a second entry, for
# NetFlow, and sFlow on another single port is 6400 (2055 is NetFlow's default).
@pytest.mark.parametrize(
    ("value", "ports"), [(None, [6343]), ("6400", [6400]), ("6343-6344", [6343, 6344])]
)
def test_sflow_publishes_exactly_the_configured_udp_ports(
    value: str | None, ports: list[int]
) -> None:
    env = {**REQUIRED, **({"NETSCANNER_SFLOW_PORTS": value} if value else {})}
    entry, netflow = published_sflow(env)
    assert sflow_port_problems([entry], ports) == []
    assert sflow_port_problems([netflow], [2055]) == []
    assert entry.startswith("127.0.0.1:")  # loopback unless the operator decides otherwise
    services = environment(("docker-compose.yml",), env)
    # The service listens on what Compose publishes, and the api reads the same settings.
    assert services["sflow"]["NETSCANNER_SFLOW_PORTS"] == (value or "6343")
    assert (
        services["api"]["NETSCANNER_SFLOW_INTERVAL"]
        == services["sflow"]["NETSCANNER_SFLOW_INTERVAL"]
    )


def test_sflow_bind_address_reaches_the_published_ports() -> None:
    env = {**REQUIRED, "NETSCANNER_SFLOW_BIND_ADDRESS": "192.0.2.5"}
    assert published_sflow(env) == ["192.0.2.5:6343:6343/udp", "192.0.2.5:2055:2055/udp"]


@pytest.mark.parametrize(
    ("entries", "problem"),
    [
        (["127.0.0.1:6343:6343/tcp"], "port 6343 is published as TCP"),
        (["127.0.0.1:6343:6343"], "port 6343 is published as TCP"),
        (
            ["127.0.0.1:6343:6343/udp", "127.0.0.1:161:161/udp"],
            "port 161 is published but not configured",
        ),
        (["127.0.0.1:6343:6344/udp"], "ports 6343 published as 6344 inside"),
        ([], "port 6343 is configured but not published"),
    ],
)
def test_the_sflow_check_names_the_port(entries: list[str], problem: str) -> None:
    assert problem in sflow_port_problems(entries, [6343])


def test_an_override_for_ports_that_are_not_contiguous() -> None:
    """The README's override example: two host ports onto the one the service listens on."""
    entries = ["192.0.2.5:6343:6343/udp", "192.0.2.5:2055:6343/udp"]
    assert sflow_port_problems(entries, [6343], override=True) == []
    assert "port 2055 is published but not configured" in sflow_port_problems(entries, [6343])
    wrong = ["192.0.2.5:2055:2055/udp", "192.0.2.5:6343:6343/tcp"]
    problems = sflow_port_problems(wrong, [6343], override=True)
    assert "port 2055 is a target but not configured" in problems
    assert "port 6343 is published as TCP" in problems


def test_lab_generator_shares_lab_sw_01_namespace_and_targets_the_receiver() -> None:
    lab = load("docker-compose.lab.yml")["services"]
    assert lab["lab-sflow"]["network_mode"] == "service:lab-sw-01"
    assert interpolate(lab["lab-sflow"]["environment"]["SFLOW_GEN_TARGET"], {}) == "sflow:6343"
    assert "netscanner-lab" in lab["sflow"]["networks"]
    services = environment(COMPOSE_FILES, REQUIRED)
    assert (
        services["api"]["NETSCANNER_SFLOW_INTERVAL"]
        == services["sflow"]["NETSCANNER_SFLOW_INTERVAL"]
        == "60"
    )


def test_the_check_detects_a_published_port_and_the_host_network() -> None:
    sample = yaml.safe_load(
        """
        x-agent: &agent
          ports: ["161:161/udp"]
        services:
          web: {ports: ["127.0.0.1:8080:8080"]}
          api: {ports: ["8000:8000"]}
          collector: {network_mode: host}
          agent: *agent
        """
    )
    offending = sorted(
        ".".join(p)
        for p, v in host_exposure(sample)
        if p not in ALLOWED and (p, v) not in SHARED_NAMESPACES
    )
    assert offending == [
        "services.agent.ports",
        "services.api.ports",
        "services.collector.network_mode",
        "x-agent.ports",
    ]


# --- NetFlow v5 ports (add-netflow-v5-input D1, D5) ---------------------------------


def flow_port_problems(
    entries: list[str],
    sflow: list[int],
    netflow: list[int],
    assigned: list[int],
    *,
    override: bool = False,
) -> list[str]:
    """The sFlow rules on both port settings, no port in both, and every port with an
    exporter assignment published one to one: with its own number, from one host port."""
    problems = [
        f"port {p} is in both NETSCANNER_SFLOW_PORTS and NETSCANNER_NETFLOW_PORTS"
        for p in sorted(set(sflow) & set(netflow))
    ]
    problems += sflow_port_problems(entries, sorted({*sflow, *netflow}), override=override)
    onto: dict[int, list[int]] = {}
    for entry in entries:
        m = PORT_ENTRY.match(entry)
        if m is None:
            continue
        published, target = expand(m["published"]), expand(m["target"])
        if len(target) == 1:
            target = target * len(published)
        for host, inside in zip(published, target, strict=False):
            onto.setdefault(inside, []).append(host)
    for port in assigned:
        hosts = onto.get(port, [])
        if hosts and hosts != [port]:
            problems.append(f"assigned port {port} must be published one to one")
    return problems


def test_both_settings_published_by_default() -> None:
    entries = published_sflow(REQUIRED)
    assert entries == ["127.0.0.1:6343:6343/udp", "127.0.0.1:2055:2055/udp"]
    assert flow_port_problems(entries, [6343], [2055], []) == []
    services = environment(("docker-compose.yml",), REQUIRED)
    for name in ("sflow", "api"):
        assert services[name]["NETSCANNER_NETFLOW_PORTS"] == "2055"
        assert services[name]["NETSCANNER_NETFLOW_ACTIVE_TIMEOUT"] == "1800"
        assert services[name]["NETSCANNER_NETFLOW_EXPORTERS"] == ""


def test_other_netflow_ports() -> None:
    env = {**REQUIRED, "NETSCANNER_SFLOW_PORTS": "2055", "NETSCANNER_NETFLOW_PORTS": "9995"}
    entries = published_sflow(env)
    assert flow_port_problems(entries, [2055], [9995], [9995]) == []


def test_a_port_in_both_settings() -> None:
    env = {**REQUIRED, "NETSCANNER_SFLOW_PORTS": "6343-6344", "NETSCANNER_NETFLOW_PORTS": "6344"}
    problems = flow_port_problems(published_sflow(env), [6343, 6344], [6344], [])
    assert "port 6344 is in both NETSCANNER_SFLOW_PORTS and NETSCANNER_NETFLOW_PORTS" in problems


def test_the_readme_override_keeps_netflow_one_to_one() -> None:
    entries = ["192.0.2.5:6343:6343/udp", "192.0.2.5:6400:6343/udp", "192.0.2.5:2055:2055/udp"]
    assert flow_port_problems(entries, [6343], [2055], [2055], override=True) == []


@pytest.mark.parametrize(
    "entries",
    [
        ["192.0.2.5:6343:6343/udp", "192.0.2.5:2056:2055/udp"],
        ["192.0.2.5:6343:6343/udp", "192.0.2.5:2055:2055/udp", "192.0.2.5:2056:2055/udp"],
    ],
)
def test_an_assigned_port_mapped_onto_another(entries: list[str]) -> None:
    problems = flow_port_problems(entries, [6343], [2055], [2055], override=True)
    assert "assigned port 2055 must be published one to one" in problems


def test_lab_netflow_generator_shares_lab_srx_01_namespace() -> None:
    lab = load("docker-compose.lab.yml")["services"]
    generator = lab["lab-netflow"]
    assert generator["network_mode"] == "service:lab-srx-01"
    assert generator["image"] == lab["lab-sflow"]["image"]
    assert generator["command"] == ["python", "netflow.py", "send"]
    env = generator["environment"]
    assert interpolate(env["NETFLOW_GEN_TARGET"], {}) == "sflow:2055"
    assert interpolate(env["NETFLOW_GEN_SECOND_TARGET"], {}) == "sflow:6343"
    services = environment(COMPOSE_FILES, REQUIRED)
    for name in ("sflow", "api"):
        assert services[name]["NETSCANNER_NETFLOW_EXPORTERS"] == "2055=10.99.0.13"
        assert services[name]["NETSCANNER_NETFLOW_SOURCE_ATTRIBUTION"] == "true"
        assert services[name]["NETSCANNER_NETFLOW_ACTIVE_TIMEOUT"] == "60"
