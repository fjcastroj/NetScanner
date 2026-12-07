# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Automated stack test (design D13): build and run the whole Compose stack.

Uses throwaway random secrets, its own Compose project name and a free host
port, so it never touches a stack already running. The stack and its volumes
are removed at the end, even when a check fails.

The stack runs with the lab override file, as the snmp-lab spec delivers it
(``-f docker-compose.yml -f docker-compose.lab.yml``), and ends with the
authentication sequence of add-admin-authentication (task 7.1) through the
web port: the protected routes answer 401, the administrator is created
with ``--password-stdin``, login, the cross-site check, a lab discovery with
the four lab devices in the list, logout, and 401 again.

add-sflow-analysis (task 6.2): ``sflow`` is healthy and publishes only its
configured UDP port (a free one); stopping it leaves health at 200; after the
lab discovery, the synthetic sFlow of ``lab-sflow`` gives interface usage of
``lab-sw-01``, the pattern's top sender first, and accepted datagrams.

add-netflow-v5-input (task 10.1): ``sflow`` also publishes its NetFlow port (a
free one); the synthetic NetFlow of ``lab-netflow`` gives NetFlow interface
usage of ``srx-01`` with counted parts marked observed, attributed by the
assigned NetFlow port and, for the probe stream sent to the sFlow port, by its
source address; the port assignment resolves to ``srx-01``, the withheld
datagrams show as lost flows, and the sFlow of ``lab-sw-01`` is still there.

add-host-location (task 10.1): after the lab discovery, an IP search of a
``lab-sw-01`` host gives a ``direct`` location on its access port; a host
learned only on the uplink gives a ``probable`` location with reason
``only_infrastructure_ports`` on ``ge-0/0/23``, which needs the
``ifStackTable`` translation of ``ge-0/0/23.0``; ``lab-sw-02``'s hosts show
``dot1qTpFdbTable`` as ``empty`` and ``dot1dTpFdbTable`` as ``ok``. At the end,
none of the host MAC or IP addresses used appears, in any common form, in the
logs of ``api``, ``collector``, ``web`` and ``db`` (PostgreSQL).

Usage: python scripts/stack_test.py
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DB_USER = "netscanner"
DB_NAME = "netscanner"
HEALTH_OK = {"status": "ok", "database": "ok"}
HEALTH_DEGRADED = {"status": "degraded", "database": "unavailable"}
RECOVERY_SECONDS = 30
MARKER_TABLE = "stack_test_marker"
COMPOSE_FILES = ("docker-compose.yml", "docker-compose.lab.yml")
# Lab data only (lab/manifest.yaml): the lab community and addresses.
LAB_COMMUNITY = "netscanner-lab"
LAB_SETTINGS = {
    "seeds": ["10.99.0.13", "10.99.0.2", "10.99.0.9"],
    "allowed_ranges": ["10.99.0.0/24"],
    "exclusions": [],
    "max_depth": 1,
    "follow_ip_mac": False,
    "max_candidates": 4096,
    "max_devices": 256,
    "max_datagrams": 50000,
}
LAB_DEVICES = {"10.99.0.13", "10.99.0.2", "10.99.0.3", "10.99.0.4"}
# lab-sw-01's LLDP neighbours (add-device-neighbors, add-topology-view): six, of which
# srx-01, lab-sw-02 and lab-sw-03 are in the inventory; the others are lab-ap-01,
# lab-ph-01 and lab-cam-01.
LAB_SW1 = "10.99.0.2"
LAB_SW2 = "10.99.0.3"
LAB_SW3 = "10.99.0.4"  # add-topology-view: confirmed link with lab-sw-01, four phones
# add-host-location: an access port of lab-sw-01 and its uplink, where bridge port 24
# points to the logical unit ge-0/0/23.0 and the stack translation gives ge-0/0/23.
HOST_ACCESS_PORT = "ge-0/0/1"
HOST_UPLINK = "ge-0/0/23"
HOST_LOG_SERVICES = ("api", "collector", "web", "db")
# PostgreSQL log settings of docker-compose.yml (add-host-location D10).
DB_LOG_SETTINGS = {
    "log_statement": "none",
    "log_min_error_statement": "panic",
    "log_error_verbosity": "terse",
    "log_parameter_max_length": "0",
    "log_parameter_max_length_on_error": "0",
    "log_min_duration_statement": "-1",
}
DB_PROBE_MAC = "00:00:5e:00:53:fe"  # RFC 7042 documentation address
LAB_SW1_NEIGHBOURS = 6
LAB_LINKED = ("10.99.0.13", "10.99.0.3", "10.99.0.4")
# lab-ph-01's chassis id has subtype networkAddress (fix-lldp-binary-identifiers).
LAB_PHONE_CHASSIS = "10.99.0.9"
STACK_ADMIN = "stack-admin"
SESSION_COOKIE = "netscanner_session"
RUN_SECONDS = 180
# Polling in the lab (add-interface-polling 8.1): two moving 64-bit counters of
# lab-sw-01 and the 32-bit counter of lab-sw-02 that wraps (lab/README.md).
POLLED = {"10.99.0.2": (524, 525), "10.99.0.3": (1,)}
MONITOR_KEYS = (
    "NETSCANNER_MONITOR_INTERVAL",
    "NETSCANNER_MONITOR_MAX_INTERFACES",
    "NETSCANNER_MONITOR_MAX_VARBINDS",
    "NETSCANNER_MONITOR_MAX_DATAGRAMS",
    "NETSCANNER_MONITOR_RETENTION",
)
POLL_SECONDS = 360
# Synthetic sFlow of the lab (add-sflow-analysis D11, lab/manifest.yaml).
SFLOW_INTERFACE = 524  # every sampled frame enters lab-sw-01 here
SFLOW_TOP_SENDER = "192.0.2.10"
SFLOW_INTERVALS = 2
SFLOW_SECONDS = 420
# Synthetic NetFlow v5 of the lab (add-netflow-v5-input D13, lab/manifest.yaml).
LAB_SRX = "10.99.0.13"
NETFLOW_INTERFACE = 509  # every flow enters srx-01 here
NETFLOW_SECONDS = 480


class StackTestError(Exception):
    pass


def free_port(kind: int = socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def step(message: str) -> None:
    print(f"==> {message}", flush=True)


class Stack:
    def __init__(
        self, project: str, env_file: Path, port: int, sflow_port: int = 0, netflow_port: int = 0
    ) -> None:
        self.project = project
        self.env_file = env_file
        self.port = port
        self.sflow_port = sflow_port
        self.netflow_port = netflow_port
        self.base_url = f"http://127.0.0.1:{port}"
        self.cookie: str | None = None  # the session token, kept as a browser would
        self.health_url = f"{self.base_url}/api/health"

    def compose(
        self, *args: str, check: bool = True, capture: bool = False, input: str | None = None
    ) -> str:
        cmd = [
            "docker", "compose", "--progress", "quiet",
            "--project-name", self.project,
            "--project-directory", str(ROOT),
            "--env-file", str(self.env_file),
            *(arg for name in COMPOSE_FILES for arg in ("-f", str(ROOT / name))),
            *args,
        ]  # fmt: skip
        result = subprocess.run(
            cmd,
            cwd=ROOT,
            text=True,
            capture_output=capture,
            input=input,
            check=False,
            env={k: v for k, v in os.environ.items() if not k.startswith("NETSCANNER_")},
        )
        if check and result.returncode != 0:
            detail = (result.stderr or "").strip() if capture else ""
            raise StackTestError(f"`docker compose {' '.join(args)}` failed. {detail}")
        return result.stdout or ""

    def up(self, *extra: str) -> None:
        self.compose("up", "-d", "--wait", "--wait-timeout", "300", *extra)

    def health(self) -> tuple[int, dict | None]:
        try:
            with urllib.request.urlopen(self.health_url, timeout=5) as resp:  # noqa: S310
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            body = exc.read()
            try:
                return exc.code, json.loads(body)
            except ValueError:
                return exc.code, None
        except (urllib.error.URLError, OSError):
            return 0, None

    def api(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        header: bool = True,
        origin: str | None = None,
        extra: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        """A JSON request through the web port, with the session cookie if there is one.

        Like the web interface, it sends X-NetScanner-Request: 1 unless
        header is false (add-admin-authentication D6).
        """
        data = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if header:
            headers["X-NetScanner-Request"] = "1"
        if origin is not None:
            headers["Origin"] = origin
        if self.cookie is not None:
            headers["Cookie"] = f"{SESSION_COOKIE}={self.cookie}"
        headers.update(extra or {})
        req = urllib.request.Request(  # noqa: S310 - local test URL
            self.base_url + path, data=data, method=method, headers=headers
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
                self._keep_cookie(resp.headers.get_all("Set-Cookie") or [])
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read())
            except ValueError:
                return exc.code, {}

    def _keep_cookie(self, set_cookies: list[str]) -> None:
        for value in set_cookies:
            name, _, rest = value.partition("=")
            if name.strip() != SESSION_COOKIE:
                continue
            token = rest.split(";", 1)[0].strip().strip('"')
            self.cookie = token or None

    def login(self, password: str) -> int:
        status, _ = self.api(
            "POST", "/api/auth/login", {"username": STACK_ADMIN, "password": password}
        )
        return status

    def wait_health(self, status: int, body: dict, timeout: float) -> float:
        start = time.monotonic()
        last: tuple[int, dict | None] = (0, None)
        while time.monotonic() - start < timeout:
            last = self.health()
            if last == (status, body):
                return time.monotonic() - start
            time.sleep(1)
        raise StackTestError(f"health did not become {status} {body} within {timeout} s: {last}")

    def services(self) -> list[dict]:
        out = self.compose("ps", "--all", "--format", "json", capture=True)
        out = out.strip()
        if out.startswith("["):
            return json.loads(out)
        return [json.loads(line) for line in out.splitlines() if line.strip()]

    def container_id(self, service: str) -> str:
        return self.compose("ps", "--all", "-q", service, capture=True).strip()

    def inspect(self, service: str, template: str) -> str:
        cid = self.container_id(service)
        result = subprocess.run(
            ["docker", "inspect", "--format", template, cid],
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout.strip()

    def wait_service_health(self, service: str, timeout: float = 120) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.inspect(service, "{{.State.Health.Status}}") == "healthy":
                return
            time.sleep(1)
        raise StackTestError(f"{service} did not become healthy")

    def config(self, files: tuple[str, ...], extra: dict[str, str]) -> dict:
        """``docker compose config`` of these files with the stack's env plus ``extra``."""
        env_file = self.env_file.with_name("config.env")
        lines = self.env_file.read_text(encoding="utf-8").splitlines()
        lines += [f"{key}={value}" for key, value in extra.items()]
        env_file.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        cmd = [
            "docker", "compose", "--project-name", self.project,
            "--project-directory", str(ROOT), "--env-file", str(env_file),
            *(arg for name in files for arg in ("-f", str(ROOT / name))),
            "config", "--format", "json",
        ]  # fmt: skip
        result = subprocess.run(
            cmd,
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
            env={k: v for k, v in os.environ.items() if not k.startswith("NETSCANNER_")},
        )
        if result.returncode != 0:
            raise StackTestError("`docker compose config` failed")
        return json.loads(result.stdout)

    def psql(self, sql: str) -> str:
        return self.compose(
            "exec", "-T", "db",
            "psql", "-U", DB_USER, "-d", DB_NAME, "-v", "ON_ERROR_STOP=1", "-tAc", sql,
            capture=True,
        ).strip()  # fmt: skip


def port_unpublished(output: str) -> bool:
    """Whether `docker compose port` output means the port is not published.

    Compose versions differ: nothing at all, or an address with port 0
    (":0", "0.0.0.0:0", "[::]:0"). Any other port is a published one.
    """
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    return all(line.rpartition(":")[2] == "0" for line in lines)


def check(condition: bool, message: str) -> None:
    if not condition:
        raise StackTestError(message)
    print(f"    ok: {message}", flush=True)


def run_checks(stack: Stack) -> None:
    step("building and starting the stack")
    stack.up("--build")

    step("all services running and healthy; migrate exited successfully")
    by_name = {s["Service"]: s for s in stack.services()}
    for name in ("db", "api", "collector", "sflow", "web"):
        state = by_name.get(name, {})
        check(
            state.get("State") == "running" and state.get("Health") == "healthy",
            f"{name} is running and healthy",
        )
    migrate = by_name.get("migrate", {})
    check(
        migrate.get("State") == "exited" and migrate.get("ExitCode") == 0,
        "migrate exited with code 0",
    )

    step("health through the web port")
    check(stack.health() == (200, HEALTH_OK), f"GET {stack.health_url} is 200 ok")

    check(by_name.get("lab-sflow", {}).get("State") == "running", "lab-sflow is running")
    check(by_name.get("lab-netflow", {}).get("State") == "running", "lab-netflow is running")

    step("only web publishes a TCP port and sflow its UDP port; containers are not root")
    for name, svc in by_name.items():
        published = sorted(
            {(p["PublishedPort"], p.get("Protocol")) for p in svc.get("Publishers") or []
             if p.get("PublishedPort")}
        )  # fmt: skip
        if name == "web":
            check(published == [(stack.port, "tcp")], "web on the test port")
        elif name == "sflow":
            expected = sorted([(stack.sflow_port, "udp"), (stack.netflow_port, "udp")])
            check(
                published == expected,
                f"sflow publishes only UDP {stack.sflow_port} and {stack.netflow_port}"
                f" (found {published})",
            )
        else:
            check(not published, f"{name} publishes no host port")
    for name, port in (("db", "5432"), ("api", "8000")):
        mapped = stack.compose("port", name, port, check=False, capture=True)
        check(
            port_unpublished(mapped),
            f"`docker compose port {name} {port}` publishes nothing (output: {mapped.strip()!r})",
        )
    for name in ("db", "api", "collector", "sflow", "web"):
        uid = stack.compose("exec", "-T", name, "id", "-u", capture=True).strip()
        check(uid not in ("", "0"), f"{name} runs as uid {uid}")

    step("collector stopped: API keeps answering")
    stack.compose("stop", "collector")
    check(stack.health() == (200, HEALTH_OK), "health still 200 without the collector")
    stack.compose("start", "collector")
    stack.wait_service_health("collector")

    step("sflow stopped: API keeps answering")
    stack.compose("stop", "sflow")
    check(stack.health() == (200, HEALTH_OK), "health still 200 without the sFlow receiver")
    stack.compose("start", "sflow")
    stack.wait_service_health("sflow")

    step("api restarted: collector keeps running, web reaches the new api")
    collector_started = stack.inspect("collector", "{{.State.StartedAt}}")
    stack.compose("restart", "api")
    stack.wait_health(200, HEALTH_OK, timeout=60)
    print("    ok: health 200 through web after the api restart", flush=True)
    check(
        stack.inspect("collector", "{{.State.StartedAt}}") == collector_started,
        "collector was not restarted",
    )
    stack.wait_service_health("api")

    step("database outage: health 503, then 200 again without restarting api")
    api_started = stack.inspect("api", "{{.State.StartedAt}}")
    stack.compose("stop", "db")
    stack.wait_health(503, HEALTH_DEGRADED, timeout=30)
    print("    ok: health 503 degraded while the database is down", flush=True)
    stack.compose("start", "db")
    stack.wait_service_health("db")
    took = stack.wait_health(200, HEALTH_OK, timeout=RECOVERY_SECONDS)
    print(f"    ok: health back to 200 {took:.0f} s after db was healthy", flush=True)
    check(stack.inspect("api", "{{.State.StartedAt}}") == api_started, "api was not restarted")
    check(stack.inspect("collector", "{{.State.Running}}") == "true", "collector still running")
    stack.wait_service_health("collector")

    step("data survives down / up without -v")
    marker = secrets.token_hex(8)
    stack.psql(
        f"CREATE TABLE {MARKER_TABLE} (value text); INSERT INTO {MARKER_TABLE} VALUES ('{marker}')"  # noqa: S608
    )  # constant table name and a hex token
    stack.compose("down")
    stack.up()
    stored = stack.psql(f"SELECT value FROM {MARKER_TABLE}")  # noqa: S608 - constant
    check(stored == marker, "marker row preserved")
    stack.psql(f"DROP TABLE {MARKER_TABLE}")
    check(stack.health() == (200, HEALTH_OK), "health 200 after restart")

    monitor_settings(stack)
    authenticated_lab_discovery(stack)


def monitor_settings(stack: Stack) -> None:
    """api and collector get the same NETSCANNER_MONITOR_* values, as Compose resolves them."""
    step("polling settings in api and collector")

    def both(document: dict) -> tuple[dict, dict]:
        envs = [document["services"][s].get("environment") or {} for s in ("api", "collector")]
        return tuple({key: str(env.get(key)) for key in MONITOR_KEYS} for env in envs)  # type: ignore[return-value]

    chosen = {
        "NETSCANNER_MONITOR_INTERVAL": "120",
        "NETSCANNER_MONITOR_MAX_INTERFACES": "7",
        "NETSCANNER_MONITOR_MAX_VARBINDS": "17",
        "NETSCANNER_MONITOR_MAX_DATAGRAMS": "500",
        "NETSCANNER_MONITOR_RETENTION": "P3D",
    }
    api, collector = both(stack.config(("docker-compose.yml",), chosen))
    check(api == collector == chosen, "values other than the defaults reach both services alike")
    api, collector = both(stack.config(COMPOSE_FILES, {}))
    check(
        api == collector and api["NETSCANNER_MONITOR_INTERVAL"] == "60",
        "with the lab override both services poll every 60 s",
    )


# Settings, credential, run and inventory routes: 401 without a session.
PROTECTED = (
    ("GET", "/api/settings/discovery", None),
    ("PUT", "/api/settings/discovery", LAB_SETTINGS),
    ("GET", "/api/settings/credential", None),
    ("PUT", "/api/settings/credential", {"version": "2c", "community": LAB_COMMUNITY}),
    ("GET", "/api/runs", None),
    ("POST", "/api/runs", None),
    ("GET", "/api/devices", None),
    ("GET", "/api/devices/1/neighbors", None),
    ("GET", "/api/topology", None),
    ("GET", "/api/traffic/status", None),
    ("GET", "/api/auth/session", None),
)


def all_protected_refused(stack: Stack, when: str) -> None:
    codes = {f"{m} {p}": stack.api(m, p, b)[0] for m, p, b in PROTECTED}
    check(set(codes.values()) == {401}, f"{len(codes)} protected routes answer 401 {when}")


def authenticated_lab_discovery(stack: Stack) -> None:
    step("authentication through the web port")
    status, body = stack.api("GET", "/api/status")
    check(
        status == 200 and body == {"authentication": True, "admin_exists": False},
        "status reports authentication and no administrator yet",
    )
    all_protected_refused(stack, "before the administrator exists")
    password = secrets.token_urlsafe(24)  # throwaway, never printed
    out = stack.compose(
        "run", "--rm", "-T", "api",
        "python", "-m", "netscanner.admin", "create", "--username", STACK_ADMIN,
        "--password-stdin",
        capture=True, input=password + "\n",
    )  # fmt: skip
    check(password not in out, f"administrator {STACK_ADMIN} created with --password-stdin")
    check(stack.api("GET", "/api/status")[1].get("admin_exists") is True, "status: admin exists")
    all_protected_refused(stack, "before login")
    check(stack.login(password + "x") == 401, "a wrong password answers 401")
    logged_in = stack.login(password) == 200 and stack.cookie is not None
    check(logged_in, "login sets the session cookie")

    step("cross-site check through the web port")
    cross_site = {
        "missing header": stack.api(
            "PUT", "/api/settings/discovery", LAB_SETTINGS, header=False
        )[0],
        "other Origin": stack.api(
            "PUT", "/api/settings/discovery", LAB_SETTINGS, origin="https://evil.example"
        )[0],
        "forged forwarded host": stack.api(
            "PUT", "/api/settings/discovery", LAB_SETTINGS,
            origin="http://evil.example", extra={"X-Forwarded-Host": "evil.example"},
        )[0],
    }  # fmt: skip
    check(set(cross_site.values()) == {403}, f"cross-site requests refused: {cross_site}")
    status, _ = stack.api(
        "PUT", "/api/settings/discovery", LAB_SETTINGS, origin=f"http://127.0.0.1:{stack.port}"
    )
    check(status == 200, "same-origin request with the header accepted: discovery settings saved")

    step("lab discovery after login")
    status, body = stack.api(
        "PUT", "/api/settings/credential", {"version": "2c", "community": LAB_COMMUNITY}
    )
    check(status == 200 and body.get("usable") is True, "credential saved and usable")
    check(LAB_COMMUNITY not in json.dumps(body), "credential response has no secret")
    status, run = stack.api("POST", "/api/runs")
    check(status == 201 and run.get("status") == "pending", f"run {run.get('id')} created")
    status, _ = stack.api("POST", "/api/runs")
    check(status == 409, "a second run is refused while the first is active")
    started = time.monotonic()
    while time.monotonic() - started < RUN_SECONDS:
        status, run = stack.api("GET", f"/api/runs/{run['id']}")
        if run.get("status") not in ("pending", "running"):
            break
        time.sleep(2)
    took = time.monotonic() - started
    progress = run.get("progress") or {}
    check(run.get("status") == "completed", f"run completed in {took:.0f} s")
    check(
        progress.get("reasons") == {"no_response": 1, "out_of_scope": 1},
        f"candidates per reason {progress.get('reasons')}",
    )
    status, devices = stack.api("GET", "/api/devices")
    addresses = {d.get("management_address") for d in devices.get("items", [])}
    check(
        status == 200 and devices.get("total") == len(LAB_DEVICES) and addresses == LAB_DEVICES,
        f"the device list returns the four lab devices (total {devices.get('total')},"
        f" management addresses {sorted(str(a) for a in addresses)})",
    )
    summary = (run.get("report") or {}).get("summary") or {}
    print(
        f"    lab run: {progress.get('candidates')} candidates, {progress.get('devices')} "
        f"devices, {progress.get('queries')} queries, {summary.get('reported_datagrams')} "
        f"datagrams, limits reached {summary.get('limits_reached')}",
        flush=True,
    )
    device_ids = {d["management_address"]: d["id"] for d in devices["items"]}
    lab_neighbours(stack, device_ids)
    lab_topology(stack, device_ids)
    used = lab_hosts(stack, device_ids)
    lab_polling(stack, device_ids)
    lab_traffic(stack, device_ids)
    lab_netflow(stack, device_ids)
    used.append(db_log_probe(stack))
    host_logs(stack, used)

    step("logout")
    old = stack.cookie
    status, _ = stack.api("POST", "/api/auth/logout")
    check(status == 200 and stack.cookie is None, "logout clears the session cookie")
    all_protected_refused(stack, "after logout")
    stack.cookie = old
    check(stack.api("GET", "/api/devices")[0] == 401, "the old session token is refused")
    stack.cookie = None


def linked_neighbours(body: dict) -> dict[str, list[int]]:
    """Remote system name -> ids of the devices each linked neighbour points to."""
    linked = {}
    for item in body.get("items", []):
        match = item.get("match") or {}
        if match.get("status") != "linked":
            continue
        entry = ((item.get("groups") or {}).get("entry") or {}).get("fields") or {}
        name = (entry.get("remote_sys_name") or {}).get("value")
        linked[name] = [d.get("id") for d in match.get("devices", [])]
    return linked


def lab_neighbours(stack: Stack, device_ids: dict[str, int]) -> None:
    """add-device-neighbors 6.1: lab-sw-01's neighbours through the web port."""
    step("neighbours of lab-sw-01")
    status, body = stack.api("GET", f"/api/devices/{device_ids[LAB_SW1]}/neighbors")
    check(status == 200, "neighbours of lab-sw-01 read")
    items = body.get("items", [])
    check(len(items) == LAB_SW1_NEIGHBOURS, f"lab-sw-01 has {len(items)} LLDP neighbours")
    linked = sorted(i for ids in linked_neighbours(body).values() for i in ids)
    expected = sorted(device_ids[a] for a in LAB_LINKED)
    check(linked == expected, "srx-01, lab-sw-02 and lab-sw-03 are its linked neighbours")
    chassis = neighbour_chassis(body, "lab-ph-01")
    check(
        chassis == (LAB_PHONE_CHASSIS, "networkAddress"),
        f"lab-ph-01's network-address chassis id read as an address: {chassis}",
    )
    check(stack.api("GET", "/api/devices/999999/neighbors")[0] == 404, "unknown device: 404")


def neighbour_chassis(body: dict, name: str) -> tuple[object, object] | None:
    """Chassis id value and subtype name of the neighbour with that system name."""
    for item in body.get("items", []):
        fields = ((item.get("groups") or {}).get("entry") or {}).get("fields") or {}
        if (fields.get("remote_sys_name") or {}).get("value") == name:
            value = (fields.get("remote_chassis_id") or {}).get("value")
            return value, item.get("chassis_subtype_name")
    return None


def topology_summary(body: dict) -> dict[str, object]:
    """What the stack test checks of GET /api/topology: managed devices, the
    confirmed links as pairs of device ids, and the groups as (device, kind, size)."""
    nodes = body.get("nodes", [])
    devices = {n["id"]: n.get("device_id") for n in nodes if n.get("kind") == "managed"}
    confirmed = sorted(
        sorted(devices.get(end["node"]) for end in link.get("ends", []))
        for link in body.get("links", [])
        if link.get("class") == "confirmed"
    )
    groups = sorted(
        (g.get("device_id"), g.get("kind"), len(g.get("members", [])))
        for g in body.get("groups", [])
    )
    isolated = sorted(n.get("device_id") for n in nodes if n.get("isolated"))
    return {
        "managed": sorted(devices.values()),
        "confirmed": confirmed,
        "groups": groups,
        "isolated": isolated,
    }


def lab_topology(stack: Stack, device_ids: dict[str, int]) -> None:
    """add-topology-view 6.1: the topology of the lab through the web port."""
    step("topology of the lab")
    status, body = stack.api("GET", "/api/topology")
    check(status == 200, "topology read")
    summary = topology_summary(body)
    check(
        summary["managed"] == sorted(device_ids[a] for a in LAB_DEVICES),
        f"the four lab devices are managed nodes: {summary['managed']}",
    )
    sw1, sw3 = device_ids[LAB_SW1], device_ids[LAB_SW3]
    check(
        summary["confirmed"] == [sorted([sw1, sw3])],
        f"one confirmed link, lab-sw-01 to lab-sw-03: {summary['confirmed']}",
    )
    check(
        summary["groups"] == [(sw3, "telephone", 4)],
        f"one group of four phones on lab-sw-03: {summary['groups']}",
    )
    check(summary["isolated"] == [], "no lab device is isolated after the full run")


def port_hosts(view: dict, port: str) -> list[dict]:
    """The hosts listed on one port of GET /api/devices/{id}/hosts."""
    for item in view.get("ports", []):
        if item.get("name") == port:
            return list(item.get("hosts", []))
    return []


def location_summary(item: dict) -> dict[str, object]:
    """Kind, origin, reason and candidate ports (device id, port) of a host location."""
    location = item.get("location") or {}
    return {
        "kind": location.get("kind"),
        "origin": location.get("origin"),
        "reason": location.get("reason"),
        "ports": sorted(
            (c.get("device_id"), c.get("port_name")) for c in location.get("candidates", [])
        ),
    }


def table_outcomes(view: dict) -> dict[str, str | None]:
    """Outcome of each forwarding table of GET /api/devices/{id}/hosts (None: never queried)."""
    return {
        name: (state or {}).get("outcome") for name, state in (view.get("tables") or {}).items()
    }


def address_patterns(values: list[str]) -> list[re.Pattern[str]]:
    """Patterns for the host addresses used, in the forms a log could hold them.

    A MAC address in colon, hyphen, dotted and bare form, in either case; an
    IP address as a whole token, so 192.0.2.20 does not match 192.0.2.204.
    """
    patterns = []
    for value in values:
        digits = re.sub(r"[^0-9a-fA-F]", "", value)
        if ":" in value and len(digits) == 12 and value.count(":") == 5:
            pairs = [digits[i : i + 2] for i in range(0, 12, 2)]
            quads = [digits[i : i + 4] for i in range(0, 12, 4)]
            forms = (":".join(pairs), "-".join(pairs), ".".join(quads), digits)
            patterns += [re.compile(re.escape(f), re.IGNORECASE) for f in forms]
        else:
            patterns.append(
                re.compile(
                    rf"(?<![0-9A-Fa-f:.]){re.escape(value)}(?![0-9A-Fa-f]|\.\d)", re.IGNORECASE
                )
            )
    return patterns


def leaked(text: str, values: list[str]) -> list[str]:
    """The values of ``values`` found in ``text`` in any form of address_patterns."""
    return [v for v in values if any(p.search(text) for p in address_patterns([v]))]


def lab_hosts(stack: Stack, device_ids: dict[str, int]) -> list[str]:
    """add-host-location 10.1: host locations through the web port; the addresses used."""
    step("end hosts of the lab")
    sw1, sw2 = device_ids[LAB_SW1], device_ids[LAB_SW2]
    status, view = stack.api("GET", f"/api/devices/{sw1}/hosts")
    check(status == 200, "hosts per port of lab-sw-01 read")
    used: list[str] = []

    access = [h for h in port_hosts(view, HOST_ACCESS_PORT) if h.get("addresses")]
    check(bool(access), f"lab-sw-01 {HOST_ACCESS_PORT} lists a host with an IP address")
    address = access[0]["addresses"][0]
    used += [access[0]["mac"], address]
    status, found = stack.api("POST", "/api/hosts/search", {"query": address})
    items = found.get("items", [])
    summary = location_summary(items[0]) if items else {}
    check(
        status == 200 and found.get("total") == 1
        and summary == {"kind": "direct", "origin": "inferred", "reason": "single_access_port",
                        "ports": [(sw1, HOST_ACCESS_PORT)]},
        f"an IP search gives a direct location on {HOST_ACCESS_PORT}: {summary}",
    )  # fmt: skip
    observed = {a.get("origin") for a in items[0].get("addresses", [])} if items else set()
    check(observed == {"observed"}, "its IP addresses are observed")

    uplink = port_hosts(view, HOST_UPLINK)
    check(bool(uplink), f"lab-sw-01 {HOST_UPLINK} lists hosts after the stack translation")
    expected = {"kind": "probable", "origin": "inferred",
                "reason": "only_infrastructure_ports", "ports": [(sw1, HOST_UPLINK)]}  # fmt: skip
    only_uplink = None
    for host in uplink:
        status, found = stack.api("POST", "/api/hosts/search", {"query": host["mac"]})
        items = found.get("items", [])
        if status == 200 and items and location_summary(items[0]) == expected:
            only_uplink = host
            break
    check(
        only_uplink is not None,
        f"a host learned only on the uplink is probable on {HOST_UPLINK},"
        " reason only_infrastructure_ports",
    )
    used.append(only_uplink["mac"])  # type: ignore[index]
    used += list(only_uplink.get("addresses", []))  # type: ignore[union-attr]
    status, detail = stack.api("POST", "/api/hosts/detail", {"mac": only_uplink["mac"]})  # type: ignore[index]
    ports = sorted({s.get("port") for s in detail.get("sightings", [])})
    check(status == 200 and ports == [HOST_UPLINK], f"its detail sightings are on {ports}")

    status, view2 = stack.api("GET", f"/api/devices/{sw2}/hosts")
    outcomes = table_outcomes(view2)
    check(
        status == 200
        and outcomes.get("Q-BRIDGE-MIB::dot1qTpFdbTable") == "empty"
        and outcomes.get("BRIDGE-MIB::dot1dTpFdbTable") == "ok",
        f"lab-sw-02: dot1qTpFdbTable empty and dot1dTpFdbTable ok ({outcomes})",
    )
    check(stack.api("POST", "/api/hosts/search", {"query": "lab-sw-01"})[0] == 422,
          "a search that is not an address answers 422")  # fmt: skip
    print(f"    host checks used {len(used)} host addresses", flush=True)
    return used


def db_log_probe(stack: Stack) -> str:
    """The PostgreSQL log settings, and a unique violation on a documentation MAC
    address whose DETAIL (the key value) and statement must not be logged."""
    step("PostgreSQL logs no statement, parameter or key value")
    names = ", ".join(f"current_setting('{name}')" for name in DB_LOG_SETTINGS)
    values = stack.psql(f"SELECT concat_ws('|', {names})").split("|")
    settings = dict(zip(DB_LOG_SETTINGS, values, strict=False))
    check(settings == DB_LOG_SETTINGS, f"PostgreSQL log settings {settings}")
    insert = f"INSERT INTO stack_probe VALUES ('{DB_PROBE_MAC}')"  # noqa: S608 - constant
    out = stack.compose(
        "exec", "-T", "db", "psql", "-U", DB_USER, "-d", DB_NAME,
        "-c", "CREATE TEMP TABLE stack_probe (mac macaddr PRIMARY KEY)",
        "-c", insert, "-c", insert,
        check=False, capture=True,
    )  # fmt: skip
    check(out.split() == ["CREATE", "TABLE", "INSERT", "0", "1"], "the second insert failed")
    logs = stack.compose("logs", "--no-color", "db", capture=True)
    check(
        "stack_probe_pkey" in logs,
        "PostgreSQL logged the unique violation (primary message only)",
    )
    check(not leaked(logs, [DB_PROBE_MAC]), "the key value is not in the PostgreSQL log")
    return DB_PROBE_MAC


def host_logs(stack: Stack, used: list[str]) -> None:
    """add-host-location 10.1: no host address used reaches the service logs."""
    step("no host address in the logs of api, collector, web and db")
    logs = stack.compose("logs", "--no-color", *HOST_LOG_SERVICES, capture=True)
    check(bool(logs.strip()), f"logs of {', '.join(HOST_LOG_SERVICES)} read")
    found = leaked(logs, used)
    check(
        not found,
        f"none of the {len(used)} host addresses used is in the logs ({len(found)} found)",
    )


def lab_polling(stack: Stack, device_ids: dict[str, int]) -> None:
    """Task 8.1: monitor three lab interfaces through the web port and check their rates."""
    step("interface polling in the lab")
    selected: dict[int, str] = {}
    for address, if_indexes in POLLED.items():
        status, detail = stack.api("GET", f"/api/devices/{device_ids[address]}")
        check(status == 200, f"device detail of {address}")
        for item in detail.get("interfaces", []):
            if item.get("if_index") in if_indexes:
                status, _ = stack.api(
                    "PUT", f"/api/interfaces/{item['id']}/monitoring", {"monitored": True}
                )
                check(status == 200, f"{address} ifIndex {item['if_index']} selected")
                selected[item["id"]] = address
    check(len(selected) == 3, "three interfaces selected")

    # Two usable samples (D8: ok or partial) of the same active selection for every
    # interface. The lab switches have no discard counters, so their samples are partial.
    ids = ",".join(str(int(i)) for i in sorted(selected))  # integers from the API
    sql = (
        "SELECT count(*) FROM monitored_interfaces m WHERE m.ended_at IS NULL"  # noqa: S608 - integer ids only
        f" AND m.interface_id IN ({ids}) AND (SELECT count(*) FROM interface_samples s"
        " WHERE s.selection_id = m.id AND s.status IN ('ok', 'partial')) >= 2"
    )
    started = time.monotonic()
    while time.monotonic() - started < POLL_SECONDS and stack.psql(sql) != "3":
        time.sleep(5)
    check(
        stack.psql(sql) == "3",
        f"two samples of the same selection each after {time.monotonic() - started:.0f} s",
    )

    status, view = stack.api("GET", "/api/monitoring")
    check(status == 200, "monitoring list")
    items = {item["interface_id"]: item for item in view.get("items", [])}
    for interface_id, address in sorted(selected.items()):
        item = items[interface_id]
        rate = (item.get("latest_rates") or {}).get("in_octets") or {}
        flags = set(rate.get("flags") or [])
        name = f"{item.get('device_name')} {item.get('if_name') or item.get('if_descr')}"
        print(
            f"    {name}: {rate.get('bits_per_second')} bit/s, {rate.get('origin')},"
            f" {rate.get('method')}, flags {sorted(flags)}",
            flush=True,
        )
        if address == "10.99.0.2":
            check(
                item["status"] == "current"
                and rate.get("origin") == "observed"
                and (rate.get("bits_per_second") or 0) > 0,
                f"{name}: observed rate above zero",
            )
        else:
            check(
                item["status"] == "current"
                and rate.get("origin") == "inferred"
                and "unreliable" in flags
                and "above_speed" not in flags,
                f"{name}: inferred and unreliable, without above_speed",
            )


def traffic_range(minutes: int = 30) -> str:
    now = dt.datetime.now(dt.UTC)
    since = (now - dt.timedelta(minutes=minutes)).isoformat()
    until = (now + dt.timedelta(minutes=1)).isoformat()
    return urllib.parse.urlencode({"from": since, "to": until})


def traffic_summary(usage: dict, top: dict, status: dict, device_id: int) -> dict:
    """What the stack test checks of the traffic routes for one device."""
    device = next((d for d in usage.get("devices", []) if d.get("device_id") == device_id), {})
    item = next(
        (i for i in device.get("interfaces", []) if i.get("if_index") == SFLOW_INTERFACE), {}
    )
    estimate = item.get("in") or {}
    counters = [i["counter"] for i in item.get("intervals", []) if i.get("counter")]
    accepted = [a for a in status.get("accepted", []) if a.get("device_id") == device_id]
    return {
        "intervals": len(item.get("intervals", [])),
        "in_bytes": estimate.get("bytes", 0),
        "origin": estimate.get("origin"),
        "method": estimate.get("method"),
        "samples": estimate.get("samples", 0),
        "counter_origin": counters[-1]["in"].get("origin") if counters else None,
        "top_sender": (top.get("items") or [{}])[0].get("key"),
        "accepted": sum(a.get("datagrams", 0) for a in accepted),
        "agents": sorted({a.get("agent_address") for a in accepted}),
    }


def lab_traffic(stack: Stack, device_ids: dict[str, int]) -> None:
    """add-sflow-analysis 6.2: the synthetic sFlow of the lab through the web port."""
    step("synthetic sFlow of the lab")
    sw1 = device_ids[LAB_SW1]
    started = time.monotonic()
    summary: dict = {}
    while time.monotonic() - started < SFLOW_SECONDS:
        query = traffic_range()
        _, usage = stack.api("GET", f"/api/traffic/interfaces?{query}")
        _, top = stack.api("GET", f"/api/traffic/top?{query}&dimension=sender&device_id={sw1}")
        _, status = stack.api("GET", f"/api/traffic/status?{query}")
        summary = traffic_summary(usage, top, status, sw1)
        # The first interval after a start may hold no counter sample: wait for a pair.
        if summary["intervals"] >= SFLOW_INTERVALS and summary["counter_origin"] is not None:
            break
        time.sleep(10)
    took = time.monotonic() - started
    print(f"    lab sFlow after {took:.0f} s: {summary}", flush=True)
    check(summary.get("intervals", 0) >= SFLOW_INTERVALS, "two intervals of lab-sw-01")
    check(
        summary["origin"] == "inferred"
        and summary["method"] == "sflow-sample-scaling"
        and summary["in_bytes"] > 0
        and summary["samples"] > 0,
        f"lab-sw-01 ifIndex {SFLOW_INTERFACE}: inbound estimate, inferred, with samples",
    )
    check(summary["counter_origin"] == "observed", "counter-sample rate observed")
    check(summary["top_sender"] == SFLOW_TOP_SENDER, f"top sender {SFLOW_TOP_SENDER}")
    check(
        summary["accepted"] > 0 and summary["agents"] == [LAB_SW1],
        f"datagrams accepted from agent {LAB_SW1}",
    )


def netflow_summary(usage: dict, status: dict, device_id: int, netflow_port: int) -> dict:
    """What the stack test checks of the NetFlow of one device (add-netflow-v5-input)."""
    device = next(
        (d for d in usage.get("devices", [])
         if d.get("device_id") == device_id and d.get("source") == "netflow"),
        {},
    )  # fmt: skip
    item = next(
        (i for i in device.get("interfaces", []) if i.get("if_index") == NETFLOW_INTERFACE), {}
    )
    parts = [p for i in item.get("intervals", []) for p in (i.get("in") or {}).get("parts", [])]
    accepted = [
        a for a in status.get("accepted", [])
        if a.get("device_id") == device_id and a.get("source") == "netflow"
    ]  # fmt: skip
    assignment = next(
        (a for a in status.get("assignments", []) if a.get("port") == netflow_port), {}
    )
    return {
        "intervals": len(item.get("intervals", [])),
        "counted_observed": any(
            p.get("basis") == "counted" and p.get("origin") == "observed" for p in parts
        ),
        "attribution": sorted((device.get("attribution") or {}).get("methods", [])),
        "methods_by_port": sorted(
            {(a.get("listen_port"), a.get("attribution", {}).get("method")) for a in accepted}
        ),
        "lost_flows": sum(a.get("lost_flows", 0) for a in accepted),
        "assignment": (assignment.get("state"), assignment.get("device_id")),
    }


def lab_netflow(stack: Stack, device_ids: dict[str, int]) -> None:
    """add-netflow-v5-input 10.1: the synthetic NetFlow of the lab through the web port."""
    step("synthetic NetFlow v5 of the lab")
    srx = device_ids[LAB_SRX]
    sw1 = device_ids[LAB_SW1]
    started = time.monotonic()
    summary: dict = {}
    while time.monotonic() - started < NETFLOW_SECONDS:
        query = traffic_range()
        _, usage = stack.api("GET", f"/api/traffic/interfaces?{query}")
        _, status = stack.api("GET", f"/api/traffic/status?{query}")
        summary = netflow_summary(usage, status, srx, stack.netflow_port)
        if (
            summary["intervals"] >= 2
            and summary["lost_flows"] > 0
            and len(summary["attribution"]) == 2
        ):
            break
        time.sleep(10)
    took = time.monotonic() - started
    print(f"    lab NetFlow after {took:.0f} s: {summary}", flush=True)
    check(summary.get("intervals", 0) >= 2, "two NetFlow intervals of srx-01")
    check(summary["counted_observed"], "srx-01: counted NetFlow parts marked observed")
    check(
        summary["attribution"] == ["netflow-port-assignment", "netflow-source-address"],
        "srx-01 attributed by its NetFlow port and, on the sFlow port, by its source address",
    )
    check(
        (stack.netflow_port, "netflow-port-assignment") in summary["methods_by_port"]
        and (stack.sflow_port, "netflow-source-address") in summary["methods_by_port"],
        "attribution per listen port",
    )
    check(summary["assignment"] == ("resolved", srx), "the NetFlow port resolves to srx-01")
    check(summary["lost_flows"] > 0, "the withheld datagrams show as lost flows")
    _, usage = stack.api("GET", f"/api/traffic/interfaces?{traffic_range()}")
    still = [d for d in usage.get("devices", []) if d.get("device_id") == sw1]
    check(any(d.get("source") == "sflow" for d in still), "the sFlow of lab-sw-01 is still there")


def main(argv: list[str] | None = None) -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args(argv)

    port = free_port()
    sflow_port = free_port(socket.SOCK_DGRAM)
    netflow_port = free_port(socket.SOCK_DGRAM)
    while netflow_port == sflow_port:
        netflow_port = free_port(socket.SOCK_DGRAM)
    project = f"netscanner-stacktest-{secrets.token_hex(4)}"
    with tempfile.TemporaryDirectory(prefix="netscanner-stack-") as tmp:
        env_file = Path(tmp) / "stack.env"
        env_file.write_text(
            "\n".join(
                [
                    f"NETSCANNER_SECRET_KEY={secrets.token_urlsafe(32)}",
                    f"NETSCANNER_DB_PASSWORD={secrets.token_urlsafe(24)}",
                    f"NETSCANNER_DB_USER={DB_USER}",
                    f"NETSCANNER_DB_NAME={DB_NAME}",
                    f"NETSCANNER_WEB_BIND=127.0.0.1:{port}",
                    f"NETSCANNER_SFLOW_PORTS={sflow_port}",
                    f"NETSCANNER_NETFLOW_PORTS={netflow_port}",
                    "NETSCANNER_SFLOW_BIND_ADDRESS=127.0.0.1",
                    "NETSCANNER_COLLECTOR_CHECK_INTERVAL=2",
                ]
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )
        stack = Stack(project, env_file, port, sflow_port, netflow_port)
        print(
            f"stack test: project {project}, web port {port}, sFlow UDP port {sflow_port},"
            f" NetFlow UDP port {netflow_port}",
            flush=True,
        )
        try:
            run_checks(stack)
        except StackTestError as exc:
            print(f"STACK TEST FAILED: {exc}", file=sys.stderr, flush=True)
            stack.compose("ps", "--all", check=False)
            stack.compose("logs", "--no-color", "--tail", "50", check=False)
            return 1
        finally:
            step("removing the stack and its volumes")
            stack.compose("down", "-v", "--remove-orphans", check=False)
    print("STACK TEST PASSED", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
