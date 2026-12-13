# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Keyboard walk-through and screenshots of the web interface on the lab stack.

refresh-ui-style tasks 1.7, 2.5, 3.5, 4.4 and 5.5. It runs Chromium with
Playwright against a NetScanner stack that is already running, and only
reads from it:

- every request that is not a GET is aborted, and fails the run, except the
  login, the logout and two end-host queries: the search (the summary bar
  uses it) and the detail, which carry the address in the body. Nothing is
  saved, started or switched, even by mistake;
- it logs in once and logs out at the end. That session is its only write.

The page is opened at ``http://localhost:8080``, so the Secure session
cookie is kept and the origin is the one the API expects. A TCP forwarder in
this process listens on 127.0.0.1:8080 and passes the connection on to
``--upstream`` (``host.docker.internal:8080`` from a container).

The password is read from standard input with ``--password-stdin``, or else
from ``NETSCANNER_UI_PASSWORD``; it is removed from the environment before
the browser starts, typed into the password field only, and never printed:
there is no trace, video or HAR, the login screenshot is taken before it is
typed, and error messages are redacted. The user name comes from
``NETSCANNER_UI_USER``.

Screenshots are refused, and the run fails, when the page shows a device
name that does not start with ``lab-`` or an IP address outside the lab and
documentation ranges. The browser runs in the Europe/Madrid time zone with
the locale of each language (es-ES, en-GB), so times match the user's. The
map screenshots show the controls, the map and its legend, after the layout
and before any keyboard walk, with no focus left on the page; the traffic
page is taken section by section at 1440 px. Results go to ``report.json``
in the output folder.
Exit codes: 0 every check passed, 1 a check failed or a screenshot was
refused, 2 the run could not start (forwarder, health, login).

Usage (in the Playwright container; the README of the change gives the full
command): python /app/ui_walkthrough.py --password-stdin --out /shots
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import ipaddress
import itertools
import json
import os
import re
import socket
import sys
import threading
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

BASE = "http://localhost:8080"
LISTEN = ("127.0.0.1", 8080)
DEFAULT_UPSTREAM = "host.docker.internal:8080"
DEFAULT_LOCALES = Path("/locales")

# Requests other than GET that the walk-through may send.
ALLOWED_POST = frozenset(
    {"/api/auth/login", "/api/auth/logout", "/api/hosts/search", "/api/hosts/detail"}
)

# Addresses that may appear on a screenshot: the lab range and the
# documentation ranges (RFC 5737, RFC 3849), as in docs/confidentiality.md.
ALLOWED_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.99.0.0/24",
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "2001:db8::/32",
    )
)

# A device shown without a name: "Equipo 3", "Device 3" or "#3".
FALLBACK_NAME = re.compile(r"^(?:Equipo|Device) \d+$|^#\d+$")
# An IPv4 address: four dotted numbers, not inside a longer dotted number. A
# final full stop ends it ("... 192.0.2.1."), a fifth number does not.
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
# IPv6 candidates are read from tokens: runs of letters, digits and : . %
TOKEN = re.compile(r"[0-9A-Za-z:.%]+")
HEX_GROUP = re.compile(r"[0-9A-Fa-f]{0,4}")
DOTTED_QUAD = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
HEX_DIGIT = re.compile(r"[0-9A-Fa-f]")

DESKTOP = {"width": 1440, "height": 900}
NARROW = {"width": 390, "height": 844}
NARROWEST = {"width": 320, "height": 640}
# Smallest card label, in CSS px, on the fitted map (the page records it).
LABEL_FLOOR = 9.0
# The map screenshots: controls, map with its panel, and legend; no tables.
MAP = [".topology-controls", ".topology-layout", "[data-testid='legend']"]
# The traffic screenshots, one per section, at 1440 px.
TRAFFIC_SECTIONS = [
    ("10a", "traffic-usage-chart", ["[data-testid='usage']", "[data-testid='chart-section']"]),
    ("10b", "traffic-sflow-tops", [".traffic-tops:not([data-testid='netflow-tops'])"]),
    ("10c", "traffic-netflow-tops", ["[data-testid='netflow-tops']"]),
    ("10d", "traffic-deviations", ["[data-testid='deviations']"]),
]
SCALE = 2
MAX_TABS = 400

PAGES = ("settings", "discovery", "devices", "hosts", "monitoring", "topology", "traffic")


# --- Pure rules (tested in scripts/tests/test_ui_walkthrough.py) --------------


def allowed_request(method: str, url: str) -> bool:
    """GET only, plus a POST to the login, the logout or an end-host query."""
    method = method.upper()
    if method == "GET":
        return True
    return method == "POST" and urlsplit(url).path in ALLOWED_POST


def name_problems(texts: Iterable[str], generic: Iterable[str] = ()) -> list[str]:
    """Device names that are not from the lab.

    Each text is a place where the interface shows a device name; its first
    word is the name. A name must start with ``lab-``. A device without a
    name ("Equipo 3", "#3"), an empty cell ("—") and the generic link texts
    ("Open device") are not names.
    """
    generic_set = {g.strip() for g in generic} | {"—", "-", "?"}
    problems = []
    for text in texts:
        value = " ".join(text.split())
        if not value or value in generic_set or FALLBACK_NAME.match(value):
            continue
        name = value.split(" ", 1)[0]
        if not name.startswith("lab-"):
            problems.append(name)
    return sorted(set(problems))


def _parses(groups: list[str]) -> bool:
    try:
        ipaddress.IPv6Address(":".join(groups))
    except ValueError:
        return False
    return True


def _addresses_in_run(run: list[str]) -> list[str]:
    """The run itself, or its longest parts that are IPv6 addresses.

    Two addresses joined by a colon, or more than eight groups, stop the whole
    run from parsing; the addresses inside it are still found. A run with no
    address in it (a MAC address, a time) gives the whole run, which the
    caller rejects. A label of hexadecimal letters joined by a colon cannot be
    told from a group: it is read as part of the address, which then fails.
    """
    if _parses(run):
        return [":".join(run)]
    found: list[tuple[int, int]] = []
    for size in range(len(run) - 1, 2, -1):
        for start in range(len(run) - size + 1):
            end = start + size
            inside = any(a <= start and end <= b for a, b in found)
            if not inside and _parses(run[start:end]):
                found.append((start, end))
    return [":".join(run[a:b]) for a, b in found] or [":".join(run)]


def ipv6_candidates(text: str) -> list[str]:
    """Runs of colon-separated hexadecimal groups that may be IPv6 addresses.

    A run needs at least two colons and one hexadecimal digit. A group joined
    to letters that are not hexadecimal ends the run, and a hyphen or an
    underscore ends the token, so the name of a MIB object (IF-MIB, two
    colons, ifStackTable) is not read as an address made of its last letter,
    while a label such as "IP" before an address is passed over. A zone
    (``%eth0``) and a final full stop are dropped; brackets, a port after
    them and a prefix length are outside the token.
    """
    found = []
    for raw in TOKEN.findall(text):
        token = raw.split("%", 1)[0].rstrip(".")
        if token.count(":") < 2:
            continue
        run: list[str] = []
        for group in [*token.split(":"), None]:
            if group is not None and (HEX_GROUP.fullmatch(group) or DOTTED_QUAD.fullmatch(group)):
                run.append(group)
                continue
            if len(run) >= 3 and HEX_DIGIT.search(":".join(run)):
                found.extend(_addresses_in_run(run))
            run = []
    return found


def address_problems(text: str) -> list[str]:
    """IP addresses in ``text`` outside the lab and documentation ranges."""
    problems = set()
    for match in [*IPV4.findall(text), *ipv6_candidates(text)]:
        try:
            address = ipaddress.ip_address(match)
        except ValueError:
            continue  # a number, a time or a MAC address, not an IP address
        if not any(address in network for network in ALLOWED_NETWORKS):
            problems.add(str(address))
    return sorted(problems)


def redact(text: str, secret: str | None) -> str:
    """``text`` without the secret, for anything that is printed or stored."""
    if secret:
        text = text.replace(secret, "[redacted]")
    return text


def take_password(env: dict[str, str], stdin: Any | None) -> str | None:
    """The password, from standard input if given, else from the environment.

    It is removed from ``env`` either way, so the browser processes started
    later never inherit it.
    """
    from_env = env.pop("NETSCANNER_UI_PASSWORD", None)
    if stdin is not None:
        line = stdin.readline()
        return line.rstrip("\r\n") or None
    return from_env or None


def shot_name(index: str, page: str, mode: str, language: str) -> str:
    return f"{index}-{page}-{mode}-{language}.png"


def ring_ok(style: dict[str, str]) -> bool:
    """A focus ring: an outline that is drawn and at least 2 px wide."""
    if style.get("outlineStyle", "none") in ("none", "hidden"):
        return False
    try:
        return float(style.get("outlineWidth", "0px").removesuffix("px")) >= 2
    except ValueError:
        return False


def tab_problems(stops: list[dict[str, Any]]) -> list[str]:
    """Problems of a Tab walk: stops without a ring, and a focus trap."""
    problems = [f"no focus ring: {s['what']}" for s in stops if not ring_ok(s["style"])]
    keys = [s["key"] for s in stops]
    for a, b in itertools.pairwise(keys):
        if a == b:
            problems.append(f"focus stuck on {a}")
            break
    return problems


def transition_problems(items: Iterable[tuple[str, str]]) -> list[str]:
    """Elements whose computed ``transition-duration`` is not zero."""
    problems = []
    for what, durations in items:
        values = [d.strip() for d in durations.split(",") if d.strip()]
        if any(float(d.removesuffix("ms").removesuffix("s")) != 0 for d in values):
            problems.append(f"{what} ({durations})")
    return problems


def scroll_verdict(metrics: dict[str, Any]) -> tuple[bool | None, str]:
    """Whether a wide table's region scrolled with the arrow keys.

    None when the table is not wider than its region by more than a pixel (a
    sub-pixel difference cannot be scrolled), False when the focus was not on
    the region or it did not move.
    """
    overflow = metrics["scrollWidth"] - metrics["clientWidth"]
    detail = f"overflow {overflow}px, scrollLeft {metrics['scrollLeft']}"
    if overflow <= 1:
        return None, detail
    if not metrics["focused"]:
        return False, detail + ", the focus was not on the region"
    return metrics["scrollLeft"] > 0, detail


TIMEZONE = "Europe/Madrid"
LOCALES = {"es": "es-ES", "en": "en-GB"}


def context_options(
    language: str, scheme: str, viewport: dict[str, int], reduced_motion: str
) -> dict[str, Any]:
    """Browser context of one run: the user's time zone and the language's locale."""
    return {
        "viewport": viewport,
        "device_scale_factor": SCALE,
        "color_scheme": scheme,
        "locale": LOCALES[language],
        "timezone_id": TIMEZONE,
        "reduced_motion": reduced_motion,
    }


def union_clip(rects: Iterable[dict[str, float]], pad: float = 8) -> dict[str, float] | None:
    """One clip, in page coordinates, around every box given (none: None)."""
    boxes = [r for r in rects if r["width"] > 0 and r["height"] > 0]
    if not boxes:
        return None
    x = max(0.0, min(r["x"] for r in boxes) - pad)
    y = max(0.0, min(r["y"] for r in boxes) - pad)
    right = max(r["x"] + r["width"] for r in boxes) + pad
    bottom = max(r["y"] + r["height"] for r in boxes) + pad
    return {"x": x, "y": y, "width": right - x, "height": bottom - y}


def label_verdict(value: str | None, floor: float = LABEL_FLOOR) -> tuple[bool, str]:
    """Whether the map's card labels are drawn at `floor` px or more."""
    try:
        size = float(value) if value is not None else None
    except ValueError:
        size = None
    if size is None:
        return False, f"label size not recorded ({value!r})"
    return size >= floor, f"{size:.1f}px (at least {floor:.0f}px)"


def group_clip(
    map_rect: dict[str, float] | None, box: str | None, pad: float = 8
) -> dict[str, float] | None:
    """A clip around the expanded group the map records (`data-group-box`).

    `box` is "x1 y1 x2 y2" in px from the map's corner; `map_rect` is the
    map in page coordinates. None when there is no group or no map.
    """
    if map_rect is None or not box:
        return None
    try:
        x1, y1, x2, y2 = (float(v) for v in box.split())
    except ValueError:
        return None
    return union_clip(
        [{"x": map_rect["x"] + x1, "y": map_rect["y"] + y1, "width": x2 - x1, "height": y2 - y1}],
        pad,
    )


def cell_problems(tables: Iterable[dict[str, Any]]) -> list[str]:
    """Tables wider than their region, or with a mark cut or outside its cell."""
    problems = []
    for table in tables:
        if table["over"] > 1:
            problems.append(f"{table['label']}: {table['over']}px wider than its region")
        if table["cut"]:
            problems.append(f"{table['label']}: cut {sorted(set(table['cut']))}")
    return problems


# --- Report --------------------------------------------------------------------


@dataclass
class Report:
    checks: list[dict[str, Any]] = field(default_factory=list)
    screenshots: list[dict[str, Any]] = field(default_factory=list)

    def check(self, task: str, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append({"task": task, "name": name, "ok": ok, "detail": detail})
        print(f"[{'ok' if ok else 'FAIL'}] {task} {name}{': ' + detail if detail else ''}")

    def shot(self, file: str, saved: bool, reason: str = "") -> None:
        self.screenshots.append({"file": file, "saved": saved, "reason": reason})
        print(f"[{'saved' if saved else 'NOT SAVED'}] {file}{': ' + reason if reason else ''}")

    @property
    def failed(self) -> bool:
        return any(not c["ok"] for c in self.checks) or any(
            not s["saved"] and not s["reason"].startswith("skipped") for s in self.screenshots
        )


# --- Forwarder -----------------------------------------------------------------


def _pipe(source: socket.socket, target: socket.socket) -> None:
    try:
        while data := source.recv(65536):
            target.sendall(data)
    except OSError:
        pass
    finally:
        for s in (source, target):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def start_forwarder(upstream: str) -> socket.socket:
    host, _, port = upstream.rpartition(":")
    server = socket.create_server(LISTEN)

    def serve() -> None:
        while True:
            try:
                client, _ = server.accept()
                remote = socket.create_connection((host, int(port)), timeout=10)
                remote.settimeout(None)
            except OSError:
                continue
            for a, b in ((client, remote), (remote, client)):
                threading.Thread(target=_pipe, args=(a, b), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return server


def health() -> int:
    connection = http.client.HTTPConnection(*LISTEN, timeout=10)
    try:
        connection.request("GET", "/api/health")
        return connection.getresponse().status
    finally:
        connection.close()


# --- Browser -----------------------------------------------------------------

JS_FOCUS = """() => {
  const el = document.activeElement
  if (!el || el === document.body) return null
  const s = getComputedStyle(el)
  const label = el.labels && el.labels.length ? el.labels[0].innerText : ''
  const name = (el.getAttribute('aria-label') || label || el.innerText || el.value || '')
    .trim().slice(0, 40)
  const what = `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''} "${name}"`
  if (!el.dataset.walkKey) el.dataset.walkKey = String(Math.random()).slice(2)
  return {key: el.dataset.walkKey, what, tag: el.tagName.toLowerCase(),
          style: {outlineStyle: s.outlineStyle, outlineWidth: s.outlineWidth}}
}"""

JS_TOP = """() => {
  window.scrollTo(0, 0)
  document.body.setAttribute('tabindex', '-1')
  document.body.focus()
  document.body.removeAttribute('tabindex')
}"""

JS_TRANSITIONS = """() => [...document.querySelectorAll('*')].map(e => [
  e.tagName.toLowerCase() + (typeof e.className === 'string' && e.className
    ? '.' + e.className.trim().split(/\\s+/)[0] : ''),
  getComputedStyle(e).transitionDuration])"""

JS_SCROLL = """r => ({scrollWidth: r.scrollWidth, clientWidth: r.clientWidth,
  scrollLeft: r.scrollLeft, focused: document.activeElement === r})"""

JS_RECTS = """selectors => selectors.flatMap(s => [...document.querySelectorAll(s)]).map(e => {
  const r = e.getBoundingClientRect()
  return {x: r.x + window.scrollX, y: r.y + window.scrollY, width: r.width, height: r.height}
})"""

JS_CELLS = """root => [...root.querySelectorAll('.table-scroll')].map(r => {
  const v = r.getBoundingClientRect()
  const cut = [...r.querySelectorAll('td .badge')].filter(b => {
    const c = b.closest('td').getBoundingClientRect(), x = b.getBoundingClientRect()
    return x.right > c.right + 0.5 || x.left < c.left - 0.5 || x.right > v.right + 0.5
      || b.scrollWidth > b.clientWidth + 1
  }).map(b => b.textContent.trim())
  return {label: r.getAttribute('aria-label'), over: r.scrollWidth - r.clientWidth, cut}
})"""

# Whether an element lies inside the width of the screen.
JS_INSIDE = (
    "e => { const r = e.getBoundingClientRect(); "
    "return r.left >= -0.5 && r.right <= document.documentElement.clientWidth + 0.5 }"
)

JS_PAGE_OVERFLOW = (
    "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"
)

JS_SETTLE = """() => new Promise(done => {
  document.activeElement && document.activeElement.blur && document.activeElement.blur()
  window.scrollTo(0, 0)
  requestAnimationFrame(() => requestAnimationFrame(() => done(true)))
})"""

JS_NAMES = """() => {
  const texts = []
  const add = (el) => { if (el) texts.push(el.innerText || '') }
  document.querySelectorAll('a[href^="/devices/"]').forEach(add)
  document.querySelectorAll('[data-testid^="row-"]:not([data-testid^="row-group"])'
    + ':not([data-testid^="row-link"]) td:first-child').forEach(add)
  document.querySelectorAll('table.neighbors tbody td:nth-child(3)').forEach(add)
  if (location.pathname.startsWith('/devices/')) add(document.querySelector('main h2'))
  return texts
}"""


class Walk:
    """One browser, contexts per mode, and the checks of every task."""

    def __init__(
        self,
        playwright: Any,
        out: Path,
        locales: dict[str, Any],
        user: str,
        password: str,
        report: Report,
    ) -> None:
        self.browser = playwright.chromium.launch(args=["--disable-dev-shm-usage"])
        self.out = out
        self.locales = locales
        self.user = user
        self.password = password
        self.report = report
        self.blocked: list[str] = []
        self.contexts: list[Any] = []
        self.device_detail_path: str | None = None

    # Contexts and pages

    def context(
        self, language: str, scheme: str = "light", viewport: dict[str, int] = DESKTOP, **extra: Any
    ) -> Any:
        reduced_motion = extra.pop("reduced_motion", "no-preference")
        context = self.browser.new_context(
            **context_options(language, scheme, viewport, reduced_motion), **extra
        )
        context.route("**/*", self._guard)
        self.contexts.append(context)
        return context

    def close_contexts(self) -> None:
        """Close every context a step opened, also when it stopped half-way."""
        while self.contexts:
            # Already closed, or the browser is gone: nothing left to close.
            with contextlib.suppress(Exception):
                self.contexts.pop().close()

    def _guard(self, route: Any) -> None:
        request = route.request
        if allowed_request(request.method, request.url):
            route.continue_()
        else:
            self.blocked.append(f"{request.method} {urlsplit(request.url).path}")
            route.abort("blockedbyclient")

    def t(self, language: str, key: str) -> str:
        value: Any = self.locales[language]
        for part in key.split("."):
            value = value[part]
        return str(value)

    def login(self, page: Any, language: str, before: Callable[[], None] | None = None) -> None:
        page.goto(f"{BASE}/discovery")
        page.get_by_label(self.t(language, "login.username")).wait_for()
        if before:
            before()  # the login screenshot, before anything is typed
        page.get_by_label(self.t(language, "login.username")).fill(self.user)
        page.get_by_label(self.t(language, "login.password")).fill(self.password)
        page.keyboard.press("Enter")
        page.get_by_role("button", name=self.t(language, "session.logout")).wait_for(timeout=15000)
        self.set_language(page, language)

    def set_language(self, page: Any, language: str) -> None:
        for lang in ("es", "en"):
            select = page.get_by_label(self.t(lang, "language.label"))
            if select.count():
                select.select_option(language)
                return

    def logout(self, page: Any, language: str) -> None:
        page.get_by_role("button", name=self.t(language, "session.logout")).click()

    def go(self, page: Any, path: str) -> None:
        page.goto(f"{BASE}{path}")
        page.wait_for_load_state("networkidle")

    # Keyboard

    def tab_walk(self, page: Any, start_at_top: bool = True) -> list[dict[str, Any]]:
        if start_at_top:
            page.evaluate(JS_TOP)
        stops: list[dict[str, Any]] = []
        first = None
        for _ in range(MAX_TABS):
            page.keyboard.press("Tab")
            stop = page.evaluate(JS_FOCUS)
            if stop is None:
                break
            if first is None:
                first = stop["key"]
            elif stop["key"] == first:
                break
            stops.append(stop)
        return stops

    def check_walk(self, task: str, where: str, page: Any) -> list[dict[str, Any]]:
        stops = self.tab_walk(page)
        problems = tab_problems(stops)
        detail = f"{len(stops)} stops" + (f"; {'; '.join(problems[:5])}" if problems else "")
        if len(stops) >= MAX_TABS - 1:
            detail += f"; stopped after {MAX_TABS} Tab presses"
        self.report.check(task, f"Tab walk with visible focus: {where}", not problems, detail)
        return stops

    def device_detail(self, page: Any, name: str) -> str | None:
        self.go(page, "/devices")
        link = page.locator("a[href^='/devices/']", has_text=name).first
        return link.get_attribute("href") if link.count() else None

    def arrow_scroll(self, page: Any, region: Any) -> tuple[bool | None, str]:
        """Focus a table's region, press the right arrow and wait for it to move.

        Keyboard scrolling may be animated, so the position is read for up to
        2 s before the check fails.
        """
        region.scroll_into_view_if_needed()
        region.focus()
        for _ in range(5):
            page.keyboard.press("ArrowRight")
        metrics: dict[str, Any] = {}
        for _ in range(20):
            metrics = region.evaluate(JS_SCROLL)
            if metrics["scrollLeft"] > 0 or metrics["scrollWidth"] - metrics["clientWidth"] <= 1:
                break
            page.wait_for_timeout(100)
        return scroll_verdict(metrics)

    def map_ready(self, page: Any) -> None:
        """Wait for the map to be drawn and laid out, then leave no focus and go up."""
        page.wait_for_load_state("networkidle")
        page.locator("[data-testid='topology-map'] canvas").first.wait_for()
        page.wait_for_timeout(500)  # the layout runs once, without animation
        page.evaluate(JS_SETTLE)

    def clip_of(self, page: Any, selectors: list[str]) -> dict[str, float] | None:
        return union_clip(page.evaluate(JS_RECTS, selectors))

    # Screenshots

    def shoot(
        self,
        page: Any,
        index: str,
        name: str,
        mode: str,
        language: str,
        element: Any | None = None,
        full_page: bool = False,
        clip: dict[str, float] | None = None,
    ) -> None:
        file = shot_name(index, name, mode, language)
        names = name_problems(page.evaluate(JS_NAMES), self._generic_links(language))
        addresses = address_problems(page.evaluate("() => document.body.innerText"))
        if names or addresses:
            self.report.shot(file, False, f"not lab data: names {names}, addresses {addresses}")
            return
        target = element if element is not None else page
        options: dict[str, Any] = {
            "path": str(self.out / file),
            "animations": "disabled",
            "caret": "hide",
        }
        if clip is not None:
            options["full_page"] = True  # the clip is in page coordinates
            options["clip"] = clip
        elif element is None:
            options["full_page"] = full_page
        target.screenshot(**options)
        self.report.shot(file, True)

    def _generic_links(self, language: str) -> list[str]:
        return [
            self.t(language, "topology.open_device"),
            self.t(language, "topology.show_evidence"),
        ]


# --- The tasks ---------------------------------------------------------------


def task_login(walk: Walk) -> None:
    """1.7: the login page and the shell, in light, dark and forced colours."""
    report = walk.report
    for scheme, extra in (("light", {}), ("dark", {}), ("light", {"forced_colors": "active"})):
        mode = "forced-colors" if extra else scheme
        context = walk.context("es", scheme, **extra)
        page = context.new_page()
        page.goto(f"{BASE}/discovery")
        page.get_by_label(walk.t("es", "login.username")).wait_for()
        if mode == "light":
            walk.shoot(page, "01", "login", "light", "es")
        stops = walk.check_walk("1.7", f"login ({mode})", page)
        tags = [s["tag"] for s in stops]
        order = [i for i, tag in enumerate(tags) if tag in ("input", "button")]
        report.check(
            "1.7",
            f"login order user, password, submit ({mode})",
            len(order) >= 3
            and tags[order[0]] == "input"
            and tags[order[1]] == "input"
            and tags[order[2]] == "button",
            ", ".join(tags),
        )
        context.close()
    context = walk.context("es", reduced_motion="reduce")
    page = context.new_page()
    walk.login(page, "es")
    # The switches are on the device detail (interface monitoring); every
    # element of that page is checked, not only them.
    detail = walk.device_detail(page, "lab-sw-01")
    if detail:
        walk.go(page, detail)
        switches = page.locator(".switch input").count()
        problems = transition_problems(page.evaluate(JS_TRANSITIONS))
        report.check(
            "1.7",
            "no transition with reduced motion (device detail, every element)",
            switches > 0 and not problems,
            f"{switches} switches; " + ("; ".join(problems[:5]) or "no transition"),
        )
    else:
        report.check("1.7", "no transition with reduced motion", False, "lab-sw-01 not listed")
    walk.go(page, "/discovery")
    walk.check_walk("1.7", "shell (discovery)", page)
    walk.logout(page, "es")
    context.close()


def task_navigation(walk: Walk) -> None:
    """2.5: the side navigation (wide and narrow) and the summary bar."""
    report = walk.report
    for language in ("es", "en"):
        context = walk.context(language)
        page = context.new_page()
        walk.login(page, language)
        walk.go(page, "/discovery")
        nav = page.get_by_role("navigation", name=walk.t(language, "nav.label"))
        current = nav.locator("a[aria-current='page']")
        report.check(
            "2.5",
            f"current page marked ({language})",
            current.count() == 1
            and current.inner_text().strip() == walk.t(language, "nav.discovery"),
        )
        stops = walk.tab_walk(page)
        names = [s["what"] for s in stops]
        wanted = [walk.t(language, f"nav.{p}") for p in PAGES]
        found = [next((i for i, w in enumerate(names) if f'"{n}"' in w), -1) for n in wanted]
        report.check(
            "2.5",
            f"every menu link in the Tab order, in order ({language})",
            -1 not in found and found == sorted(found),
            str(found),
        )
        nav.get_by_role("link", name=walk.t(language, "nav.devices")).focus()
        page.keyboard.press("Enter")
        page.wait_for_url("**/devices")
        report.check("2.5", f"Enter on a menu link opens its page ({language})", True)
        region = page.get_by_role("region", name=walk.t(language, "summary.label"))
        report.check("2.5", f"summary bar is a named region ({language})", region.count() == 1)
        walk.logout(page, language)
        context.close()

    context = walk.context("es", viewport=NARROW)
    page = context.new_page()
    walk.login(page, "es")
    walk.go(page, "/discovery")
    button = page.get_by_role("button", name=walk.t("es", "nav.menu"))
    walk.shoot(page, "15a", "menu-closed", "light", "es")
    button.focus()
    page.keyboard.press("Enter")
    report.check(
        "2.5", "menu opens with Enter (narrow)", button.get_attribute("aria-expanded") == "true"
    )
    walk.shoot(page, "15b", "menu-open", "light", "es")
    page.keyboard.press("Escape")
    focused = page.evaluate("() => document.activeElement?.getAttribute('aria-expanded')")
    report.check(
        "2.5",
        "Escape closes the menu and returns focus to its button (narrow)",
        button.get_attribute("aria-expanded") == "false" and focused == "false",
    )
    page.keyboard.press("Space")
    report.check(
        "2.5", "menu opens with Space (narrow)", button.get_attribute("aria-expanded") == "true"
    )
    page.keyboard.press("Tab")
    page.keyboard.press("Enter")
    page.wait_for_load_state("networkidle")
    report.check(
        "2.5",
        "choosing a link closes the menu (narrow)",
        button.get_attribute("aria-expanded") == "false",
        page.url,
    )
    walk.logout(page, "es")
    context.close()

    context = walk.context("es")
    page = context.new_page()
    walk.login(page, "es")
    walk.go(page, "/discovery")
    nav = page.get_by_role("navigation", name=walk.t("es", "nav.label"))
    nav.get_by_role("link", name=walk.t("es", "nav.devices")).focus()
    page.keyboard.press("Shift+Tab")
    page.keyboard.press("Tab")
    walk.shoot(page, "16", "focus-menu", "light", "es")
    walk.logout(page, "es")
    context.close()


def topology_mode(walk: Walk, language: str, scheme: str) -> None:
    """3.5: map controls, legend, tables and panel; map screenshots (one mode)."""
    report = walk.report
    context = walk.context(language, scheme)
    page = context.new_page()
    walk.login(page, language)
    walk.go(page, "/topology")
    page.get_by_test_id("topology-tables").wait_for()
    walk.map_ready(page)
    the_map = page.get_by_test_id("topology-map")
    if language == "es" and scheme == "light":
        ok, detail = label_verdict(the_map.get_attribute("data-label-px"))
        report.check("3.5", "card labels legible on the fitted map (collapsed)", ok, detail)
        # The map with its legend, before any keyboard walk moves the page.
        walk.shoot(page, "11", "topology-collapsed", "light", "es", clip=walk.clip_of(page, MAP))
        walk.shoot(page, "13", "legend", "light", "es", element=page.get_by_test_id("legend"))
        controls = page.get_by_role("group", name=walk.t(language, "topology.controls"))
        names = [
            walk.t(language, f"topology.{k}")
            for k in (
                "hide_stale",
                "expand_all",
                "collapse_all",
                "zoom_in",
                "zoom_out",
                "fit",
                "rearrange",
            )
        ]
        stops = walk.check_walk("3.5", "topology", page)
        whats = [s["what"] for s in stops]
        found = [next((i for i, w in enumerate(whats) if n in w), -1) for n in names]
        report.check(
            "3.5",
            "map controls in the Tab order, in order",
            -1 not in found and found == sorted(found),
            str(found),
        )
        regions = [s["what"] for s in stops if s["tag"] == "div"]
        report.check(
            "3.5",
            "both tables reachable as named regions",
            len(regions) >= 2,
            "; ".join(regions),
        )
        legend = page.get_by_test_id("legend").inner_text()
        words = [
            walk.t(language, f"topology.legend_link.{k}")
            for k in ("confirmed", "one_sided", "disagree")
        ]
        report.check(
            "3.5",
            "legend says the three link classes, the group link and the end mark in words",
            all(w in legend for w in words)
            and walk.t(language, "topology.legend_inferred_end") in legend
            and walk.t(language, "topology.legend_group_link") in legend,
        )
        controls.get_by_role("button", name=walk.t(language, "topology.expand_all")).focus()
        page.keyboard.press("Enter")
        page.wait_for_timeout(500)
    else:
        page.get_by_role("button", name=walk.t(language, "topology.expand_all")).click()
        page.wait_for_timeout(500)
    link_row = page.locator("[data-testid^='row-link']").first
    if link_row.count():
        link_row.get_by_role("button", name=walk.t(language, "topology.select")).focus()
        page.keyboard.press("Enter")
        panel = page.locator(".topology-panel")
        if language == "es" and scheme == "light":
            report.check(
                "3.5",
                "Enter on a table row opens its panel",
                panel.count() == 1 and panel.inner_text().strip() != "",
            )
    walk.map_ready(page)
    ok, detail = label_verdict(the_map.get_attribute("data-label-px"))
    report.check(
        "3.5", f"card labels legible on the fitted map (expanded, {language} {scheme})", ok, detail
    )
    index = "14" if scheme == "dark" else "12"
    walk.shoot(page, index, "topology-expanded", scheme, language, clip=walk.clip_of(page, MAP))
    if language == "es" and scheme == "light":
        rects = page.evaluate(JS_RECTS, ["[data-testid='topology-map']"])
        clip = group_clip(rects[0] if rects else None, the_map.get_attribute("data-group-box"))
        if clip is None:
            report.shot(
                shot_name("12b", "topology-group", "light", "es"), False, "no expanded group"
            )
        else:
            walk.shoot(page, "12b", "topology-group", "light", "es", clip=clip)
    walk.logout(page, language)
    context.close()


def pages_keyboard(walk: Walk) -> None:
    """4.4: every page with the keyboard, at 1440 px."""
    report = walk.report
    context = walk.context("es")
    page = context.new_page()
    walk.login(page, "es", before=None)
    for name in ("settings", "discovery", "devices", "hosts", "monitoring", "traffic"):
        walk.go(page, f"/{name}")
        walk.check_walk("4.4", name, page)
    device_path = walk.device_detail(page, "lab-sw-01")
    walk.device_detail_path = device_path
    if device_path:
        walk.go(page, device_path)
        walk.check_walk("4.4", "device detail (lab-sw-01)", page)
        summary = page.locator("details summary").first
        if summary.count():
            summary.focus()
            page.keyboard.press("Enter")
            opened = summary.evaluate("s => s.parentElement.open")
            report.check("4.4", "a provenance disclosure opens with Enter", bool(opened))
    else:
        report.check("4.4", "device detail (lab-sw-01)", False, "lab-sw-01 is not in the list")
    walk.go(page, "/traffic")
    check_cells(walk, page, "1440 px")
    if show_chart(walk, page, "es"):
        summary = page.locator("[data-testid='chart-points'] > summary")
        closed = not summary.evaluate("s => s.parentElement.open")
        summary.focus()
        page.keyboard.press("Enter")
        opened = summary.evaluate("s => s.parentElement.open")
        shown = page.get_by_test_id("chart-table").is_visible()
        report.check(
            "4.4",
            "the points of the chart are closed and open with Enter",
            closed and opened and shown,
            summary.inner_text(),
        )
    context.close()


def pages_narrow(walk: Walk, viewport: dict[str, int] = NARROW) -> None:
    """4.4: no sideways scroll, header, wide tables and marks, on a narrow screen."""
    report = walk.report
    width = f"{viewport['width']} px"
    context = walk.context("es", viewport=viewport)
    page = context.new_page()
    walk.login(page, "es")
    for name in ("devices", "monitoring", "traffic"):
        walk.go(page, f"/{name}")
        over = page.evaluate(JS_PAGE_OVERFLOW)
        report.check("4.4", f"no sideways page scroll at {width} ({name})", over <= 1, f"{over}px")
        logout = page.get_by_role("button", name=walk.t("es", "session.logout"))
        report.check(
            "4.4",
            f"header controls inside the screen at {width} ({name})",
            logout.count() == 1 and bool(logout.evaluate(JS_INSIDE)),
        )
        if name == "traffic":
            check_cells(walk, page, width)
        for region in page.locator(".table-scroll").all():
            verdict, measured = walk.arrow_scroll(page, region)
            if verdict is None:
                continue
            label = region.get_attribute("aria-label")
            report.check(
                "4.4",
                f"wide table scrolls with the arrow keys ({name}: {label})",
                verdict,
                measured,
            )
    walk.logout(page, "es")
    context.close()


def pages_shots(walk: Walk, language: str, scheme: str) -> None:
    """Screenshots of every page in one mode."""
    key_only = scheme == "dark" or language == "en"
    context = walk.context(language, scheme)
    page = context.new_page()
    walk.login(page, language)
    # From the keyboard step; looked up again if that step stopped before it.
    device_path = walk.device_detail_path
    if device_path is None and not key_only:
        device_path = walk.device_detail(page, "lab-sw-01")
    if not key_only:
        walk.go(page, "/settings")
        walk.shoot(page, "02", "settings", scheme, language, full_page=True)
    walk.go(page, "/discovery")
    walk.shoot(page, "03", "discovery", scheme, language)
    walk.go(page, "/devices")
    walk.shoot(page, "04", "devices", scheme, language)
    if not key_only and device_path:
        walk.go(page, device_path)
        walk.shoot(page, "05", "device-lab-sw-01", scheme, language, full_page=True)
        neighbours = page.get_by_test_id("neighbors")
        if neighbours.count():
            walk.shoot(page, "06", "neighbours", scheme, language, element=neighbours)
    if not key_only:
        walk.go(page, "/hosts")
        walk.shoot(page, "07", "hosts", scheme, language)
        host = page.locator("table.hosts button.link").first
        if host.count():
            host.click()
            page.locator(".host-detail").wait_for()
            page.wait_for_load_state("networkidle")
            walk.shoot(page, "08", "host-detail", scheme, language, full_page=True)
        else:
            walk.report.shot(
                shot_name("08", "host-detail", scheme, language), False, "no end host is listed"
            )
        walk.go(page, "/monitoring")
        walk.shoot(page, "09", "monitoring", scheme, language)
    walk.go(page, "/traffic")
    show_chart(walk, page, language)
    page.evaluate(JS_SETTLE)
    for index, name, selectors in TRAFFIC_SECTIONS:
        clip = walk.clip_of(page, selectors)
        if clip is None:
            walk.report.shot(
                shot_name(index, name, scheme, language), False, "skipped: section not shown"
            )
        else:
            walk.shoot(page, index, name, scheme, language, clip=clip)
    walk.logout(page, language)
    context.close()


def show_chart(walk: Walk, page: Any, language: str) -> bool:
    """Chart the first interface of the usage table; False if there is none."""
    show = page.get_by_role("button", name=walk.t(language, "traffic.show_chart")).first
    if not show.count():
        return False
    show.click()
    page.get_by_test_id("chart-points").wait_for()
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(500)
    return True


def check_cells(walk: Walk, page: Any, width: str) -> None:
    tops = page.locator(".traffic-tops")
    if not tops.count():
        return
    tables = [t for i in range(tops.count()) for t in tops.nth(i).evaluate(JS_CELLS)]
    problems = cell_problems(tables)
    walk.report.check(
        "4.4",
        f"top tables fit their card, no mark cut ({width})",
        not problems,
        "; ".join(problems[:4]) or f"{len(tables)} tables",
    )


MODES = (("es", "light"), ("es", "dark"), ("en", "light"))


def steps() -> list[tuple[str, Callable[[Walk], None]]]:
    """Every step of the run, each one independent of the others' failures."""
    out: list[tuple[str, Callable[[Walk], None]]] = [
        ("login", task_login),
        ("navigation", task_navigation),
    ]
    for language, scheme in MODES:
        out.append(
            (
                f"topology {language} {scheme}",
                partial(topology_mode, language=language, scheme=scheme),
            )
        )
    out += [
        ("pages keyboard", pages_keyboard),
        ("pages narrow", pages_narrow),
        ("pages 320 px", partial(pages_narrow, viewport=NARROWEST)),
    ]
    for language, scheme in MODES:
        out.append(
            (
                f"screenshots {language} {scheme}",
                partial(pages_shots, language=language, scheme=scheme),
            )
        )
    return out


def run_steps(
    walk: Any, report: Report, password: str, plan: list[tuple[str, Callable[[Any], None]]]
) -> None:
    """Run every step; a step that stops is a failed check, and the next one runs."""
    for name, step in plan:
        try:
            step(walk)
        except Exception as exc:  # one step failing must not hide the others
            report.check(
                name,
                "ran to the end",
                False,
                redact(f"{type(exc).__name__}: {exc}", password)[:300],
            )
        finally:
            walk.close_contexts()


def load_locales(folder: Path) -> dict[str, Any]:
    return {
        lang: json.loads((folder / f"{lang}.json").read_text(encoding="utf-8"))
        for lang in ("es", "en")
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True, help="folder for images and report")
    parser.add_argument("--upstream", default=DEFAULT_UPSTREAM, help="host:port of the stack")
    parser.add_argument("--locales", type=Path, default=DEFAULT_LOCALES)
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args(argv)

    password = take_password(os.environ, sys.stdin if args.password_stdin else None)
    user = os.environ.get("NETSCANNER_UI_USER", "")
    if not user or not password:
        print("NETSCANNER_UI_USER and the password are required", file=sys.stderr)
        return 2
    report = Report()
    try:
        start_forwarder(args.upstream)
        status = health()
    except OSError as exc:
        print(
            f"cannot reach the stack through {args.upstream}: {type(exc).__name__}", file=sys.stderr
        )
        return 2
    print(f"health: {status}")
    if status != 200:
        return 2

    from playwright.sync_api import sync_playwright  # only in the Playwright image

    args.out.mkdir(parents=True, exist_ok=True)
    code = 0
    with sync_playwright() as playwright:
        walk = Walk(playwright, args.out, load_locales(args.locales), user, password, report)
        run_steps(walk, report, password, steps())
        report.check(
            "guard",
            "no request other than the allowed ones was attempted",
            not walk.blocked,
            ", ".join(sorted(set(walk.blocked))),
        )
        walk.browser.close()
    (args.out / "report.json").write_text(
        json.dumps(asdict(report), ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    code = 1 if report.failed else 0
    print(
        f"checks: {sum(c['ok'] for c in report.checks)}/{len(report.checks)} passed; "
        f"screenshots: {sum(s['saved'] for s in report.screenshots)} saved"
    )
    return code


if __name__ == "__main__":
    sys.exit(main())
