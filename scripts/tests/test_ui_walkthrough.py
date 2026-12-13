# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Tests for scripts/ui_walkthrough.py: its read-only guard, the lab-data
rules that refuse a screenshot, and the handling of the password. The
browser part needs the Playwright image and a running stack; these tests
need neither. Addresses outside the allowed ranges are built at run time from
fragments and are invented, so this file passes the confidentiality check
itself."""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ui_walkthrough as uw


def j(*parts: str) -> str:
    return "".join(parts)


# --- The guard: GET only, plus three POST routes ------------------------------


@pytest.mark.parametrize(
    "path", ["/api/devices?limit=1", "/topology", "/assets/index.js", "/api/health"]
)
def test_every_get_is_allowed(path: str) -> None:
    assert uw.allowed_request("GET", f"http://localhost:8080{path}")
    assert uw.allowed_request("get", f"http://localhost:8080{path}")


@pytest.mark.parametrize(
    "path", ["/api/auth/login", "/api/auth/logout", "/api/hosts/search", "/api/hosts/detail"]
)
def test_the_four_posts_are_allowed(path: str) -> None:
    assert uw.allowed_request("POST", f"http://localhost:8080{path}")
    assert uw.allowed_request("POST", f"http://localhost:8080{path}?x=1")


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/api/runs"),  # start a discovery
        ("PUT", "/api/settings/discovery"),
        ("PUT", "/api/settings/credential"),
        ("PUT", "/api/interfaces/7/monitoring"),
        ("POST", "/api/hosts"),
        ("PUT", "/api/hosts/detail"),
        ("DELETE", "/api/hosts/search"),
        ("PATCH", "/api/auth/login"),
        ("HEAD", "/api/health"),
        ("POST", "/api/auth/login/extra"),
        ("POST", "/api/hosts/search/../../runs"),
    ],
)
def test_everything_else_is_blocked(method: str, path: str) -> None:
    assert not uw.allowed_request(method, f"http://localhost:8080{path}")


# --- Lab data only --------------------------------------------------------------


def test_lab_names_pass() -> None:
    texts = ["lab-sw-01", "lab-dev-01 observado", "  lab-ph-02\n", "Equipo 3", "Device 12", "#4"]
    assert uw.name_problems(texts) == []


def test_a_name_outside_the_lab_is_reported() -> None:
    texts = ["lab-sw-01", "core-sw-07", "srx-01 inferred", "Lab-sw-01"]
    assert uw.name_problems(texts) == ["Lab-sw-01", "core-sw-07", "srx-01"]


def test_generic_link_texts_and_empty_cells_are_not_names() -> None:
    generic = ["Abrir el detalle del equipo"]
    assert uw.name_problems(["Abrir el detalle del equipo", "—", ""], generic) == []
    assert uw.name_problems(["Abrir el detalle"], generic) == ["Abrir"]


def test_lab_and_documentation_addresses_pass() -> None:
    text = (
        "10.99.0.2 10.99.0.13/24 203.0.113.10 192.0.2.1 198.51.100.7 2001:db8::1 "
        "MAC 02:00:00:aa:07:02 at 12:30:45 on 13.12.2026, 1.234.567 bytes, v1.2.3"
    )
    assert uw.address_problems(text) == []


def test_addresses_outside_the_lab_are_reported() -> None:
    beside_lab = j("10.99.", "1.5")  # outside 10.99.0.0/24
    private = j("198.", "18.0.7")
    unique_local = j("fd", "00:7:", ":1")
    link_local = j("fe80", "::1")
    text = f"seen at {beside_lab} and {private}, also {unique_local}, {link_local} and 10.99.0.3"
    assert uw.address_problems(text) == sorted([beside_lab, private, unique_local, link_local])


def test_a_number_that_is_not_an_address_is_ignored() -> None:
    assert uw.address_problems("1.234.567.890 bytes, 300.1.1.1, 1.2.3.4.5") == []


def test_an_ipv4_address_at_the_end_of_a_sentence_is_reported() -> None:
    private = j("198.", "18.0.7")
    assert uw.address_problems(f"Seen at {private}. Then 10.99.0.2.") == [private]


def test_mib_object_names_are_not_addresses() -> None:
    # The evidence of a host detail names MIB tables: the last letter of a MIB
    # module name and the two colons after it are not an address.
    text = (
        "IF-MIB::ifStackTable, Q-BRIDGE-MIB::dot1qTpFdbTable, SNMPv2-MIB::sysDescr.0, "
        "IP-MIB::ipNetToPhysicalTable and IF-MIB::"
    )
    assert uw.address_problems(text) == []


def test_mac_addresses_times_and_bare_colons_are_not_addresses() -> None:
    text = "02:00:00:aa:07:02, 0200.00aa.0702, 12:30:45, 1:2:3, ::, ab:cd:ef"
    assert uw.address_problems(text) == []
    # A word of hexadecimal letters ending in two colons is an address.
    assert uw.address_problems(j("see a", ":: here")) == [j("a", "::")]


def test_documentation_ipv6_in_context_passes() -> None:
    text = "IP:2001:db8::5, [2001:db8::7]:161, 2001:db8::/64, 2001:db8::9%eth0."
    assert uw.address_problems(text) == []


def test_a_hexadecimal_label_joined_by_a_colon_is_read_as_part_of_the_address() -> None:
    # It cannot be told from a group, so the screenshot is refused, not saved.
    assert uw.address_problems(j("AB", ":2001:db8::1")) == [j("ab", ":2001:db8::1")]


@pytest.mark.parametrize(
    "shape",
    [
        "{}",
        "{}%eth0",
        "{}/64",
        "[{}]:161",
        "IP:{}",
        "({})",
        "{}.",
        "{},",
        "x {} y",
    ],
)
def test_an_ipv6_address_outside_the_ranges_is_reported_in_any_context(shape: str) -> None:
    unique_local = j("fd", "00:7:", ":1")
    full = j("fd00:", "0:0:0:", "0:0:7:1")
    assert uw.address_problems(shape.format(unique_local)) == [unique_local]
    assert uw.address_problems(shape.format(full)) == [j("fd00:", ":7:1")]


def test_two_addresses_joined_by_a_colon_are_reported() -> None:
    unique_local = j("fd", "00:7:", ":1")
    assert uw.address_problems(f"2001:db8::1:{unique_local}") != []
    assert uw.address_problems(f"{unique_local}:2001:db8::1") != []


# --- Reduced motion and scrolling -------------------------------------------------


def test_transition_problems() -> None:
    items = [
        ("button.link", "0s"),
        ("input", "0s, 0s"),
        ("span.slider", "0.15s"),
        ("a", "200ms"),
        ("div", "0ms"),
    ]
    assert uw.transition_problems(items) == ["span.slider (0.15s)", "a (200ms)"]
    assert uw.transition_problems([]) == []


def metrics(width: float, client: float, left: float, focused: bool = True) -> dict[str, object]:
    return {"scrollWidth": width, "clientWidth": client, "scrollLeft": left, "focused": focused}


def test_scroll_verdict() -> None:
    assert uw.scroll_verdict(metrics(400, 400, 0))[0] is None
    assert uw.scroll_verdict(metrics(401, 400, 0))[0] is None  # a pixel cannot be scrolled
    assert uw.scroll_verdict(metrics(600, 400, 120))[0] is True
    verdict, detail = uw.scroll_verdict(metrics(600, 400, 0))
    assert verdict is False
    assert detail == "overflow 200px, scrollLeft 0"
    verdict, detail = uw.scroll_verdict(metrics(600, 400, 0, focused=False))
    assert verdict is False
    assert "the focus was not on the region" in detail


# --- The password ---------------------------------------------------------------


def test_password_from_stdin_is_removed_from_the_environment() -> None:
    env = {"NETSCANNER_UI_PASSWORD": "from-env", "NETSCANNER_UI_USER": "admin"}
    assert uw.take_password(env, io.StringIO("s3cret wïth spaces\r\n")) == "s3cret wïth spaces"
    assert "NETSCANNER_UI_PASSWORD" not in env
    assert env["NETSCANNER_UI_USER"] == "admin"


def test_password_from_the_environment_is_removed_from_it() -> None:
    env = {"NETSCANNER_UI_PASSWORD": "from-env"}
    assert uw.take_password(env, None) == "from-env"
    assert env == {}


def test_no_password() -> None:
    assert uw.take_password({}, None) is None
    assert uw.take_password({}, io.StringIO("\n")) is None


def test_redact() -> None:
    assert uw.redact("fill failed for s3cret", "s3cret") == "fill failed for [redacted]"
    assert uw.redact("nothing here", None) == "nothing here"


def test_missing_credentials_stop_before_anything_starts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    monkeypatch.delenv("NETSCANNER_UI_USER", raising=False)
    monkeypatch.setenv("NETSCANNER_UI_PASSWORD", "s3cret")
    started = []
    monkeypatch.setattr(uw, "start_forwarder", lambda upstream: started.append(upstream))
    assert uw.main(["--out", str(tmp_path)]) == 2
    out, err = capsys.readouterr()
    assert started == []
    assert "s3cret" not in out + err
    assert "NETSCANNER_UI_PASSWORD" not in uw.os.environ


def test_unreachable_stack_is_reported_without_details(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    monkeypatch.setenv("NETSCANNER_UI_USER", "admin")
    monkeypatch.setenv("NETSCANNER_UI_PASSWORD", "s3cret")

    def refuse(upstream: str) -> None:
        raise ConnectionRefusedError("s3cret should never be here")

    monkeypatch.setattr(uw, "start_forwarder", refuse)
    assert uw.main(["--out", str(tmp_path)]) == 2
    out, err = capsys.readouterr()
    assert "ConnectionRefusedError" in err
    assert "s3cret" not in out + err


# --- Keyboard rules and names -----------------------------------------------------


def stop(key: str, style: str = "solid", width: str = "2px") -> dict[str, object]:
    return {
        "key": key,
        "what": f"button {key}",
        "style": {"outlineStyle": style, "outlineWidth": width},
    }


def test_ring_needs_a_drawn_outline_of_two_pixels() -> None:
    assert uw.ring_ok({"outlineStyle": "solid", "outlineWidth": "2px"})
    assert uw.ring_ok({"outlineStyle": "auto", "outlineWidth": "3px"})
    assert not uw.ring_ok({"outlineStyle": "none", "outlineWidth": "2px"})
    assert not uw.ring_ok({"outlineStyle": "solid", "outlineWidth": "1px"})
    assert not uw.ring_ok({})


def test_tab_problems() -> None:
    assert uw.tab_problems([stop("a"), stop("b")]) == []
    assert uw.tab_problems([stop("a"), stop("b", style="none")]) == ["no focus ring: button b"]
    assert uw.tab_problems([stop("a"), stop("a")]) == ["focus stuck on a"]


def test_shot_names() -> None:
    assert (
        uw.shot_name("12", "topology-expanded", "dark", "en") == "12-topology-expanded-dark-en.png"
    )


def test_failed_report_ignores_skipped_screenshots() -> None:
    report = uw.Report()
    report.check("1.7", "x", True)
    report.shot("08-host-detail-light-es.png", False, "skipped: blocked by the guard")
    assert not report.failed
    report.shot("04-devices-light-es.png", False, "not lab data: names ['core-sw-07']")
    assert report.failed


# --- Browser context and screenshot shapes ----------------------------------------


@pytest.mark.parametrize(("language", "locale"), [("es", "es-ES"), ("en", "en-GB")])
def test_context_runs_in_madrid_with_the_language_locale(language: str, locale: str) -> None:
    options = uw.context_options(language, "dark", uw.NARROW, "reduce")
    assert options["timezone_id"] == "Europe/Madrid"
    assert options["locale"] == locale
    assert options["color_scheme"] == "dark"
    assert options["viewport"] == {"width": 390, "height": 844}
    assert options["reduced_motion"] == "reduce"


def test_walk_context_passes_the_time_zone_to_the_browser() -> None:
    made: list[dict[str, object]] = []

    class Context:
        def route(self, pattern: str, handler: object) -> None:
            pass

    class Browser:
        def new_context(self, **options: object) -> Context:
            made.append(options)
            return Context()

    walk = uw.Walk.__new__(uw.Walk)
    walk.browser = Browser()
    walk.contexts = []
    walk.context("en", reduced_motion="reduce")
    assert made[0]["timezone_id"] == "Europe/Madrid"
    assert made[0]["locale"] == "en-GB"
    assert made[0]["viewport"] == uw.DESKTOP
    assert made[0]["reduced_motion"] == "reduce"


def box(x: float, y: float, width: float, height: float) -> dict[str, float]:
    return {"x": x, "y": y, "width": width, "height": height}


def test_union_clip_takes_every_box_and_ignores_hidden_ones() -> None:
    clip = uw.union_clip([box(240, 120, 900, 40), box(240, 170, 1100, 560), box(0, 0, 0, 0)], pad=8)
    assert clip == box(232, 112, 1116, 626)
    assert uw.union_clip([box(0, 0, 0, 0)]) is None
    assert uw.union_clip([]) is None
    assert uw.union_clip([box(2, 3, 10, 10)], pad=8) == box(0, 0, 20, 21)


def test_label_verdict_needs_a_recorded_size_of_at_least_nine_px() -> None:
    assert uw.label_verdict("13.0") == (True, "13.0px (at least 9px)")
    assert uw.label_verdict("9.0")[0] is True
    assert uw.label_verdict("6.9") == (False, "6.9px (at least 9px)")
    assert uw.label_verdict(None)[0] is False
    assert uw.label_verdict("")[0] is False
    assert uw.label_verdict("big")[0] is False


def test_group_clip_places_the_group_box_on_the_page() -> None:
    page_map = box(248, 336, 800, 560)
    assert uw.group_clip(page_map, "294 193 479 558", pad=8) == box(534, 521, 201, 381)
    assert uw.group_clip(page_map, None) is None
    assert uw.group_clip(page_map, "") is None
    assert uw.group_clip(page_map, "1 2 3") is None
    assert uw.group_clip(None, "294 193 479 558") is None


def test_narrow_pages_are_checked_at_390_and_320_px() -> None:
    assert uw.NARROW["width"] == 390
    assert uw.NARROWEST["width"] == 320
    steps = dict(uw.steps())
    assert steps["pages 320 px"].keywords == {"viewport": uw.NARROWEST}


def test_map_screenshots_leave_the_tables_out() -> None:
    assert not any("table" in selector for selector in uw.MAP)
    assert "[data-testid='legend']" in uw.MAP


def test_traffic_is_shot_section_by_section() -> None:
    names = [name for _, name, _ in uw.TRAFFIC_SECTIONS]
    assert names == [
        "traffic-usage-chart",
        "traffic-sflow-tops",
        "traffic-netflow-tops",
        "traffic-deviations",
    ]
    assert len({index for index, _, _ in uw.TRAFFIC_SECTIONS}) == 4


def test_cell_problems() -> None:
    fine = {"label": "Principales emisores (NetFlow)", "over": 1, "cut": []}
    wide = {"label": "Principales receptores (NetFlow)", "over": 79, "cut": ["estimado"]}
    assert uw.cell_problems([fine]) == []
    assert uw.cell_problems([fine, wide]) == [
        "Principales receptores (NetFlow): 79px wider than its region",
        "Principales receptores (NetFlow): cut ['estimado']",
    ]


# --- Steps: a failing step does not stop the run ----------------------------------


class FakeWalk:
    def __init__(self) -> None:
        self.contexts: list[str] = []
        self.closed = 0

    def close_contexts(self) -> None:
        self.closed += 1
        self.contexts.clear()


def test_a_failing_step_is_a_failed_check_and_the_next_step_runs() -> None:
    walk, report, ran = FakeWalk(), uw.Report(), []

    def opens_and_fails(w: FakeWalk) -> None:
        w.contexts.append("context")
        ran.append("first")
        raise ValueError("Cannot navigate to invalid URL with s3cret")

    def second(w: FakeWalk) -> None:
        ran.append("second")
        report.check("4.4", "second step", True)

    uw.run_steps(walk, report, "s3cret", [("pages keyboard", opens_and_fails), ("next", second)])
    assert ran == ["first", "second"]
    assert walk.closed == 2  # the contexts of every step are closed, also after a failure
    failed = [c for c in report.checks if not c["ok"]]
    assert [(c["task"], c["name"]) for c in failed] == [("pages keyboard", "ran to the end")]
    assert "s3cret" not in failed[0]["detail"]
    assert failed[0]["detail"].startswith("ValueError: Cannot navigate")
    assert report.failed


def test_steps_run_every_mode_separately() -> None:
    names = [name for name, _ in uw.steps()]
    assert names == [
        "login",
        "navigation",
        "topology es light",
        "topology es dark",
        "topology en light",
        "pages keyboard",
        "pages narrow",
        "pages 320 px",
        "screenshots es light",
        "screenshots es dark",
        "screenshots en light",
    ]


def test_no_step_reuses_the_device_path_for_a_check_detail() -> None:
    # The run stopped when a check detail ("overflow 132px, ...") overwrote
    # the path of the device detail. The path now has its own name.
    import inspect

    for step in (uw.pages_keyboard, uw.pages_narrow, uw.pages_shots):
        source = inspect.getsource(step)
        assert "detail = walk.device_detail" not in source
        assert ", detail = " not in source
