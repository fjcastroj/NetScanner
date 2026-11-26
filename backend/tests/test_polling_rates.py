# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Rate rules of design D8 (add-interface-polling tasks 2.1 and 2.2, RF-07).

Pure unit tests: no database, no SNMP. Speeds and intervals are chosen so
that the speed bound is an exact number where an edge is tested.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from netscanner.polling.rates import (
    METHOD_DELTA,
    METHOD_MINIMUM,
    METHOD_SINGLE_WRAP,
    WRAP32,
    EventCount,
    OctetRate,
    RateGap,
    RatePoint,
    Sample,
    rate_pair,
    rate_series,
)
from netscanner.store.evidence import MAX_EVIDENCE_BYTES, Origin, validate_evidence

T0 = datetime(2026, 11, 26, 9, 0, tzinfo=UTC)
ETHERNET, LAG, L2VLAN = 6, 161, 135
UPTIME0 = 8_640_000  # one day, in hundredths of a second
OBSERVED, INFERRED = Origin.OBSERVED, Origin.INFERRED


def sample(sid: int, at: float, **kw: object) -> Sample:
    """A consistent sample ``at`` seconds after T0: uptime grows with time."""
    values: dict[str, object] = {
        "id": sid, "query_id": 100 + sid, "selection_id": 1,
        "sampled_at": T0 + timedelta(seconds=at), "counter_width": 64,
        "sys_uptime": UPTIME0 + round(at * 100), "in_octets": 0, "out_octets": 0,
        "in_errors": 0, "out_errors": 0, "in_discards": 0, "out_discards": 0,
        "discontinuity_time": 0, "speed_bps": 10**9, "if_type": ETHERNET,
    }  # fmt: skip
    values.update(kw)
    return Sample(**values)  # type: ignore[arg-type]


def pair(a_kw: dict, b_kw: dict, dt: float = 300) -> RatePoint | RateGap:
    return rate_pair(sample(1, 0, **a_kw), sample(2, dt, **b_kw))


def point(a_kw: dict, b_kw: dict, dt: float = 300) -> RatePoint:
    result = pair(a_kw, b_kw, dt)
    assert isinstance(result, RatePoint), result
    return result


def gap_reason(a_kw: dict, b_kw: dict, dt: float = 300) -> str:
    result = pair(a_kw, b_kw, dt)
    assert isinstance(result, RateGap), result
    return result.reason


def octets32(old: int, new: int, speed: int | None, dt: float = 300, if_type: int = ETHERNET):
    kw = {"counter_width": 32, "speed_bps": speed, "if_type": if_type}
    return point({**kw, "in_octets": old}, {**kw, "in_octets": new}, dt).in_octets


def shape(rate: OctetRate) -> tuple:
    return (rate.origin, rate.method, set(rate.flags))


# --- Pairs and selections -------------------------------------------------------------------


def test_no_pair_across_two_selections() -> None:
    # Monitored until Tuesday, deselected, selected again on Friday.
    tuesday = [sample(1, 0), sample(2, 300, in_octets=100)]
    friday = [
        sample(3, 3 * 86400, selection_id=2, in_octets=5),
        sample(4, 3 * 86400 + 300, selection_id=2, in_octets=50),
    ]
    series = rate_series([*friday, *tuesday])  # order of the input does not matter
    assert [(p.sample_ids) for p in series] == [(1, 2), (3, 4)]
    with pytest.raises(ValueError, match="different selections"):
        rate_pair(tuesday[1], friday[0])


NOT_AVAILABLE = {
    "status": "not_available", "in_octets": None, "out_octets": None, "in_errors": None,
    "out_errors": None, "in_discards": None, "out_discards": None, "discontinuity_time": None,
}  # fmt: skip


def test_not_available_breaks_the_series() -> None:
    # valid, valid (rate), not_available (gap), valid (new reference), valid (rate).
    samples = [
        sample(1, 0, in_octets=0),
        sample(2, 300, in_octets=37_500_000),
        sample(3, 600, **NOT_AVAILABLE),
        sample(4, 900, in_octets=10**12),
        sample(5, 1200, in_octets=10**12 + 37_500_000),
    ]
    first, gap, last = rate_series(reversed(samples))  # time order, whatever the input order
    assert isinstance(first, RatePoint) and first.sample_ids == (1, 2)
    assert first.in_octets.bits_per_second == 1_000_000
    assert isinstance(gap, RateGap) and gap.sample_ids == (2, 3)
    assert gap.reason == "interface_not_available"
    # No rate between 2 and 4: the counter jump across the outage is never used.
    assert isinstance(last, RatePoint) and last.sample_ids == (4, 5)
    assert last.in_octets.bits_per_second == 1_000_000 and last.interval_s == 300


def test_cycle_without_sample_does_not_break_the_series() -> None:
    # The third cycle got no response, so it stored no sample: the fourth sample's
    # rate is computed against the second over the real interval, with all the rules.
    samples = [
        sample(1, 0, in_octets=0),
        sample(2, 300, in_octets=37_500_000),
        sample(4, 900, in_octets=37_500_000 + 75_000_000),
    ]
    first, second = rate_series(samples)
    assert first.sample_ids == (1, 2)
    assert second.sample_ids == (2, 4) and second.interval_s == 600
    assert second.in_octets.bits_per_second == 1_000_000
    assert second.in_octets.origin is OBSERVED


def test_not_available_first_or_repeated_gives_one_gap() -> None:
    samples = [
        sample(1, 0, **NOT_AVAILABLE),
        sample(2, 300, in_octets=0),
        sample(3, 600, **NOT_AVAILABLE),
        sample(4, 900, **NOT_AVAILABLE),
        sample(5, 1200, in_octets=10),
        sample(6, 1500, in_octets=20),
    ]
    found = [(type(x).__name__, x.sample_ids) for x in rate_series(samples)]
    assert found == [("RateGap", (2, 3)), ("RatePoint", (5, 6))]


def test_point_carries_both_samples_and_queries_as_sources() -> None:
    p = point({}, {"in_octets": 37_500_000})
    assert p.sample_ids == (1, 2) and p.query_ids == (101, 102)
    assert (p.start, p.end, p.interval_s) == (T0, T0 + timedelta(seconds=300), 300.0)


# --- Rules 0 to 4: the interval --------------------------------------------------------------


@pytest.mark.parametrize("dt", [0, -300])
def test_interval_not_positive(dt: float) -> None:
    assert gap_reason({}, {}, dt) == "invalid_interval"


@pytest.mark.parametrize("which", ["a", "b"])
def test_uptime_missing_gives_restart_unknown(which: str) -> None:
    kw = {"sys_uptime": None}
    assert gap_reason(kw if which == "a" else {}, kw if which == "b" else {}) == "restart_unknown"


def test_agent_restart_with_a_lower_uptime() -> None:
    assert gap_reason({}, {"sys_uptime": 500}) == "agent_restart"


def test_agent_restart_with_a_higher_uptime_shorter_than_the_interval() -> None:
    # 300 s apart, the new uptime is higher than the old one but only 200 s.
    assert gap_reason({"sys_uptime": 15_000}, {"sys_uptime": 20_000}) == "agent_restart"


@pytest.mark.parametrize(
    ("uptime", "expected"),
    [
        (29_500, "point"),  # exactly Δt − 5 s: within the tolerance
        (29_499, "agent_restart"),  # 0.01 s below Δt − 5 s
        (29_800, "point"),  # 2 s short of Δt: agent clock jitter
    ],
)
def test_restart_tolerance_of_five_seconds(uptime: int, expected: str) -> None:
    result = pair({"sys_uptime": 0}, {"sys_uptime": uptime})
    found = result.reason if isinstance(result, RateGap) else "point"
    assert found == expected


def test_rule_order_restart_with_a_counter_decrease_reports_agent_restart() -> None:
    reason = gap_reason({"in_octets": 10**9}, {"in_octets": 5, "sys_uptime": 3000})
    assert reason == "agent_restart"


def test_rule_order_uptime_missing_before_restart_and_discontinuity() -> None:
    assert gap_reason({"sys_uptime": None, "discontinuity_time": 1}, {}) == "restart_unknown"


def test_counter_discontinuity() -> None:
    assert gap_reason({"discontinuity_time": 100}, {"discontinuity_time": 200}) == (
        "counter_discontinuity"
    )


@pytest.mark.parametrize("which", ["a", "b"])
def test_discontinuity_not_reported_flags_the_point(which: str) -> None:
    kw = {"discontinuity_time": None}
    p = point(
        {**(kw if which == "a" else {})}, {"in_octets": 37_500_000, **(kw if which == "b" else {})}
    )
    assert p.flags == {"discontinuity_unknown"}
    # The flag does not change the origin, which is about wraps.
    assert shape(p.in_octets) == (OBSERVED, METHOD_DELTA, set())


def test_change_of_counter_width() -> None:
    assert gap_reason({"counter_width": 64}, {"counter_width": 32}) == "counter_width_changed"


# --- Rule 5: 64-bit octets -------------------------------------------------------------------


def test_64_bit_counter_delta() -> None:
    p = point({}, {"in_octets": 37_500_000, "out_octets": 75_000_000})
    assert p.in_octets.bits_per_second == 1_000_000 and p.in_octets.increment == 37_500_000
    assert shape(p.in_octets) == (OBSERVED, METHOD_DELTA, set())
    assert p.out_octets.bits_per_second == 2_000_000 and p.in_octets.evidence is None


def test_64_bit_counter_decrease_is_a_reset() -> None:
    rate = point({"in_octets": 10**12}, {"in_octets": 10**3}).in_octets
    assert (rate.bits_per_second, rate.reason) == (None, "counter_reset")


@pytest.mark.parametrize(
    ("increment", "flags"),
    [
        (4_125_000_000, set()),  # equal to the bound: 10^8 bit/s × 300 s / 8 × 1.1
        (4_125_000_001, {"above_speed", "unreliable"}),
    ],
)
def test_64_bit_above_the_speed_keeps_the_value(increment: int, flags: set) -> None:
    rate = point({"speed_bps": 10**8}, {"speed_bps": 10**8, "in_octets": increment}).in_octets
    assert rate.increment == increment  # the count is determinate either way
    assert shape(rate) == (OBSERVED, METHOD_DELTA, flags)


def test_64_bit_without_a_valid_bound_is_never_above_speed() -> None:
    rate = point({"if_type": L2VLAN}, {"if_type": L2VLAN, "in_octets": 10**15}).in_octets
    assert shape(rate) == (OBSERVED, METHOD_DELTA, set())


# --- Rule 6: 32-bit octets ----------------------------------------------------------------------

MB100 = 10**8  # bound at 300 s: 4 125 000 000 octets, below 2^32
SPEED_BOUND_3_3E9 = 8 * 10**7  # bound at 300 s: exactly 3 300 000 000
SPEED_BOUND_2_POW_27 = 2**27  # bound at 300 s: 5 536 481 280 = 1 241 513 984 + 2^32
D0_AT_UNIQUE_EDGE = 5_536_481_280 - WRAP32  # 1 241 513 984


def test_32_bit_no_wrap_within_the_bound_is_observed() -> None:
    rate = octets32(1_000, 2_000_001_000, MB100)
    assert rate.increment == 2_000_000_000
    assert shape(rate) == (OBSERVED, METHOD_DELTA, set())


def test_32_bit_single_wrap_determined_by_the_speed() -> None:
    # 100 Mbit/s Ethernet, 300 s: the counter decreased, d₀ = B − A + 2^32.
    rate = octets32(4_000_000_000, 1_000_000_000, MB100)
    assert rate.increment == 1_000_000_000 - 4_000_000_000 + WRAP32
    assert shape(rate) == (OBSERVED, METHOD_SINGLE_WRAP, set())
    assert rate.evidence is None


@pytest.mark.parametrize(
    ("d0", "speed", "expected"),
    [
        # d₀ ≤ bound: an increment equal to the bound is still within it.
        (3_300_000_000, SPEED_BOUND_3_3E9, (OBSERVED, METHOD_DELTA, set())),
        # d₀ > bound by one octet: no increment fits the speed.
        (
            3_300_000_001,
            SPEED_BOUND_3_3E9,
            (INFERRED, METHOD_MINIMUM, {"unreliable", "above_speed"}),
        ),
        # bound = d₀ + 2^32 exactly: a second increment fits, not unique.
        (D0_AT_UNIQUE_EDGE, SPEED_BOUND_2_POW_27, (INFERRED, METHOD_MINIMUM, {"unreliable"})),
        # bound < d₀ + 2^32 by one octet: unique again.
        (D0_AT_UNIQUE_EDGE + 1, SPEED_BOUND_2_POW_27, (OBSERVED, METHOD_DELTA, set())),
    ],
)
def test_32_bit_exact_edges_of_the_unique_increment(d0: int, speed: int, expected: tuple) -> None:
    rate = octets32(0, d0, speed)
    assert rate.increment == d0
    assert shape(rate) == expected


@pytest.mark.parametrize(
    ("d0", "expected"),
    [
        # Bound 4.95 × 10^9 (> 2^32) at 120 Mbit/s and 300 s: d₀ + 2^32 > bound.
        (10**9, (OBSERVED, METHOD_DELTA, set())),
        # A smaller d₀ leaves room for d₀ + 2^32 within the bound.
        (10**8, (INFERRED, METHOD_MINIMUM, {"unreliable"})),
    ],
)
def test_32_bit_bound_above_2_pow_32_can_still_give_a_unique_increment(
    d0: int, expected: tuple
) -> None:
    assert shape(octets32(0, d0, 120 * 10**6)) == expected


def test_32_bit_several_wraps_possible_at_1_gbit() -> None:
    rate = octets32(4_000_000_000, 100, 10**9)
    assert rate.increment == 100 - 4_000_000_000 + WRAP32
    assert shape(rate) == (INFERRED, METHOD_MINIMUM, {"unreliable"})


@pytest.mark.parametrize("if_type", [ETHERNET, LAG])
def test_32_bit_bound_valid_for_ethernet_and_lag(if_type: int) -> None:
    assert shape(octets32(0, 1_000, MB100, if_type=if_type)) == (OBSERVED, METHOD_DELTA, set())


@pytest.mark.parametrize(
    ("speed", "if_type"),
    [(MB100, L2VLAN), (None, ETHERNET), (0, ETHERNET), (None, None)],
)
def test_32_bit_speed_not_usable_as_a_limit(speed: int | None, if_type: int | None) -> None:
    assert shape(octets32(0, 1_000, speed, if_type=if_type)) == (
        INFERRED, METHOD_MINIMUM, {"unreliable"},
    )  # fmt: skip


def test_different_speeds_use_the_larger_one_and_flag_the_point() -> None:
    kw = {"counter_width": 32, "if_type": ETHERNET, "in_octets": 0}
    # At 100 Mbit/s this increment would be observed; with 1 Gbit/s it is not unique.
    p = point({**kw, "speed_bps": MB100}, {**kw, "speed_bps": 10**9, "in_octets": 1_000})
    assert p.flags == {"speed_changed"}
    assert shape(p.in_octets) == (INFERRED, METHOD_MINIMUM, {"unreliable"})
    assert p.in_octets.evidence["inputs"][1]["snapshot"]["speed_bps"] == 10**9


@pytest.mark.parametrize("width", [64, 32])
def test_above_speed_for_both_widths(width: int) -> None:
    kw = {"counter_width": width, "speed_bps": MB100}
    rate = point({**kw, "in_octets": 0}, {**kw, "in_octets": 4_200_000_000}).in_octets
    assert "above_speed" in rate.flags and "unreliable" in rate.flags
    assert rate.origin is (OBSERVED if width == 64 else INFERRED)


def test_octet_value_missing_in_a_partial_sample() -> None:
    p = point({}, {"status": "partial", "out_octets": None, "in_octets": 37_500_000})
    assert p.out_octets.reason == "value_missing" and p.out_octets.bits_per_second is None
    assert p.in_octets.bits_per_second == 1_000_000


# --- Rule 7: errors and discards ----------------------------------------------------------------


@pytest.mark.parametrize("width", [64, 32])
def test_errors_and_discards_always_inferred_per_interval_and_per_second(width: int) -> None:
    p = point(
        {"counter_width": width, "in_errors": 70, "out_discards": 5},
        {"counter_width": width, "in_errors": 100, "out_discards": 5, "in_octets": 37_500_000},
    )
    errors = p.in_errors
    assert (errors.increment, errors.per_second) == (30, 0.1)
    assert (errors.origin, errors.method, set(errors.flags)) == (INFERRED, METHOD_MINIMUM, set())
    assert p.out_discards.increment == 0 and p.out_discards.origin is INFERRED
    # The octets of the same point follow their own rules: observed at 64-bit; at
    # 32-bit and 1 Gbit/s several wraps are possible, so inferred and unreliable.
    assert p.in_octets.origin is (OBSERVED if width == 64 else INFERRED)
    assert ("unreliable" in p.in_octets.flags) is (width == 32)


def test_errors_never_use_the_octet_bound() -> None:
    # An increment that would be far above any octet bound is not above_speed.
    p = point({"speed_bps": MB100}, {"speed_bps": MB100, "in_errors": WRAP32 - 1})
    assert set(p.in_errors.flags) == set()
    assert p.in_errors.increment == WRAP32 - 1


def test_error_counter_decrease_leaves_traffic_unaffected() -> None:
    p = point({"in_errors": 500}, {"in_errors": 10, "in_octets": 37_500_000})
    assert (p.in_errors.increment, p.in_errors.reason) == (None, "counter_decrease")
    assert p.in_octets.bits_per_second == 1_000_000 and p.in_octets.origin is OBSERVED


# --- Samples flagged after an agent restart (D9) ----------------------------------------------


@pytest.mark.parametrize("flag", ["mapping_not_verified", "mapping_changed"])
def test_flagged_sample_makes_every_value_unreliable(flag: str) -> None:
    p = point({}, {"mapping": flag, "in_octets": 37_500_000, "in_errors": 3})
    assert flag in p.flags
    for value in (p.in_octets, p.out_octets, p.in_errors, p.out_discards):
        assert "unreliable" in value.flags
    assert p.in_octets.origin is OBSERVED  # the count itself is still determinate


def test_unknown_mapping_flag_refused() -> None:
    with pytest.raises(ValueError, match="mapping"):
        sample(1, 0, mapping="renumbered")


# --- 2.2 evidence of inferred rates ------------------------------------------------------------


def test_inferred_octet_evidence_holds_speed_type_interval_and_raw_values_only() -> None:
    rate = octets32(4_000_000_000, 100, 10**9)
    evidence = rate.evidence
    assert evidence is not None
    validate_evidence(evidence, INFERRED)  # format, method, origin and size rules
    assert evidence["method"] == METHOD_MINIMUM and evidence["method_version"] == 1
    assert evidence["inputs"][0] == {"kind": "record", "table": "interface_samples", "id": 1}
    record = evidence["inputs"][1]
    assert (record["kind"], record["table"], record["id"]) == ("record", "interface_samples", 2)
    assert record["snapshot"] == {
        "speed_bps": 10**9,
        "if_type": ETHERNET,
        "interval_s": 300.0,
        "previous": 4_000_000_000,
        "current": 100,
    }
    assert len(evidence["inputs"]) == 2 and set(evidence) == {"method", "method_version", "inputs"}
    size = len(json.dumps(evidence, separators=(",", ":")).encode())
    assert size < MAX_EVIDENCE_BYTES
    print(f"\ninferred octet evidence ({size} bytes):", json.dumps(evidence))


def test_error_evidence_holds_interval_and_raw_values_only() -> None:
    evidence = point({"in_errors": 70}, {"in_errors": 100}).in_errors.evidence
    assert evidence is not None
    validate_evidence(evidence, INFERRED)
    assert evidence["inputs"][1]["snapshot"] == {
        "interval_s": 300.0,
        "previous": 70,
        "current": 100,
    }


def test_observed_rates_carry_no_evidence() -> None:
    p = point({}, {"in_octets": 37_500_000})
    assert p.in_octets.evidence is None and p.out_octets.evidence is None


def test_value_without_rate_carries_no_evidence() -> None:
    p = point({"in_errors": 9}, {"in_errors": 1})
    assert isinstance(p.in_errors, EventCount) and p.in_errors.evidence is None
