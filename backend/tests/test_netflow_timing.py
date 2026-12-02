# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Flow time, apportioning and lost flows (add-netflow-v5-input tasks 5.2, 5.3)."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

import pytest

from netscanner.netflow.sequence import Outcome, SequenceTracker
from netscanner.netflow.timing import Part, clock_offset_ms, interval_of, place

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)  # an interval boundary
UPTIME = 50_000_000  # the exporter's uptime (ms) when the datagram arrives


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def placed(first_s: float, last_s: float, *, received_s: float = 150, octets: int = 9000,
           packets: int = 30, timeout: int = 1800, interval: int = 60) -> object:  # fmt: skip
    """A flow from first_s to last_s (seconds from T0), received at received_s."""

    def uptime(s: float) -> int:
        return UPTIME - round((received_s - s) * 1000)

    return place(
        first=uptime(first_s) % 2**32,
        last=uptime(last_s) % 2**32,
        sys_uptime=UPTIME,
        received_at=at(received_s),
        octets=octets,
        packets=packets,
        interval_seconds=interval,
        active_timeout_seconds=timeout,
    )


def test_flow_inside_one_interval() -> None:
    p = placed(70, 100)
    assert p.whole and p.flag is None
    assert p.parts == (Part(at(60), 9000, 30),)


def test_flow_across_a_boundary() -> None:
    # netflow-receiver spec: 9 000 octets, 30 s before and 60 s after a boundary.
    p = placed(30, 120)
    assert not p.whole and p.flag is None
    assert p.parts == (Part(at(0), 3000, 10), Part(at(60), 6000, 20))


def test_parts_add_up_exactly() -> None:
    rng = random.Random(7)
    for _ in range(500):
        first = rng.uniform(0, 140)
        last = rng.uniform(first, 149)
        octets, packets = rng.randrange(20, 10**9), rng.randrange(1, 10**6)
        p = placed(first, last, octets=octets, packets=packets)
        assert sum(x.octets for x in p.parts) == octets
        assert sum(x.packets for x in p.parts) == packets
        assert all(x.octets >= 0 and x.packets >= 0 for x in p.parts)
        assert [x.interval_start for x in p.parts] == sorted({x.interval_start for x in p.parts})


def test_flow_ending_on_a_boundary_stays_in_its_interval() -> None:
    p = placed(65, 120)
    assert p.whole and p.parts == (Part(at(60), 9000, 30),)


def test_instant_flow() -> None:
    p = placed(90, 90)
    assert p.whole and p.parts == (Part(at(60), 9000, 30),)


def test_late_part_of_an_earlier_interval() -> None:
    p = placed(50, 130, received_s=200)
    assert [x.interval_start for x in p.parts] == [at(0), at(60), at(120)]


def test_uptime_wrap() -> None:
    # The exporter's uptime wrapped since the flow's first packet.
    p = place(
        first=2**32 - 20_000,
        last=5_000,
        sys_uptime=10_000,
        received_at=at(150),
        octets=2500,
        packets=5,
        interval_seconds=60,
        active_timeout_seconds=1800,
    )
    # first: 30 s before receipt (120 s), last: 5 s before (145 s)
    assert p.whole and p.parts == (Part(at(120), 2500, 5),)


def test_flow_ending_in_the_future() -> None:
    p = placed(100, 180, received_s=150)  # 30 s after the export
    assert p.flag == "flow_time_invalid" and not p.whole
    assert p.parts == (Part(at(120), 9000, 30),)


def test_small_future_end_is_tolerated() -> None:
    p = placed(125, 151.5, received_s=150)
    assert p.flag is None and p.whole


def test_last_before_first() -> None:
    p = placed(100, 70)
    assert p.flag == "flow_time_invalid" and p.parts == (Part(at(120), 9000, 30),)


def test_span_beyond_the_active_timeout() -> None:
    # timeout 60 s: bound 120 s; a 140 s flow ending at 149 s.
    p = placed(9, 149, timeout=60)
    assert p.flag == "flow_span_exceeded" and not p.whole
    # The bound starts at 29 s, in interval 0: nothing goes before it.
    assert [x.interval_start for x in p.parts] == [at(0), at(60), at(120)]
    assert sum(x.octets for x in p.parts) == 9000
    long = placed(-200, 149, timeout=60, received_s=150)
    assert long.flag == "flow_span_exceeded"
    assert long.parts[0].interval_start == at(0)  # merged into the earliest interval within
    assert sum(x.octets for x in long.parts) == 9000


def test_clock_offset() -> None:
    assert clock_offset_ms(int(at(150).timestamp()) + 120, 0, at(150)) == 120_000
    assert clock_offset_ms(int(at(150).timestamp()) - 3, 500_000_000, at(150)) == -2500


def test_interval_of() -> None:
    assert interval_of(at(119.9), 60) == at(60)
    assert interval_of(at(120), 300) == at(0)


# --- lost flows (task 5.3) ------------------------------------------------------------

KEY = (1, 2055, 0, 0)


def run(tracker: SequenceTracker, *datagrams: tuple[int, int, int]) -> list[Outcome]:
    return [tracker.observe(KEY, seq, count, up) for seq, count, up in datagrams]


def test_sequence_without_gaps() -> None:
    assert run(SequenceTracker(), (0, 30, 1000), (30, 30, 2000), (60, 5, 3000)) == [Outcome()] * 3


def test_one_datagram_of_thirty_lost() -> None:
    out = run(SequenceTracker(), (0, 30, 1000), (60, 30, 3000))
    assert out[1] == Outcome(lost=30)


def test_reordered_datagram() -> None:
    out = run(SequenceTracker(), (0, 30, 1000), (60, 30, 3000), (30, 30, 2000), (90, 30, 4000))
    assert out[1] == Outcome(lost=30)
    assert out[2] == Outcome(lost=-30, out_of_order=True)
    assert out[3] == Outcome()
    assert sum(o.lost for o in out) == 0


def test_restart_by_uptime() -> None:
    out = run(SequenceTracker(), (5000, 30, 9_000_000), (0, 30, 20_000))
    assert out[1] == Outcome(restart=True)


def test_restart_by_jump() -> None:
    out = run(SequenceTracker(), (0, 30, 1000), (5_000_000, 30, 2000))
    assert out[1] == Outcome(restart=True)


def test_sequence_wrap() -> None:
    out = run(SequenceTracker(), (2**32 - 30, 30, 1000), (0, 30, 2000), (40, 1, 3000))
    assert out == [Outcome(), Outcome(), Outcome(lost=10)]


def test_uptime_wrap_is_not_a_restart() -> None:
    out = run(SequenceTracker(), (0, 30, 2**32 - 500), (30, 30, 500))
    assert out[1] == Outcome()


def test_engines_and_ports_are_apart() -> None:
    tracker = SequenceTracker()
    assert tracker.observe((1, 2055, 0, 0), 0, 30, 1000) == Outcome()
    assert tracker.observe((1, 2055, 0, 1), 500, 1, 1000) == Outcome()
    assert tracker.observe((1, 2056, 0, 0), 900, 1, 1000) == Outcome()
    assert tracker.observe((1, 2055, 0, 0), 30, 30, 2000) == Outcome()
    assert tracker.observe((1, 2055, 0, 1), 503, 1, 2000) == Outcome(lost=2)


@pytest.mark.parametrize("late", [1, 9_999])
def test_late_window(late: int) -> None:
    out = run(SequenceTracker(), (100_000, 1, 1000), (100_000 - late, 1, 900))
    assert out[1] == Outcome(lost=-1, out_of_order=True)
