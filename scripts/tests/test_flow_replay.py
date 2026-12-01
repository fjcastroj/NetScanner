# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""scripts/flow_replay.py with synthetic pcaps and a loopback socket (D16)."""

from __future__ import annotations

import socket
from collections.abc import Iterator
from pathlib import Path

import pytest
from flow_helpers import BASE_NS, LINE, gen, identifying_tokens, udp_records, write

import flow_replay

HALF_SECOND = 5 * 10**8


class FakeClock:
    """Monotonic time that only moves when the replay sleeps."""

    def __init__(self) -> None:
        self.now = 100.0
        self.sends: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def send(self, payload: bytes) -> None:
        self.sends.append(self.now)


@pytest.fixture
def receiver() -> Iterator[socket.socket]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(5)
    yield sock
    sock.close()


def payloads(n: int = 5) -> list[bytes]:
    return [e.payload for e in gen.Timeline().interval_emissions(0)[:n]]


def capture(tmp_path: Path, name: str = "c.pcap", *, start: int = BASE_NS) -> Path:
    records = [
        (start + ts - BASE_NS, frame) for ts, frame in udp_records(payloads(), step_ns=HALF_SECOND)
    ]
    return write(tmp_path / name, records)


def test_payloads_arrive_unchanged_and_in_order(
    tmp_path: Path, receiver: socket.socket, capsys: pytest.CaptureFixture[str]
) -> None:
    port = receiver.getsockname()[1]
    code = flow_replay.main(
        ["--target", f"127.0.0.1:{port}", "--speed", "100", str(capture(tmp_path))]
    )
    received = [receiver.recv(65535) for _ in range(5)]
    assert received == payloads()
    out = capsys.readouterr().out
    assert code == 0
    assert "datagrams_sent: 5" in out


def test_original_timing(tmp_path: Path) -> None:
    fake = FakeClock()
    result = flow_replay.replay(
        [capture(tmp_path)], ("127.0.0.1", 9), send=fake.send, clock=fake.clock, sleep=fake.sleep
    )
    gaps = [round(b - a, 6) for a, b in zip(fake.sends, fake.sends[1:], strict=False)]
    assert gaps == [0.5] * 4
    assert result.sent == 5
    assert round(result.original_ns / 1e9, 6) == 2.0


def test_accelerated_timing_is_reported(tmp_path: Path) -> None:
    fake = FakeClock()
    result = flow_replay.replay(
        [capture(tmp_path)],
        ("127.0.0.1", 9),
        speed=10,
        send=fake.send,
        clock=fake.clock,
        sleep=fake.sleep,
    )
    gaps = [round(b - a, 6) for a, b in zip(fake.sends, fake.sends[1:], strict=False)]
    assert gaps == [0.05] * 4
    assert flow_replay.NOT_ORIGINAL in flow_replay.render(result)
    assert flow_replay.NOT_ORIGINAL not in flow_replay.render(flow_replay.Result())


def test_files_in_order_of_their_first_timestamp(tmp_path: Path) -> None:
    later = capture(tmp_path, "a.pcap", start=BASE_NS + 10 * 10**9)
    earlier = capture(tmp_path, "b.pcap")
    fake = FakeClock()
    sent: list[bytes] = []

    def send(payload: bytes) -> None:
        fake.send(payload)
        sent.append(payload)

    flow_replay.replay(
        [later, earlier], ("127.0.0.1", 9), send=send, clock=fake.clock, sleep=fake.sleep
    )
    assert sent == payloads() * 2
    assert round(fake.sends[5] - fake.sends[0], 6) == 10.0


def test_backwards_timestamp_is_sent_at_once(tmp_path: Path) -> None:
    records = udp_records(payloads(3), step_ns=10**9)
    records[2] = (BASE_NS - 10**9, records[2][1])
    fake = FakeClock()
    result = flow_replay.replay(
        [write(tmp_path / "b.pcap", records)],
        ("127.0.0.1", 9),
        send=fake.send,
        clock=fake.clock,
        sleep=fake.sleep,
    )
    assert (result.sent, result.out_of_order) == (3, 1)
    assert fake.sends[2] == fake.sends[1]


@pytest.mark.parametrize(
    "target",
    [
        "192.0.2.10:6343",
        "10.99.0.2:6343",
        "localhost:6343",
        "127.0.0.1",
        "127.0.0.1:0",
        "[2001:db8::1]:6343",
    ],
)
def test_refused_targets_before_any_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], target: str
) -> None:
    missing = tmp_path / "never-read.pcap"  # would fail as unreadable if opened
    assert flow_replay.main(["--target", target, str(missing)]) == 2
    assert "refused" in capsys.readouterr().err


def test_ipv6_loopback_is_accepted() -> None:
    assert flow_replay.parse_target("[::1]:6343") == ("::1", 6343)
    assert flow_replay.parse_target("127.0.0.2:2055") == ("127.0.0.2", 2055)


def test_speed_out_of_range(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        flow_replay.main(["--target", "127.0.0.1:9", "--speed", "2000", str(capture(tmp_path))])
        == 2
    )
    assert (
        flow_replay.main(["--target", "127.0.0.1:9", "--speed", "0.5", str(capture(tmp_path))]) == 2
    )


def test_unsupported_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "x.pcapng"
    path.write_bytes(gen.pcapng_header())
    assert flow_replay.main(["--target", "127.0.0.1:9", str(path)]) == 2
    assert "unsupported" in capsys.readouterr().err


def test_records_that_cannot_be_replayed(tmp_path: Path) -> None:
    tcp = gen.link_frame(gen.ipv4(gen.CAPTURE_SRC, gen.CAPTURE_DST, 6, gen.tcp(1, 2)), 1)
    parts = gen.fragments(payloads(2)[1])
    records = [
        *udp_records(payloads(2)),
        (BASE_NS + 3, tcp),
        (BASE_NS + 4, gen.link_frame(parts[0], 1)),
        (BASE_NS + 5, gen.link_frame(parts[1], 1)),
        (BASE_NS + 6, tcp),
    ]
    fake = FakeClock()
    result = flow_replay.replay(
        [write(tmp_path / "r.pcap", records, truncate_last=4)],
        ("127.0.0.1", 9),
        send=fake.send,
        clock=fake.clock,
        sleep=fake.sleep,
    )
    assert result.sent == 2
    assert dict(result.skipped) == {"non_udp": 1, "fragment": 2, "truncated": 1}


def test_nothing_listening_counts_send_errors(tmp_path: Path) -> None:
    fake = FakeClock()

    def refused(payload: bytes) -> None:
        raise ConnectionRefusedError

    result = flow_replay.replay(
        [capture(tmp_path)], ("127.0.0.1", 9), send=refused, clock=fake.clock, sleep=fake.sleep
    )
    assert (result.sent, result.send_errors) == (0, 5)


def test_exit_code_1_on_send_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real = flow_replay.replay

    def failing(
        paths: list[Path], target: tuple[str, int], *, speed: float = 1.0
    ) -> flow_replay.Result:
        def refused(payload: bytes) -> None:
            raise ConnectionRefusedError

        return real(paths, target, speed=speed, send=refused)

    monkeypatch.setattr(flow_replay, "replay", failing)
    assert (
        flow_replay.main(["--target", "127.0.0.1:9", "--speed", "1000", str(capture(tmp_path))])
        == 1
    )
    assert "send_errors: 5" in capsys.readouterr().out


def test_output_is_fixed_and_holds_nothing_identifying(
    tmp_path: Path, receiver: socket.socket, capsys: pytest.CaptureFixture[str]
) -> None:
    port = receiver.getsockname()[1]
    flow_replay.main(["--target", f"127.0.0.1:{port}", "--speed", "1000", str(capture(tmp_path))])
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[-1] == flow_replay.NOT_ORIGINAL
    assert all(LINE.fullmatch(line) for line in lines[:-1])
    for token in [*identifying_tokens(payloads()), str(port)]:
        assert token not in out
