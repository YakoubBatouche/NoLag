#!/usr/bin/env python3
"""Measure round-trip time and loss to a UDP echo endpoint.

Use `--serve` on a VPS to run a minimal echo endpoint. This is a route-measurement
utility, not the encrypted NoLag game relay and not a game-server probe.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import hmac
import math
import os
import secrets
import socket
import statistics
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"NOLAGP1!"
PACKET = struct.Struct("!8sQ16s")


@dataclass
class Sample:
    sequence: int
    rtt_ms: float | None


def _encode_probe(token: bytes, nonce: int) -> bytes:
    nonce_bytes = nonce.to_bytes(8, "big")
    tag = hmac.new(token, MAGIC + nonce_bytes, hashlib.sha256).digest()[:16]
    return PACKET.pack(MAGIC, nonce, tag)


class EchoServer(asyncio.DatagramProtocol):
    def __init__(self, token: bytes) -> None:
        self.token = token
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        if len(data) != PACKET.size or self.transport is None:
            return
        magic, nonce, _tag = PACKET.unpack(data)
        expected = _encode_probe(self.token, nonce)
        if magic == MAGIC and hmac.compare_digest(data, expected):
            self.transport.sendto(data, addr)


class ProbeClient(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.transport: asyncio.DatagramTransport | None = None
        self.pending: dict[int, tuple[float, asyncio.Future[float], bytes]] = {}

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        if len(data) != PACKET.size:
            return
        magic, nonce, _tag = PACKET.unpack(data)
        if magic != MAGIC or nonce not in self.pending:
            return
        sent, future, expected = self.pending[nonce]
        if not hmac.compare_digest(data, expected):
            return
        self.pending.pop(nonce, None)
        if not future.done():
            future.set_result((time.perf_counter() - sent) * 1000.0)

    def error_received(self, exc: Exception) -> None:
        return


async def probe_endpoint(name: str, host: str, port: int, count: int,
                         interval_ms: int, timeout_ms: int, token: bytes) -> list[Sample]:
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        ProbeClient, remote_addr=(host, port), family=socket.AF_UNSPEC
    )
    assert isinstance(protocol, ProbeClient)
    results: list[Sample] = []
    try:
        for sequence in range(count):
            nonce = secrets.randbits(64)
            future: asyncio.Future[float] = loop.create_future()
            payload = _encode_probe(token, nonce)
            protocol.pending[nonce] = (time.perf_counter(), future, payload)
            assert protocol.transport is not None
            protocol.transport.sendto(payload)
            try:
                value = await asyncio.wait_for(future, timeout=timeout_ms / 1000.0)
                results.append(Sample(sequence, value))
            except asyncio.TimeoutError:
                protocol.pending.pop(nonce, None)
                results.append(Sample(sequence, None))
            if sequence + 1 < count:
                await asyncio.sleep(interval_ms / 1000.0)
    finally:
        transport.close()
    return results


def p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[index]


def summarize(samples: list[Sample]) -> dict[str, float | int]:
    rtts = [float(sample.rtt_ms) for sample in samples if sample.rtt_ms is not None]
    deltas = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
    lost = len(samples) - len(rtts)
    return {
        "sent": len(samples),
        "received": len(rtts),
        "lost": lost,
        "loss_percent": 100.0 * lost / len(samples) if samples else 0.0,
        "median_rtt_ms": statistics.median(rtts) if rtts else 0.0,
        "p95_rtt_ms": p95(rtts),
        "p95_inter_sample_jitter_ms": p95(deltas),
    }


async def run_server(host: str, port: int, token: bytes) -> None:
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: EchoServer(token), local_addr=(host, port), family=socket.AF_UNSPEC
    )
    print(f"UDP echo probe listening on {host}:{port}; Ctrl+C to stop", flush=True)
    try:
        await asyncio.Future()
    finally:
        transport.close()


def parse_target(value: str) -> tuple[str, str, int]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("target must be name=host:port")
    name, endpoint = value.split("=", 1)
    host, separator, port_text = endpoint.rpartition(":")
    if not separator or not name or not host:
        raise argparse.ArgumentTypeError("target must be name=host:port")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be an integer") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be in the range 1..65535")
    return name, host, port


async def run_probes(args: argparse.Namespace) -> int:
    if not args.target:
        print("Add at least one --target name=host:port", file=sys.stderr)
        return 2

    csv_rows: list[dict[str, str | int | float]] = []
    for name, host, port in args.target:
        print(f"\n{name}: {host}:{port} — {args.count} UDP echo probes")
        samples = await probe_endpoint(name, host, port, args.count,
                                       args.interval_ms, args.timeout_ms, args.token_bytes)
        summary = summarize(samples)
        print(
            f"received {summary['received']}/{summary['sent']} · "
            f"loss {summary['loss_percent']:.2f}% · "
            f"median {summary['median_rtt_ms']:.2f} ms · "
            f"p95 {summary['p95_rtt_ms']:.2f} ms · "
            f"p95 jitter {summary['p95_inter_sample_jitter_ms']:.2f} ms"
        )
        for sample in samples:
            csv_rows.append({
                "name": name,
                "host": host,
                "port": port,
                "sequence": sample.sequence,
                "rtt_ms": "" if sample.rtt_ms is None else f"{sample.rtt_ms:.4f}",
            })

    if args.csv:
        output = Path(args.csv)
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=["name", "host", "port", "sequence", "rtt_ms"])
            writer.writeheader()
            writer.writerows(csv_rows)
        print(f"\nCSV written to {output}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serve", action="store_true", help="run the UDP echo server")
    parser.add_argument("--bind", default="0.0.0.0", help="server bind address")
    parser.add_argument("--port", type=int, default=4435, help="UDP echo server port")
    parser.add_argument("--target", action="append", type=parse_target,
                        help="probe target as name=host:port; can be repeated")
    parser.add_argument("--token-env", default="NOLAG_PROBE_TOKEN",
                        help="environment variable holding the shared echo token")
    parser.add_argument("--count", type=int, default=120)
    parser.add_argument("--interval-ms", type=int, default=500)
    parser.add_argument("--timeout-ms", type=int, default=1000)
    parser.add_argument("--csv", help="optional CSV output path")
    args = parser.parse_args()
    if args.port < 1 or args.port > 65535:
        parser.error("--port must be in the range 1..65535")
    if args.count < 1 or args.interval_ms < 1 or args.timeout_ms < 1:
        parser.error("count, interval and timeout must be positive")
    token_text = os.environ.get(args.token_env, "")
    if len(token_text) < 16:
        parser.error(f"set {args.token_env} to a random token of at least 16 characters")
    args.token_bytes = token_text.encode("utf-8")
    try:
        if args.serve:
            asyncio.run(run_server(args.bind, args.port, args.token_bytes))
            return 0
        return asyncio.run(run_probes(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
