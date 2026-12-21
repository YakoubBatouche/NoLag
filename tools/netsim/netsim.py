#!/usr/bin/env python3
"""Deterministic packet-path simulator used to test NoLag routing decisions.

This is a model, not a packet driver or a live network benchmark. All results are
synthetic and reproducible for a fixed seed and configuration.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import argparse
import json
import random
from typing import Iterable


@dataclass(frozen=True)
class PathConfig:
    name: str
    latency_ms: float
    jitter_ms: float = 0.0
    loss_percent: float = 0.0
    burst_start_percent: float = 0.0
    burst_length: int = 0
    reorder_percent: float = 0.0
    reorder_extra_ms: float = 0.0
    failure_at_ms: float | None = None

    def validate(self) -> None:
        if not self.name:
            raise ValueError("path name cannot be empty")
        if self.latency_ms < 0 or self.jitter_ms < 0 or self.reorder_extra_ms < 0:
            raise ValueError(f"{self.name}: latency and delay values must be non-negative")
        for label, value in (
            ("loss_percent", self.loss_percent),
            ("burst_start_percent", self.burst_start_percent),
            ("reorder_percent", self.reorder_percent),
        ):
            if not 0 <= value <= 100:
                raise ValueError(f"{self.name}: {label} must be between 0 and 100")
        if self.burst_length < 0:
            raise ValueError(f"{self.name}: burst_length must be non-negative")


@dataclass
class PathState:
    burst_remaining: int = 0


@dataclass(frozen=True)
class Arrival:
    sequence: int
    path: str
    sent_at_ms: float
    arrived_at_ms: float


@dataclass
class SimulationResult:
    sent: int
    delivered: int
    lost: int
    duplicate_copies: int
    out_of_order: int
    delivered_arrivals: list[Arrival] = field(default_factory=list)

    @property
    def loss_percent(self) -> float:
        return 100.0 * self.lost / self.sent if self.sent else 0.0

    def summary(self) -> dict[str, int | float]:
        return {
            "sent": self.sent,
            "delivered": self.delivered,
            "lost": self.lost,
            "loss_percent": round(self.loss_percent, 4),
            "duplicate_copies_discarded": self.duplicate_copies,
            "out_of_order_deliveries": self.out_of_order,
        }


def _transmit(path: PathConfig, state: PathState, rng: random.Random,
              sequence: int, sent_at_ms: float) -> Arrival | None:
    if path.failure_at_ms is not None and sent_at_ms >= path.failure_at_ms:
        return None

    if state.burst_remaining > 0:
        state.burst_remaining -= 1
        return None

    if rng.random() < path.loss_percent / 100.0:
        return None

    if path.burst_length and rng.random() < path.burst_start_percent / 100.0:
        state.burst_remaining = path.burst_length - 1
        return None

    delay = path.latency_ms
    if path.jitter_ms:
        delay += rng.uniform(-path.jitter_ms, path.jitter_ms)
    delay = max(0.0, delay)
    if rng.random() < path.reorder_percent / 100.0:
        delay += path.reorder_extra_ms
    return Arrival(sequence, path.name, sent_at_ms, sent_at_ms + delay)


def simulate_multipath(paths: Iterable[PathConfig], packet_count: int = 10_000,
                       interval_ms: float = 20.0, seed: int = 1) -> SimulationResult:
    """Duplicate each packet on every configured path; first arrival wins."""
    path_list = list(paths)
    if not path_list:
        raise ValueError("at least one path is required")
    if packet_count < 1 or interval_ms <= 0:
        raise ValueError("packet_count and interval_ms must be positive")
    for path in path_list:
        path.validate()

    rngs = [random.Random(seed + index * 1_000_003) for index in range(len(path_list))]
    states = [PathState() for _ in path_list]
    arrivals: list[Arrival] = []
    duplicate_copies = 0
    lost = 0

    for sequence in range(packet_count):
        sent_at = sequence * interval_ms
        copies = [
            arrival
            for path, state, rng in zip(path_list, states, rngs)
            if (arrival := _transmit(path, state, rng, sequence, sent_at)) is not None
        ]
        if not copies:
            lost += 1
            continue
        copies.sort(key=lambda item: item.arrived_at_ms)
        arrivals.append(copies[0])
        duplicate_copies += len(copies) - 1

    arrivals.sort(key=lambda item: item.arrived_at_ms)
    last_sequence = -1
    out_of_order = 0
    for arrival in arrivals:
        if arrival.sequence < last_sequence:
            out_of_order += 1
        last_sequence = max(last_sequence, arrival.sequence)

    delivered = packet_count - lost
    return SimulationResult(
        sent=packet_count,
        delivered=delivered,
        lost=lost,
        duplicate_copies=duplicate_copies,
        out_of_order=out_of_order,
        delivered_arrivals=arrivals,
    )


def simulate_failover(primary: PathConfig, backup: PathConfig, packet_count: int = 2_000,
                      interval_ms: float = 20.0, detect_after_ms: float = 250.0,
                      seed: int = 1) -> dict[str, float | int]:
    """Model a single active route with bounded failure detection then backup use."""
    primary.validate()
    backup.validate()
    if primary.failure_at_ms is None:
        raise ValueError("primary must define failure_at_ms for failover simulation")
    if detect_after_ms < 0:
        raise ValueError("detect_after_ms must be non-negative")

    primary_rng = random.Random(seed)
    backup_rng = random.Random(seed + 7_919)
    primary_state = PathState()
    backup_state = PathState()
    lost = 0
    first_backup_send: float | None = None
    primary_failure = primary.failure_at_ms
    switch_at = primary_failure + detect_after_ms

    for sequence in range(packet_count):
        sent_at = sequence * interval_ms
        chosen = backup if sent_at >= switch_at else primary
        state = backup_state if chosen is backup else primary_state
        rng = backup_rng if chosen is backup else primary_rng
        if _transmit(chosen, state, rng, sequence, sent_at) is None:
            lost += 1
        elif chosen is backup and first_backup_send is None:
            first_backup_send = sent_at

    actual_switch = max(0.0, switch_at - primary_failure)
    return {
        "sent": packet_count,
        "lost": lost,
        "loss_percent": round(100.0 * lost / packet_count, 4),
        "failure_detected_after_ms": actual_switch,
        "backup_first_used_at_ms": first_backup_send if first_backup_send is not None else -1.0,
    }


def _path_arg(value: str) -> PathConfig:
    """Parse name:latency_ms:jitter_ms:loss_percent."""
    parts = value.split(":")
    if len(parts) != 4:
        raise argparse.ArgumentTypeError("path must be name:latency_ms:jitter_ms:loss_percent")
    try:
        config = PathConfig(parts[0], float(parts[1]), float(parts[2]), float(parts[3]))
        config.validate()
        return config
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", action="append", type=_path_arg, required=True,
                        help="path definition; repeat for each independent path")
    parser.add_argument("--packets", type=int, default=10_000)
    parser.add_argument("--interval-ms", type=float, default=20.0)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    result = simulate_multipath(args.path, args.packets, args.interval_ms, args.seed)
    print(json.dumps(result.summary(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
