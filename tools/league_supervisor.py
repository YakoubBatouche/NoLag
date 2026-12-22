"""Single-thread Linux worker. Supply a pinned namespace FD and a trusted
peer reader from the operator. No namespace creation or general forwarding.
Requires Python 3.12+ for os.setns. Never run inside a shared service thread.
"""
import base64
import os
import subprocess
import socket
import threading
from contextlib import ExitStack
from time import time
from tools.league_flow import relay


def _enter(fd):
    os.setns(fd, os.CLONE_NEWNET)


def _is_isolated():
    return ({name for _, name in socket.if_nameindex()} == {"nltrial", "lo"}
            and int(open_forwarding()) == 0)


def open_forwarding():
    with open("/proc/sys/net/ipv4/ip_forward", encoding="ascii") as flag:
        return flag.read().strip()


def _socket():
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def _read_peer():
    # Query only public identity and allowed addresses. Never request a key dump.
    result = subprocess.run(
        ["/usr/bin/wg", "show", "nltrial", "allowed-ips"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=1, check=True, env={"LC_ALL": "C"})
    fields = result.stdout.split()
    if len(fields) != 2 or fields[1] != b"10.77.1.3/32":
        raise ValueError("Unexpected peer scope")
    return base64.b64decode(fields[0], validate=True)


def supervise(namespace_fd, lease, observed, allowed, cancelled):
    from time import monotonic
    cached = None
    checked = -1.0

    def authenticated_peer():
        nonlocal checked, cached
        if monotonic() - checked >= 0.25:
            cached = _read_peer()
            checked = monotonic()
        return cached

    # Parent owns cleanup. Exit worker on return or failure.
    lease.validate(observed, allowed, int(time()))
    if threading.active_count() != 1 or cancelled():
        raise RuntimeError("Expected a dedicated active worker")
    with ExitStack() as stack:
        outer = stack.enter_context(_socket())
        outer.connect(lease.game)
        if outer.getsockname()[0] == lease.game[0]:
            raise ValueError("Destination is local")
        _enter(namespace_fd)
        if not _is_isolated() or authenticated_peer() != lease.peer or cancelled():
            raise RuntimeError("Tunnel isolation or peer verification failed")
        inner = stack.enter_context(_socket())
        inner.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"nltrial\0")
        inner.bind(lease.game)
        inner.connect(lease.client)
        return relay(inner, outer, lease, observed, allowed, authenticated_peer, cancelled)
