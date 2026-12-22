"""One connected League flow. No listener, DNS, credential or route management.

The trusted operator supplies two preconnected sockets in different namespaces.
The inner socket lives on a WireGuard-only link with the approved game /32
assigned locally there. Outer egress lives in the ordinary uplink namespace.
Never assign the game address to the host namespace. No kernel forwarding.
"""
from dataclasses import dataclass
from ipaddress import IPv4Address
from selectors import DefaultSelector, EVENT_READ
from socket import AF_INET, SOCK_DGRAM, SOL_SOCKET, SO_TYPE
from time import monotonic, time

Endpoint = tuple[str, int]


@dataclass(frozen=True)
class Lease:
    game: Endpoint
    client: Endpoint
    peer: bytes
    expires: int

    def validate(self, observed: Endpoint, allowed: Endpoint, now: int):
        for endpoint in (self.game, self.client):
            if (type(endpoint) is not tuple or len(endpoint) != 2
                    or type(endpoint[0]) is not str or type(endpoint[1]) is not int
                    or str(IPv4Address(endpoint[0])) != endpoint[0]):
                raise ValueError("Noncanonical endpoint")
        if type(self.expires) is not int or type(self.peer) is not bytes:
            raise ValueError("Invalid peer or deadline")
        ip = IPv4Address(self.game[0])
        if (not ip.is_global or ip.is_multicast or ip.is_reserved
                or not 1024 <= self.game[1] <= 65535
                or self.game != observed or self.game != allowed
                or self.client[0] != "10.77.1.3" or not 1024 <= self.client[1] <= 65535
                or len(self.peer) != 32 or not any(self.peer)
                or not 0 < self.expires - now <= 900):
            raise ValueError("Invalid or expired League flow")


def exchange(inner, outer, client, target, deadline, trusted, cancelled, *, limit=300000):
    """No addressing fields in payloads. Both directions are kernel peer-filtered."""
    with inner, outer, DefaultSelector() as sel:
        for sock, peer in ((inner, client), (outer, target)):
            if (sock.family != AF_INET or sock.getsockopt(SOL_SOCKET, SO_TYPE) != SOCK_DGRAM
                    or sock.getpeername() != peer):
                raise ValueError("UDP peer mismatch")
            sock.setblocking(False)
            sel.register(sock, EVENT_READ)
        sent = received = total = 0
        idle = monotonic() + 30
        while sent + received < limit and total < 64 * 1024 * 1024:
            if cancelled() or monotonic() >= min(deadline, idle) or not trusted():
                break
            for key, _ in sel.select(0.1):
                if (cancelled() or monotonic() >= min(deadline, idle) or not trusted()
                        or sent + received >= limit):
                    return sent, received
                data = key.fileobj.recv(1401)
                total += len(data)
                if not 0 < len(data) <= 1400 or total > 64 * 1024 * 1024:
                    return sent, received
                if key.fileobj is inner:
                    outer.send(data)
                    sent += 1
                elif sent:
                    inner.send(data)
                    received += 1
                else:
                    return sent, received
                idle = monotonic() + 30
        return sent, received


def relay(inner, outer, lease, observed, allowed, authenticated_peer, cancelled):
    """The supervisor must independently verify peer, namespaces and game tuple."""
    with inner, outer:
        now = int(time())
        lease.validate(observed, allowed, now)
        from socket import SO_BINDTODEVICE
        if inner.getsockname() != lease.game or inner.getsockopt(SOL_SOCKET, SO_BINDTODEVICE, 32).rstrip(b"\0") != b"nltrial":
            raise ValueError("Expected Linux SO_BINDTODEVICE on the isolated tunnel")
        return exchange(inner, outer, lease.client, lease.game,
                        monotonic() + lease.expires - time(),
                        lambda: time() < lease.expires and authenticated_peer() == lease.peer,
                        cancelled)
