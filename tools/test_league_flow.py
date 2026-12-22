import unittest
from socket import socket, AF_INET, SOCK_DGRAM
from time import monotonic
from threading import Thread
from tools.league_flow import Lease, exchange


class FlowTests(unittest.TestCase):
    def test_scope(self):
        game = ("11.12.13.14", 54000)  # Validation only. No socket connects here.
        lease = Lease(game, ("10.77.1.3", 55555), bytes(range(32)), 105)
        lease.validate(game, game, 100)
        for obs, pin, now in [(game, game, 105), (game, ("11.12.13.14", 54001), 100),
                              (("11.12.13.15", 54000), game, 100)]:
            with self.assertRaises(ValueError):
                lease.validate(obs, pin, now)

    def pair(self):
        a, b = socket(AF_INET, SOCK_DGRAM), socket(AF_INET, SOCK_DGRAM)
        for s in (a, b):
            self.addCleanup(s.close)
            s.bind(("127.0.0.1", 0))
            s.settimeout(2)
        a.connect(b.getsockname())
        b.connect(a.getsockname())
        return a, b

    def test_return_and_teardown(self):
        client, inner = self.pair()
        outer, target = self.pair()
        result = []
        worker = Thread(target=lambda: result.append(exchange(
            inner, outer, client.getsockname(), target.getsockname(),
            monotonic() + 3, lambda: True, lambda: False, limit=2)))
        worker.start()
        with socket(AF_INET, SOCK_DGRAM) as other:
            other.sendto(b"foreign", inner.getsockname())
        client.send(b"request")
        self.assertEqual(target.recv(32), b"request")
        target.send(b"response")
        self.assertEqual(client.recv(32), b"response")
        worker.join(4)
        self.assertEqual(result, [(1, 1)])
        self.assertEqual((inner.fileno(), outer.fileno()), (-1, -1))

    def test_revoked_cancelled_expired(self):
        for trusted, stop, lifetime in [(False, False, 2), (True, True, 2), (True, False, -1)]:
            client, inner = self.pair()
            outer, target = self.pair()
            client.send(b"blocked")
            self.assertEqual(exchange(inner, outer, client.getsockname(), target.getsockname(),
                                      monotonic() + lifetime, lambda: trusted, lambda: stop), (0, 0))
