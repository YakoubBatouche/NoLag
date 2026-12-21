import asyncio
import unittest

from .probe import EchoServer, _encode_probe, probe_endpoint, summarize


class FakeDatagramTransport:
    def __init__(self):
        self.sent = []

    def sendto(self, data, addr):
        self.sent.append((data, addr))


class ProbeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        loop = asyncio.get_running_loop()
        self.token = b"test-token-that-is-long-enough"
        self.server_transport, _ = await loop.create_datagram_endpoint(
            lambda: EchoServer(self.token),
            local_addr=("127.0.0.1", 0),
        )
        self.port = self.server_transport.get_extra_info("sockname")[1]

    async def asyncTearDown(self):
        self.server_transport.close()

    async def test_local_echo_reports_received_rtt_samples(self):
        samples = await probe_endpoint(
            "loopback", "127.0.0.1", self.port,
            count=5, interval_ms=1, timeout_ms=250, token=self.token,
        )
        summary = summarize(samples)
        self.assertEqual(summary["sent"], 5)
        self.assertEqual(summary["received"], 5)
        self.assertEqual(summary["lost"], 0)
        self.assertGreaterEqual(summary["median_rtt_ms"], 0)

    async def test_echo_server_does_not_reflect_unauthenticated_frames(self):
        server = EchoServer(self.token)
        fake_transport = FakeDatagramTransport()
        server.connection_made(fake_transport)
        peer = ("127.0.0.1", 50000)
        server.datagram_received(_encode_probe(b"wrong-secret-value", 42), peer)
        self.assertEqual(fake_transport.sent, [])
        valid = _encode_probe(self.token, 43)
        server.datagram_received(valid, peer)
        self.assertEqual(fake_transport.sent, [(valid, peer)])

    async def test_summary_counts_missing_replies_as_loss(self):
        from .probe import Sample
        summary = summarize([Sample(0, 10.0), Sample(1, None), Sample(2, 20.0)])
        self.assertEqual(summary["loss_percent"], 100.0 / 3.0)
        self.assertEqual(summary["received"], 2)


if __name__ == "__main__":
    unittest.main()
