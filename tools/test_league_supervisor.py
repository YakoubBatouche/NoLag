import unittest
from unittest.mock import patch, MagicMock
from time import time
from tools.league_flow import Lease
from tools import league_supervisor as worker


class Supervisor(unittest.TestCase):
    def run_case(self, mode):
        game = ("11.12.13.14", 54000)
        lease = Lease(game, ("10.77.1.3", 55555), bytes(range(32)), int(time())+120)
        outer, inner = MagicMock(), MagicMock()
        for s in (outer, inner):
            s.__enter__.return_value = s
        with patch.object(worker, "_socket", side_effect=[outer, inner]), \
             patch.object(worker, "_read_peer", return_value=None if mode == "peer" else lease.peer), \
             patch.object(worker, "_enter") as enter, \
             patch.object(worker, "_is_isolated", return_value=mode!="shared"), \
             patch.object(worker.threading, "active_count", return_value=1), \
             patch.object(worker.socket, "SO_BINDTODEVICE", 25, create=True), \
             patch.object(worker, "relay", return_value=(1,1)) as relay:
            if mode == "bind":
                inner.bind.side_effect = OSError("bind")
            def call():
                return worker.supervise(7, lease, game, game,
                    lambda: mode == "cancel")
            if mode == "ok":
                self.assertEqual(call(), (1,1))
                outer.connect.assert_called_once_with(game)
                enter.assert_called_once_with(7)
                inner.bind.assert_called_once_with(game)
                inner.connect.assert_called_once_with(lease.client)
                relay.assert_called_once()
            else:
                with self.assertRaises((RuntimeError, OSError)):
                    call()
                relay.assert_not_called()
            if mode != "cancel":
                outer.__exit__.assert_called_once()
            if mode in ("bind", "ok"):
                inner.__exit__.assert_called_once()

    def test_worker(self):
        for mode in ["ok","cancel","shared","peer","bind"]:
            with self.subTest(mode=mode):
                self.run_case(mode)

    def test_peer_policy(self):
        import base64
        key = base64.b64encode(bytes(range(32)))
        with patch.object(worker.subprocess, "run") as run:
            run.return_value.stdout = key + b" 10.77.1.3/32"
            self.assertEqual(worker._read_peer(), bytes(range(32)))
            for bad in [b"0.0.0.0/0", b"10.77.1.3/32 extra", b"10.77.1.4/32"]:
                run.return_value.stdout = key + b" " + bad
                with self.assertRaises(ValueError):
                    worker._read_peer()
