from contextlib import ExitStack
from time import time
from unittest import TestCase
from unittest.mock import patch
from tools import league_namespace as ns
from tools.league_flow import Lease


class Namespace(TestCase):
    def test_rollback_at_every_setup_step(self):
        lease = Lease(("11.12.13.14", 54000), ("10.77.1.3", 55000), bytes(range(32)), int(time())+900)
        calls = []

        def execute(*args, data=None):
            calls.append(args)
            if len(calls) == failure:
                raise OSError("operation failed")
            if ns.NFT in args:
                self.assertIn(b"udp sport 55000 udp dport 54000", data)
                self.assertIn(b"udp sport 54000 udp dport 55000", data)
                self.assertNotIn(b"masquerade", data)
                self.assertEqual(data.count(b"policy drop"), 3)

        def setup():
            with patch.object(ns, "_run", execute), ExitStack() as stack:
                ns._setup(stack, "nltest", lease, bytes(range(32)))

        failure = 0
        setup()
        self.assertEqual(calls[-1], (ns.IP,"netns","delete","nltest"))
        for failure in range(1,len(calls)):
            calls.clear()
            with self.assertRaises(OSError):
                setup()
            if failure == 1:
                self.assertEqual(len(calls),1)
            else:
                self.assertEqual(calls[-1], (ns.IP,"netns","delete","nltest"))
            self.assertEqual((ns.IP,"link","delete","nltest") in calls, failure==4)

    def test_watchdog(self):
        with patch.object(ns.os,"waitpid",create=True,return_value=(123,0)) as wait, \
             patch.object(ns.os,"kill") as kill, \
             patch.object(ns.os,"WNOHANG",1,create=True), \
             patch.object(ns.os,"waitstatus_to_exitcode",return_value=0,create=True):
            self.assertTrue(ns._watch(123,float("inf"),lambda:False))
            kill.assert_not_called()
            for deadline,stop in [(0,False),(float("inf"),True)]:
                self.assertFalse(ns._watch(123,deadline,lambda:stop))
                kill.assert_called_with(123,9)
                wait.assert_called_with(123,0)
