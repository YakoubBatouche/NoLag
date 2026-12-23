"""Read-only Windows app ID probe and abstract lifecycle counterexamples.
No process handles, network calls, BFE sessions or policy changes.
"""
import ctypes as c
import os
from pathlib import Path
import unittest


class Blob(c.Structure):
    _fields_ = [("size", c.c_uint32), ("data", c.POINTER(c.c_ubyte))]


def app_id(path):
    api = c.WinDLL("fwpuclnt.dll", winmode=0x800)
    get = api.FwpmGetAppIdFromFileName0
    get.argtypes = [c.c_wchar_p, c.POINTER(c.POINTER(Blob))]
    get.restype = c.c_uint32
    free = api.FwpmFreeMemory0
    free.argtypes = [c.POINTER(c.c_void_p)]
    free.restype = None
    result = c.POINTER(Blob)()
    status = get(str(path), c.byref(result))
    if status:
        raise c.WinError(status)
    try:
        if not result or not result.contents.data or not 0 < result.contents.size <= 131072:
            raise ValueError("unexpected application identifier")
        return c.string_at(result.contents.data, result.contents.size)
    finally:
        free(c.cast(c.byref(result), c.POINTER(c.c_void_p)))


def safe_trace(events):
    route = guard = drained = False
    for event in events:
        if event == "policy":
            guard = True
        elif event == "revalidated":
            drained = guard
        elif event == "route":
            route = True
        elif event == "direct_confirmed":
            route = False
        elif event == "session_lost":
            guard = drained = False
        else:
            raise ValueError(event)
        if route and not (guard and drained):
            return False
    return not route and not guard


class Feasibility(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows API")
    def test_file_identity(self):
        root = Path(os.environ["SystemRoot"]) / "System32"
        first = app_id(root / "cmd.exe")
        self.assertEqual(first, app_id(root / "cmd.exe"))
        self.assertNotEqual(first, app_id(root / "where.exe"))

    def test_crash_order(self):
        start = ["policy", "revalidated", "route"]
        self.assertTrue(safe_trace(start + ["direct_confirmed", "session_lost"]))
        self.assertFalse(safe_trace(start + ["session_lost", "direct_confirmed"]))
        self.assertFalse(safe_trace(["policy", "route", "revalidated",
                                     "direct_confirmed", "session_lost"]))
        self.assertFalse(safe_trace(["route", "policy", "revalidated",
                                     "direct_confirmed", "session_lost"]))

class SharedRouteMatrix(unittest.TestCase):
    """Counterexamples for ALE block-only policy with a destination route.

    This is an abstract model, not a packet capture. A permitted datagram
    follows the routing table. A denied one cannot continue on another path.
    """

    def test_transition_order(self):
        from itertools import permutations
        accepted = []
        for up in permutations(("policy", "revalidated", "route")):
            for down in permutations(("direct_confirmed", "session_lost")):
                if safe_trace(up + down):
                    accepted.append(up + down)
        self.assertEqual(accepted, [
            ("policy", "revalidated", "route", "direct_confirmed", "session_lost")
        ])

    def test_non_target_cannot_stay_direct_under_shared_route(self):
        from itertools import product
        for foreign, other_port, tcp, existing, rechecked, guard, denied in product(
                (False, True), repeat=7):
            target = not (foreign or other_port or tcp)
            checked = guard and (not existing or rechecked)
            blocked = denied or (checked and not target)
            path = "blocked" if blocked else "tunnel"
            if denied:
                self.assertEqual(path, "blocked")
            elif target:
                self.assertEqual(path, "tunnel")
            else:
                self.assertNotEqual(path, "direct")
                if not guard or (existing and not rechecked):
                    self.assertEqual(path, "tunnel")
                else:
                    self.assertEqual(path, "blocked")
