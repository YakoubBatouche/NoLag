"""Offline model only. SQLite stands in for independently durable OS objects.
No WFP session, Windows service, network or real approval data is used.
"""
from dataclasses import dataclass, replace
from itertools import product
from pathlib import Path
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest


@dataclass(frozen=True)
class Flow:
    destination: str = "192.0.2.20"
    app: str = "fixture-a"
    protocol: str = "udp"
    source_port: int = 52000
    remote_port: int = 7000
    existing: bool = False
    existing_deny: bool = False


TARGET = Flow()
STEPS = ("intent", "blocks", "revalidated", "route", "stop",
         "route_absent", "restored", "released")
BASE = {"other_rule", "dns", "default"}


def inspect(objects, flow):
    if flow.existing_deny:
        return "blocked"
    if flow.destination != TARGET.destination:
        return "direct"
    match = replace(flow, existing=False) == TARGET
    if "blocks" in objects and not match:
        # An explicit assumption to test. ALE reauthorization is not a
        # demonstrated packet barrier on this host.
        if not flow.existing or "revalidated" in objects:
            return "blocked"
    return "relay" if "route" in objects else "direct"


def snapshot(db):
    return {r[0] for r in db.execute("SELECT name FROM objects")}


def transition(db, step):
    current = snapshot(db)
    required = {
        "intent": BASE,
        "blocks": BASE | {"intent"},
        "revalidated": BASE | {"intent", "blocks"},
        "route": BASE | {"intent", "blocks", "revalidated"},
        "stop": BASE | {"intent"},
        "route_absent": BASE | {"stop"},
        "restored": BASE | {"route_absent"},
        "released": BASE | {"restored"},
    }
    if not required[step] <= current:
        raise ValueError("missing precondition")
    if step in STEPS[:4] and current != required[step]:
        raise ValueError("ambiguous or replayed activation")
    if step in STEPS[5:] and "route" in current:
        raise ValueError("route still present")
    if step == "released" and current - BASE - set(STEPS):
        raise ValueError("unexpected ownership")
    with db:
        if step == "stop":
            db.execute("DELETE FROM objects WHERE name='route'")
        if step == "released":
            db.executemany("DELETE FROM objects WHERE name=?", [(x,) for x in STEPS])
        else:
            db.execute("INSERT OR IGNORE INTO objects VALUES (?)", (step,))


def recover(db):
    if snapshot(db) == BASE:
        return
    for step in STEPS[4:]:
        transition(db, step)


def initialize(db):
    with db:
        db.execute("CREATE TABLE objects (name TEXT PRIMARY KEY)")
        db.executemany("INSERT INTO objects VALUES (?)", [(x,) for x in BASE])


class DestinationLab(unittest.TestCase):
    def test_owner_crash_at_every_boundary(self):
        for at in range(len(STEPS)):
            with self.subTest(step=STEPS[at]), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "objects.sqlite"
                worker = subprocess.run([sys.executable, "-I", "-B", __file__,
                                         "fixture", str(path), str(at)], timeout=10)
                self.assertEqual(worker.returncode, 43)
                db = sqlite3.connect(path)
                try:
                    before = snapshot(db)
                    self.assertTrue(BASE <= before)
                    self.assertEqual("route" in before, at == 3)
                    if "route" in before:
                        self.assertTrue({"intent", "blocks", "revalidated"} <= before)
                        self.assertEqual(inspect(before, replace(TARGET, app="other",
                                                                 existing=True)), "blocked")
                    recover(db)
                    recover(db)
                    self.assertEqual(snapshot(db), BASE)
                    self.assertEqual(inspect(snapshot(db), TARGET), "direct")
                finally:
                    db.close()

    def test_exact_tuple_matrix(self):
        objects = BASE | set(STEPS[:4])
        for dest, app, proto, src, dst, old, deny in product(
                [TARGET.destination, "192.0.2.21"], [TARGET.app, "other", None],
                ["udp", "tcp", None], [52000, 52001], [7000, 7001],
                [False, True], [False, True]):
            flow = Flow(dest, app, proto, src, dst, old, deny)
            expected = "blocked"
            if not deny and dest != TARGET.destination:
                expected = "direct"
            elif not deny and (app, proto, src, dst) == ("fixture-a", "udp", 52000, 7000):
                expected = "relay"
            self.assertEqual(inspect(objects, flow), expected)

    def test_release_rejected_until_restoration(self):
        db = sqlite3.connect(":memory:")
        try:
            initialize(db)
            for step in STEPS[:-1]:
                if step == "route":
                    with self.assertRaises(ValueError):
                        transition(db, "blocks")
                transition(db, step)
                if step != "restored":
                    with self.assertRaises(ValueError):
                        transition(db, "released")
            transition(db, "released")
            self.assertEqual(snapshot(db), BASE)
        finally:
            db.close()

    def test_failed_removal_keeps_guard(self):
        db = sqlite3.connect(":memory:")
        try:
            initialize(db)
            for step in STEPS[:4]:
                transition(db, step)
            db.execute("""CREATE TRIGGER refuse BEFORE DELETE ON objects
                        WHEN old.name='route' BEGIN SELECT RAISE(ABORT,'busy'); END""")
            with self.assertRaises(sqlite3.IntegrityError):
                recover(db)
            self.assertTrue({"route", "blocks", "revalidated"} <= snapshot(db))
            with self.assertRaises(ValueError):
                transition(db, "released")
            db.execute("DROP TRIGGER refuse")
            recover(db)
            self.assertEqual(snapshot(db), BASE)
        finally:
            db.close()

    def test_missing_barriers_leak(self):
        objects = BASE | set(STEPS[:4])
        old = replace(TARGET, app="other", existing=True)
        self.assertEqual(inspect(objects - {"blocks"}, old), "relay")
        self.assertEqual(inspect(objects - {"revalidated"}, old), "relay")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "fixture":
        connection = sqlite3.connect(sys.argv[2])
        initialize(connection)
        for event in STEPS[:int(sys.argv[3])+1]:
            transition(connection, event)
        os._exit(43)  # Abrupt exit without application teardown.
    unittest.main()
