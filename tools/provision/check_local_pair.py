"""Run explicitly with a trusted directory of Windows relay tools, no registry writes."""
import csv
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time


def endpoint(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def check(args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, timeout=10,
                          creationflags=subprocess.CREATE_NO_WINDOW, **kwargs)


def main(binary_dir):
    relay = binary_dir / "nolag-relay.exe"
    issuer = binary_dir / "nolag-provisioner.exe"
    script = Path(__file__).resolve().with_name("Import-NoLagLocalPair.ps1")
    # Protect newly generated ephemeral keys before any private material exists.
    with tempfile.TemporaryDirectory(prefix="nolag-pair-") as folder:
        root = Path(folder)
        sid = next(csv.reader(check(["whoami", "/user", "/fo", "csv", "/nh"]).stdout.decode().splitlines()))[1]
        check(["icacls", root, "/inheritance:r", "/grant:r", "*" + sid + ":(OI)(CI)F"])
        private, public = root / "sk", root / "pk"
        check([issuer, "keygen", "--private-key", private, "--public-key", public])
        policy = root / "policy.json"
        policy.write_text(json.dumps({"allowedDestinations": ["203.0.113.1/32"],
                                     "allowedUdpPorts": [{"start": 27000, "end": 27000}]}))
        procs, files, endpoints = [], [], []
        try:
            for i in range(2):
                health, admin = endpoint(socket.SOCK_STREAM), endpoint(socket.SOCK_STREAM)
                while health == admin:
                    admin = endpoint(socket.SOCK_STREAM)
                addr = "127.0.0.1:" + str(endpoint(socket.SOCK_DGRAM))
                endpoints.append(addr)
                env = {k: v for k, v in os.environ.items()
                       if not k.upper().startswith("NOLAG_") and not k.upper().endswith("PROXY")}
                env.update(NOLAG_RELAY_ADMIN_TOKEN=secrets.token_hex(32),
                           NOLAG_COORDINATOR_PUBLIC_KEY=public.read_text().strip(), NO_PROXY="*")
                proc = subprocess.Popen([relay, "--bind", addr, "--health-bind", f"127.0.0.1:{health}",
                                         "--admin-bind", f"127.0.0.1:{admin}", "--policy", policy],
                                        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        creationflags=subprocess.CREATE_NO_WINDOW)
                procs.append(proc)
                for _ in range(50):
                    if proc.poll() is not None:
                        raise RuntimeError("Local test relay did not start")
                    conn = http.client.HTTPConnection("127.0.0.1", health, timeout=1)
                    try:
                        conn.request("GET", "/healthz")
                        if conn.getresponse().status == 200:
                            break
                    except OSError:
                        time.sleep(.1)
                    finally:
                        conn.close()
                else:
                    raise RuntimeError("Health deadline exceeded")
                rows = [r.split() for r in check(["netstat", "-ano"]).stdout.decode(errors="ignore").splitlines()
                        if r.split() and r.split()[-1] == str(proc.pid)]
                expected = {addr, f"127.0.0.1:{admin}", f"127.0.0.1:{health}"}
                if {r[1] for r in rows} != expected:
                    raise RuntimeError("Unexpected socket inventory")
                output = root / f"sample{i}.json"
                check([issuer, "issue-session", "--signing-key", private,
                       "--admin-url", f"http://127.0.0.1:{admin}", "--relay-address", addr,
                       "--game-id", "league-of-legends", "--region-id", "frankfurt",
                       "--lifetime-secs", "60", "--output", output], env=env)
                files.append(output)
            a, b = [json.loads(f.read_bytes()) for f in files]
            assert endpoints[0] != endpoints[1]
            assert a["claims"]["sessionId"] != b["claims"]["sessionId"] and a["psk"] != b["psk"]
            assert [entry["claims"]["relayAddr"] for entry in (a, b)] == endpoints
            print("Two separate loopback relays accepted distinct signed League sessions.")
            # A signature on one endpoint is not valid for the other endpoint.
            a["claims"]["relayAddr"] = endpoints[1]
            conn = http.client.HTTPConnection("127.0.0.1", admin, timeout=2)
            try:
                conn.request("POST", "/admin/provision-session", json.dumps(a),
                             {"Content-Type": "application/json",
                              "Authorization": "Bearer " + env["NOLAG_RELAY_ADMIN_TOKEN"]})
                status = conn.getresponse().status
                assert status in (400, 401, 403), status
                print("Tampered endpoint rejected:", status)
            finally:
                conn.close()
            command = ["pwsh", "-NoProfile", "-File", script, "-InspectOnly", "-RelayA", files[0], "-RelayB"]
            result = check(command + [files[1]])
            assert b"Nothing imported" in result.stdout
            print("Importer accepted the pair structure without writing.")
            try:
                check(command + [files[0]])
            except subprocess.CalledProcessError as e:
                assert b"separate relay endpoints" in e.stderr
                print("Duplicate endpoint rejected.")
            else:
                raise AssertionError("Duplicate endpoint accepted")
        finally:
            for proc in procs:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=5)
    print("Fixture stopped. Temporary inputs removed.")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
