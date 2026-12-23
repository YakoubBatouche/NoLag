"""One ephemeral Linux network namespace per approved League flow.

Run only under a bounded service unit with KillMode=control-group and a
separate cleanup owner. No host forwarding, NAT or permanent rule changes.
"""
import base64
import os
import secrets
import signal
import threading
import subprocess
import time
from contextlib import ExitStack
from tools.league_supervisor import supervise

IP = "/usr/sbin/ip"
WG = "/usr/bin/wg"
NFT = "/usr/sbin/nft"


def _run(*args, data=None):
    subprocess.run(args, input=data, check=True, timeout=4, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})


def _setup(stack, name, lease, key):
    # An exclusive name collision must never trigger deletion of a foreign link.
    _run(IP, "netns", "add", name)
    stack.callback(_run, IP, "netns", "delete", name)
    ns = (IP, "netns", "exec", name)
    _run(*ns, "/usr/sbin/sysctl", "-q", "-w", "net.ipv4.ip_forward=0",
         "net.ipv6.conf.all.disable_ipv6=1")
    host_link = ExitStack()
    with host_link:
        _run(IP, "link", "add", name, "type", "wireguard")
        host_link.callback(_run, IP, "link", "delete", name)
        _run(IP, "link", "set", name, "netns", name)
        host_link.pop_all()
    link = (IP, "-n", name)
    _run(*link, "link", "set", name, "name", "nltrial")
    addr, port = lease.game
    client, source = lease.client
    # Drop non-game packets before the isolated local stack can reply.
    policy = f"""table inet scoped {{
 chain input {{ type filter hook input priority 0; policy drop;
 iifname "nltrial" ip saddr {client} ip daddr {addr} udp sport {source} udp dport {port} accept
 }}
 chain output {{ type filter hook output priority 0; policy drop;
 oifname "nltrial" ip saddr {addr} ip daddr {client} udp sport {port} udp dport {source} accept
 }}
 chain forward {{ type filter hook forward priority 0; policy drop; }}
}}
"""
    _run(*ns, NFT, "-f", "-", data=policy.encode("ascii"))
    _run(*link, "addr", "add", addr+"/32", "dev", "nltrial")
    _run(*ns, WG, "set", "nltrial", "listen-port", "4434", "private-key", "/dev/stdin",
         "peer", base64.b64encode(lease.peer).decode("ascii"), "allowed-ips", client+"/32",
         data=base64.b64encode(key)+b"\n")
    _run(*link, "link", "set", "nltrial", "mtu", "1420", "up")
    _run(*link, "route", "add", client+"/32", "dev", "nltrial", "src", addr)


def run(lease, observed, approved, private_key, cancelled):
    """Single-threaded trusted supervisor. Child dies on the parent's deadline."""
    if threading.active_count() != 1 or threading.current_thread() is not threading.main_thread():
        raise RuntimeError("Dedicated main thread required")
    lease.validate(observed, approved, int(time.time()))
    if len(private_key) != 32 or not any(private_key) or cancelled():
        raise ValueError("Missing ephemeral peer or cancelled")
    deadline = time.monotonic() + min(900, lease.expires - time.time())
    name = "nl"+secrets.token_hex(6)
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    with ExitStack() as stack:
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            previous = signal.signal(signum, stop)
            stack.callback(signal.signal, signum, previous)
        _setup(stack, name, lease, private_key)
        fd = os.open("/run/netns/"+name, os.O_RDONLY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        if stopping or cancelled() or time.monotonic() >= deadline:
            return False
        child = os.fork()
        if child == 0:
            try:
                counts = supervise(fd, lease, observed, approved, lambda: False)
                os._exit(0 if min(counts)>0 else 1)
            except BaseException:
                os._exit(1)
        return _watch(child, deadline, lambda: stopping or cancelled())


def _watch(child, deadline, cancelled):
    reaped = False
    try:
        while not cancelled() and time.monotonic() < deadline:
            pid, status = os.waitpid(child, os.WNOHANG)
            if pid:
                reaped = True
                return os.waitstatus_to_exitcode(status) == 0
            time.sleep(0.1)
        return False
    finally:
        if not reaped:
            try:
                os.kill(child, 9)
            except ProcessLookupError:
                pass
            os.waitpid(child, 0)
