"""Exercise the real ara-client inside tun_lifecycle.sh's disposable namespace."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def ip(*args):
    return json.loads(subprocess.check_output(["ip", "-j", *args]))


def test_link():
    links = [item for item in ip("-d", "link", "show") if item["ifname"] != "lo"]
    if len(links) != 1 or links[0].get("linkinfo", {}).get("info_kind") != "tun":
        raise RuntimeError("expected exactly the new TUN in this lab")
    name = links[0]["ifname"]
    addresses = ip("-4", "address", "show", "dev", name)
    if not any(a["local"] == "198.18.0.1" and a["prefixlen"] == 24
               for item in addresses for a in item["addr_info"]):
        raise RuntimeError("refusing to remove a different interface")
    return name


def remove_test_link():
    subprocess.run(["ip", "link", "del", "dev", test_link()], check=True)



LAB_ROUTE = "198.19.0.0/24"
THIRD_PARTY = "198.18.2.0/24"


def exact_route(prefix):
    return ip("-4", "-N", "route", "show", "table", "main", "exact", prefix)


def route(command, prefix, device, protocol, metric):
    subprocess.run(["ip", "-4", "route", command, prefix, "dev", device,
                    "proto", protocol, "scope", "link", "metric", metric, "table", "main"],
                   check=True)


@contextmanager
def count_ip_invocations():
    require_lab()
    for row in Path("/proc/self/mountinfo").read_text().splitlines():
        options = row.split(" - ", 1)[0].split()[6:]
        if any(option.startswith(("shared:", "master:", "propagate_from:")) for option in options):
            raise RuntimeError("private mount propagation required for the ip wrapper")
    absolute_ip = "/usr/sbin/ip"
    with tempfile.TemporaryDirectory(prefix="ara-c4-route-audit-") as tmp:
        real, log, wrapper = (Path(tmp) / name for name in ("ip.real", "calls", "ip"))
        shutil.copyfile(absolute_ip, real)
        real.chmod(0o700)
        log.touch()
        wrapper.write_text(
            "#!/usr/bin/python3 -I\n"
            "import os, sys\n"
            f"with open({str(log)!r}, 'a') as out: print(os.getppid(), file=out)\n"
            f"os.execv({str(real)!r}, [{absolute_ip!r}, *sys.argv[1:]])\n"
        )
        wrapper.chmod(0o700)
        subprocess.run(["mount", "--bind", str(wrapper), absolute_ip], check=True)
        try:
            yield lambda pid: log.read_text().splitlines().count(str(pid))
        finally:
            subprocess.run(["umount", absolute_ip], check=True)


def verify_route_recovery(exe):
    with count_ip_invocations() as ip_calls:
        verify_route_recovery_with_count(exe, ip_calls)


def verify_route_recovery_with_count(exe, ip_calls):
    require_lab()
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    assert not exact_route(LAB_ROUTE) and not exact_route(THIRD_PARTY)
    cmd = [exe, "tun", "observe", "--address", "198.18.0.1/24", "--packets", "1",
           "--timeout-secs", "4", "--repair-lab-route"]
    route("add", THIRD_PARTY, "lo", "static", "77")
    unrelated = exact_route(THIRD_PARTY)
    assert len(unrelated) == 1
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        assert p.stdout.readline().strip() == "tun_ready generation=1"
        dev = test_link()
        own = exact_route(LAB_ROUTE)
        assert len(own) == 1 and own[0]["dev"] == dev
        assert str(own[0]["protocol"]) == "99" and own[0]["metric"] == 4242
        # Install costs three ip calls; the subscribed self-notification is audited once.
        cutoff = time.monotonic() + 0.7
        while ip_calls(p.pid) < 4:
            assert time.monotonic() < cutoff, "did not audit the initial notification"
            time.sleep(0.01)
        before = ip_calls(p.pid)
        time.sleep(0.35)
        assert ip_calls(p.pid) == before, "stable route caused periodic child processes"

        commands = []
        event_route = "198.18.3.0/24"
        assert not exact_route(event_route)
        for _ in range(4):
            commands += [f"route {action} {event_route} dev lo proto static scope link metric 78"
                         for action in ("add", "del")]
        subprocess.run(["ip", "-4", "-batch", "-"], input="\n".join(commands) + "\n",
                       text=True, check=True)
        time.sleep(0.18)
        audits = ip_calls(p.pid) - before
        assert 0 < audits < len(commands), (audits, commands)
        assert exact_route(LAB_ROUTE) == own and exact_route(THIRD_PARTY) == unrelated
        assert not exact_route(event_route)
        route("del", LAB_ROUTE, dev, "99", "4242")
        deleted_ns = time.monotonic_ns()
        assert p.stdout.readline().strip() == "tun_route_restored generation=1 route=" + LAB_ROUTE
        recovered_ms = (time.monotonic_ns() - deleted_ns) / 1_000_000
        assert exact_route(LAB_ROUTE) == own and exact_route(THIRD_PARTY) == unrelated
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("198.18.0.1", 0))
            udp.sendto(b"ara", ("198.19.0.2", 9000))
        tail, _ = p.communicate(timeout=3)
        assert p.returncode == 0 and "packets=1 bytes=31 generation=1" in tail, tail
        assert not exact_route(LAB_ROUTE) and exact_route(THIRD_PARTY) == unrelated
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()

    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        assert p.stdout.readline().strip() == "tun_ready generation=1"
        remove_test_link()
        assert p.stdout.readline().strip() == "tun_ready generation=2"
        assert exact_route(LAB_ROUTE)[0]["dev"] == test_link()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("198.18.0.1", 0))
            udp.sendto(b"ara", ("198.19.0.2", 9000))
        tail, _ = p.communicate(timeout=3)
        assert p.returncode == 0 and "packets=1 bytes=31 generation=2" in tail, tail
        assert not exact_route(LAB_ROUTE)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()

    route("add", LAB_ROUTE, "lo", "static", "51")
    conflict = exact_route(LAB_ROUTE)
    assert len(conflict) == 1
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
    assert result.returncode != 0 and not result.stdout and "AlreadyExists" in result.stderr
    assert exact_route(LAB_ROUTE) == conflict and exact_route(THIRD_PARTY) == unrelated
    assert [i["ifname"] for i in ip("link", "show")] == ["lo"]
    route("del", LAB_ROUTE, "lo", "static", "51")
    route("del", THIRD_PARTY, "lo", "static", "77")
    print("tun_route_repair=PASS fixed_egress=PASS conflict_unchanged=PASS third_party_unchanged=PASS "
          f"route_cleanup=PASS generation=1 delete_ack_to_restore_report_ms={recovered_ms:.2f} "
          f"idle_ip_invocations=0 idle_ms=350 burst_hints=8 burst_audits={audits} generation_rebind=PASS")


def require_lab():
    if not __debug__:
        raise RuntimeError("test assertions must be enabled")
    ns = [os.readlink("/proc/self/ns/" + n) for n in ("net", "mnt")]
    init = [os.readlink("/proc/1/ns/" + n) for n in ("net", "mnt")]
    if (any(a == b for a, b in zip(ns, init))
            or os.environ.get("ARA_TUN_LIFECYCLE_LAB") != ",".join(ns)
            or [i["ifname"] for i in ip("link", "show")] != ["lo"]):
        raise RuntimeError("only run in the empty tun_lifecycle.sh lab")


def main(exe):
    require_lab()
    cmd = [exe, "tun", "observe", "--address", "198.18.0.1/24", "--packets", "2", "--timeout-secs"]
    timed = subprocess.run(cmd + ["1"], capture_output=True, text=True, timeout=4)
    assert timed.returncode != 0 and "tun_ready generation=1" in timed.stdout
    assert "TimedOut" in timed.stderr, timed.stderr
    for twice in [False, True]:
        p = subprocess.Popen(cmd + ["5"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            assert p.stdout.readline().strip() == "tun_ready generation=1"
            remove_test_link()
            assert p.stdout.readline().strip() == "tun_ready generation=2"
            if twice:
                remove_test_link()
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.bind(("198.18.0.1", 0))
                    for payload in (b"ara", b"linux"):
                        udp.sendto(payload, ("198.18.0.2", 9000))
            tail = p.stdout.read()
            rc = p.wait(timeout=3)
            if twice:
                assert rc != 0 and "UnexpectedEof" in tail and "generation=3" not in tail, tail
            else:
                assert rc == 0 and "packets=2 bytes=64 generation=2" in tail, tail
            assert [i["ifname"] for i in ip("link", "show")] == ["lo"]
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
    print("tun_observe=PASS timeout=PASS automatic_reopen=PASS replacement_budget=PASS verified_ipv4_packets=2 verified_ipv4_bytes=64")
    verify_route_recovery(exe)


if __name__ == "__main__":
    main(sys.argv[1])
