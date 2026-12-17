"""Exercise the real ara-client inside tun_lifecycle.sh's disposable namespace."""
import json
import os
import socket
import subprocess
import sys


def ip(*args):
    return json.loads(subprocess.check_output(["ip", "-j", *args]))


def remove_test_link():
    links = [item for item in ip("-d", "link", "show") if item["ifname"] != "lo"]
    if len(links) != 1 or links[0].get("linkinfo", {}).get("info_kind") != "tun":
        raise RuntimeError("expected exactly the new TUN in this lab")
    name = links[0]["ifname"]
    addresses = ip("-4", "address", "show", "dev", name)
    if not any(a["local"] == "198.18.0.1" and a["prefixlen"] == 24
               for item in addresses for a in item["addr_info"]):
        raise RuntimeError("refusing to remove a different interface")
    subprocess.run(["ip", "link", "del", "dev", name], check=True)


def main(exe):
    if not __debug__:
        raise RuntimeError("test assertions must be enabled")
    ns = [os.readlink("/proc/self/ns/" + n) for n in ("net", "mnt")]
    init = [os.readlink("/proc/1/ns/" + n) for n in ("net", "mnt")]
    if (any(a == b for a, b in zip(ns, init))
            or os.environ.get("ARA_TUN_LIFECYCLE_LAB") != ",".join(ns)
            or [i["ifname"] for i in ip("link", "show")] != ["lo"]):
        raise RuntimeError("only run in the empty tun_lifecycle.sh lab")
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


if __name__ == "__main__":
    main(sys.argv[1])
