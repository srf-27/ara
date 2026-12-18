"""Calibrate only the canonical C5 15% system qdisc, not throughput.

Run as root: unshare --net --mount --propagation private -- \
    python3 -B bench/harness/calibrate_c5_native.py

No workload or addresses may be supplied. Preserve stdout for raw tc evidence.
The canonical apply script does not set a seed; this is not a seeded comparison.
"""
import json
import os
import re
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager

import check_c5_profile
import run_matrix

PROFILE = "loss-15-80ms-100m"
CLIENT, SERVER = ("arac5l", "198.18.42.1"), ("arac5r", "198.18.42.2")
NETWORK = "198.18.42.0/30"
PINGS = 160


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def command(*args, timeout=6):
    env = {**run_matrix.subprocess_env(), "LC_ALL": "C"}
    return subprocess.check_output(args, env=env, text=True, timeout=timeout).strip()


def namespace(pid, kind):
    return os.readlink(f"/proc/{pid}/ns/{kind}")


def ip_json(prefix, *args):
    return json.loads(command(*prefix, "ip", "-j", *args))


def fresh(prefix):
    links = ip_json(prefix, "link", "show")
    require(len(links) == 1 and links[0]["ifname"] == "lo" and "UP" not in links[0]["flags"],
            "fresh network namespace with only down lo required")
    require(not ip_json(prefix, "-4", "route", "show", "table", "main"), "unexpected existing route")


def stop(child):
    if child.poll() is None:
        child.terminate()
    child.wait(timeout=3)


def snapshot(legs, label):
    result = []
    for prefix, (dev, _) in legs:
        text = command(*prefix, "tc", "-s", "qdisc", "show", "dev", dev)
        rows = json.loads(command(*prefix, "tc", "-j", "-s", "qdisc", "show", "dev", dev))
        require(len(rows) == 1 and rows[0]["root"] and rows[0]["kind"] == "netem"
                and rows[0]["handle"] == run_matrix.ARA_NETEM_HANDLE, "unexpected qdisc")
        print(f"tc {label} {dev}:\n{text}\njson={json.dumps(rows, sort_keys=True)}", flush=True)
        result += rows
    return result


def delete_veth(prefix, dev):
    for location in (prefix, []):
        if any(link["ifname"] == dev for link in ip_json(location, "link", "show")):
            command(*location, "ip", "link", "del", dev)
            return


def configure(legs, stack):
    (left_ns, (left, _)), (right_ns, (right, _)) = legs
    command("ip", "link", "add", left, "type", "veth", "peer", "name", right)
    stack.callback(delete_veth, left_ns, left)
    command("ip", "link", "set", right, "netns", right_ns[2])
    command("ip", "link", "set", left, "netns", left_ns[2])
    for prefix, (dev, addr) in legs:
        command(*prefix, "ip", "link", "set", "dev", dev, "addrgenmode", "none")
        command(*prefix, "ip", "addr", "add", f"{addr}/30", "dev", dev)
        command(*prefix, "ip", "link", "set", "dev", dev, "up")
        command(*prefix, "ethtool", "-K", dev, "gro", "off", "gso", "off", "tso", "off")
    macs = []
    for prefix, (dev, _) in legs:
        (link,) = ip_json(prefix, "-d", "link", "show", "dev", dev)
        require(link["linkinfo"]["info_kind"] == "veth" and "LOWER_UP" in link["flags"],
                "expected owned connected veth")
        routes = ip_json(prefix, "-4", "route", "show", "table", "main")
        require(len(routes) == 1 and routes[0]["dst"] == NETWORK and routes[0]["dev"] == dev,
                "expected only the connected lab route")
        require(not any(link.get("addr_info") for link in ip_json(prefix, "-6", "addr", "show", "dev", dev)),
                "unexpected IPv6 address")
        print(f"owned_{dev}_route={json.dumps(routes, sort_keys=True)}", flush=True)
        macs.append(link["address"])
    for i, (prefix, (dev, _)) in enumerate(legs):
        peer = 1 - i
        command(*prefix, "ip", "neigh", "add", legs[peer][1][1], "lladdr", macs[peer],
                "nud", "permanent", "dev", dev)


def apply_qdiscs(legs, stack, forward, reverse):
    for (prefix, (dev, _)), profile in zip(legs, (forward, reverse)):
        print(command(*run_matrix.build_netem_script_args(dev, profile, True)), flush=True)
        command(*prefix, *run_matrix.build_netem_script_args(dev, profile, False))
        stack.callback(command, *prefix, "bash", str(run_matrix.NETEM_SCRIPT), "clear", "--iface", dev)


ZERO_MATCH = "loss-0-80ms-100m"
QUEUE_LIMIT = 1000
COUNTERS = ("packets", "bytes", "drops", "overlimits", "requeues")
QUEUE = ("qlen", "backlog")


def loss_profiles(profile_id=PROFILE):
    # Validate the canonical direction contract, including the rest of the manifest.
    check_c5_profile.reference(PROFILE)
    matrix = json.loads(run_matrix.DEFAULT_PROFILES.read_text(encoding="utf-8"))
    selected = PROFILE if profile_id == ZERO_MATCH else profile_id
    matches = [p for p in matrix["profiles"] if p["id"] == selected]
    require(len(matches) == 1, "unknown native qdisc profile")
    (forward,) = matches
    reverse = {**forward, "jitter_ms": 0, "loss_pct": 0, "burst_gemodel": None}
    if profile_id == ZERO_MATCH:
        reverse = {**reverse, "id": ZERO_MATCH}
        return reverse.copy(), reverse
    return forward, reverse


class _OwnedLegs(tuple):
    def __new__(cls, legs):
        result = super().__new__(cls, ((tuple(prefix), endpoint) for prefix, endpoint in legs))
        result.nets = tuple(namespace(prefix[2], "net") for prefix, _ in result)
        result.controller = tuple(namespace("self", k) for k in ("net", "mnt"))
        result.active = True
        return result


def _require_owned(legs):
    require(isinstance(legs, _OwnedLegs) and legs.active and os.geteuid() == 0,
            "seeded qdisc requires a live private_veth context")
    require(legs.controller == tuple(namespace("self", k) for k in ("net", "mnt"))
            and legs.nets == tuple(namespace(prefix[2], "net") for prefix, _ in legs)
            and all(namespace(prefix[2], "mnt") == legs.controller[1] for prefix, _ in legs),
            "seeded qdisc namespace ownership changed")


def _values(row, keys=COUNTERS + QUEUE):
    vals = tuple(row.get(k) for k in keys)
    require(all(type(v) is int and v >= 0 for v in vals), "invalid tc counter")
    return vals


def _require_clean(legs):
    for prefix, (dev, _) in legs:
        q = json.loads(command(*prefix, "tc", "-j", "-s", "qdisc", "show", "dev", dev))
        require(len(q) == 1 and q[0]["root"] is True and q[0]["kind"] == "noqueue"
                and q[0]["handle"] == "0:" and not any(_values(q[0])),
                f"refusing residual qdisc or counters on {dev}")


def _verify_options(opts, profile, seed):
    expect = {"seed": seed}
    if profile["delay_ms"]:
        expect["delay"] = dict(delay=profile["delay_ms"] / 1000,
                               jitter=profile["jitter_ms"] / 1000, correlation=0)
    if profile["rate_mbit"]:
        expect["rate"] = dict(rate=profile["rate_mbit"] * 125_000,
                              packetoverhead=0, cellsize=0, celloverhead=0)
    if burst := profile["burst_gemodel"]:
        expect["loss-gemodel"] = {k: burst[field] / 100 for k, field in
                                  (("p", "p_pct"), ("r", "r_pct"), ("1-h", "one_minus_h_pct"),
                                   ("1-k", "one_minus_k_pct"))}
    elif profile["loss_pct"]:
        expect["loss-random"] = dict(loss=profile["loss_pct"] / 100, correlation=0)
    limit = opts.get("limit")
    extras = {"limit", "ecn", "gap"}
    require(type(limit) is int and limit == QUEUE_LIMIT and opts.get("ecn", False) is False
            and opts.get("gap", 0) == 0 and {k: v for k, v in opts.items() if k not in extras} == expect,
            "kernel qdisc seed/options readback differs from the selected profile")


class _SeededArm:
    def __init__(self, legs, profiles, seeds):
        self.legs = legs
        self.seeds = seeds
        self.phase = "installed"
        installed = snapshot(legs, "seeded installed")
        for row, p, seed in zip(installed, profiles, seeds, strict=True):
            _verify_options(row["options"], p, seed)
            require(not any(_values(row)), "seeded qdisc already has traffic")
        self.options = self._options(installed)

    @staticmethod
    def _options(rows):
        return tuple(json.dumps(row["options"], sort_keys=True) for row in rows)

    def _read(self, label):
        _require_owned(self.legs)
        rows = snapshot(self.legs, label)
        require(self._options(rows) == self.options, "qdisc options changed during arm")
        return rows

    def before(self):
        """Both sockets are ready; no packet may have been sent from either endpoint."""
        require(self.phase == "installed", "before() requires a new seeded arm")
        self.phase = "invalid"
        rows = self._read("seeded before workload")
        require(all(not any(_values(row)) for row in rows), "traffic before the arm start")
        self.phase = "ready"
        return rows

    def after(self):
        """Call after the workload ends and both qdiscs are drained."""
        require(self.phase == "ready", "after() requires a clean before()")
        self.phase = "invalid"
        rows = self._read("seeded after workload")
        require(all(not any(_values(row, QUEUE)) for row in rows), "arm qdisc not drained")
        for row in rows:
            _values(row)
        self.phase = "complete"
        return rows


@contextmanager
def seeded_arm(legs, profile_id, seed):
    """Install independently seeded qdiscs for one arm; never start a workload."""
    _require_owned(legs)
    require(type(seed) is int and 0 < seed < (1 << 64) - 1, "invalid two-direction netem seed")
    profiles, seeds = loss_profiles(profile_id), (seed, seed + 1)
    _require_clean(legs)
    with ExitStack() as cleanup:
        for (prefix, (dev, _)), p, per_leg_seed in zip(legs, profiles, seeds, strict=True):
            cmd = [*run_matrix.build_tc_command(dev, p), "limit", str(QUEUE_LIMIT), "seed", str(per_leg_seed)]
            print(f"qdisc seeded profile={profile_id} argv={json.dumps(cmd)}", flush=True)
            command(*prefix, *cmd)
            cleanup.callback(command, *prefix, "bash", str(run_matrix.NETEM_SCRIPT), "clear", "--iface", dev)
        arm = _SeededArm(legs, profiles, seeds)
        yield arm
        require(arm.phase == "complete", "seeded arm missing clean before/after snapshots")
    _require_clean(legs)


def calibrate(legs, stack):
    expected = check_c5_profile.reference(PROFILE)
    forward, reverse = loss_profiles()
    print(f"profile={PROFILE} {json.dumps(expected, sort_keys=True)}", flush=True)
    apply_qdiscs(legs, stack, forward, reverse)
    before = snapshot(legs, "before")
    for row, name in zip(before, ("forward", "return")):
        config = expected[name]
        opts = row["options"]
        require(opts["delay"] == dict(delay=config["delay_ms"] / 1000,
                                     jitter=config["jitter_ms"] / 1000, correlation=0)
                and opts["rate"]["rate"] == config["rate_mbit"] * 125_000, "delay/rate mismatch")
        expected_loss = ({"loss-random": {"loss": config["loss_pct"] / 100, "correlation": 0}}
                         if config["loss_pct"] else {})
        require({k: v for k, v in opts.items() if k.startswith("loss")} == expected_loss,
                "directional loss mismatch")
        require(all(row[k] == 0 for k in ("packets", "drops", "qlen", "backlog")), "qdisc not idle")
    ping = command(*legs[0][0], "ping", "-n", "-q", "-c", str(PINGS), "-i", "0.05", "-W", "1",
                   "-I", CLIENT[0], SERVER[1], timeout=13)
    print(f"unloaded ICMP calibration:\n{ping}", flush=True)
    rtt = re.search(r"= ([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+) ms", ping)
    counts = re.search(r"(\d+) packets transmitted, (\d+) received", ping)
    require(counts and int(counts[1]) == PINGS, "unexpected ping count")
    mean = float(rtt[2]) if rtt else 0
    require(75 <= mean <= 90 and abs(mean - expected["target_rtt_ms"]) <= 3,
            "unloaded mean RTT is outside canonical tolerance")
    received = int(counts[2])
    time.sleep(0.2)
    after = snapshot(legs, "after")
    require(all(row["qlen"] == row["backlog"] == 0 for row in after), "qdisc not drained")
    require([(row["packets"], row["drops"]) for row in after] ==
            [(received, PINGS - received), (received, 0)], "directional qdisc counters do not reconcile")
    print(f"c5_native_calibration=PASS sent={PINGS} received={received} mean_rtt_ms={mean:.3f} "
          f"forward_drops={PINGS-received} return_drops=0 throughput=NOT_RUN gate=NOT_EVALUATED", flush=True)


@contextmanager
def private_veth():
    require(sys.platform.startswith("linux") and os.geteuid() == 0, "Linux root launcher required")
    for kind in ("net", "mnt"):
        require(namespace("self", kind) != namespace(1, kind), "private net/mnt required")
    fresh([])
    with ExitStack() as stack:
        legs = []
        networks = {namespace(1, "net"), namespace("self", "net")}
        for endpoint in (CLIENT, SERVER):
            child = subprocess.Popen(["unshare", "--net", "--", "sh", "-c", "echo READY; exec sleep 130"],
                                     stdout=subprocess.PIPE, text=True)
            stack.callback(stop, child)
            with child.stdout as ready:
                require(ready.readline().strip() == "READY", "endpoint namespace failed to start")
            net = namespace(child.pid, "net")
            require(net not in networks and namespace("self", "mnt") == namespace(child.pid, "mnt"),
                    "namespace separation failed")
            networks.add(net)
            prefix = ["nsenter", "-t", str(child.pid), "-n", "--"]
            fresh(prefix)
            legs.append((prefix, endpoint))
            print(f"{endpoint[0]} pid={child.pid} net={net} private_mnt={namespace('self', 'mnt')}", flush=True)
        configure(legs, stack)
        fresh([])
        owned = _OwnedLegs(legs)
        stack.callback(setattr, owned, "active", False)
        yield owned, stack
    fresh([])
    print("owned qdiscs/links removed; endpoint processes reaped", flush=True)


def main():
    require(len(sys.argv) == 1, "use the documented private-namespace invocation without arguments")
    with private_veth() as (legs, stack):
        print(command("uname", "-sr"), command("tc", "-V"), sep="\n", flush=True)
        calibrate(legs, stack)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"invalid native qdisc calibration: {exc}") from None
