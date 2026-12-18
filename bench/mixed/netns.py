"""One S2-3B comparison or switch diagnostic in fresh Linux namespaces."""
import asyncio
import json
import os
import subprocess
import sys
import time
from contextlib import ExitStack

from live import DRAIN, END, NS, run
from report import MANIFEST, report, require


def execute(*args):
    return subprocess.check_output(args, text=True).strip()


def shape(namespace, dev, delay, *, rate=100, loss=0, jitter=0, seed=23, action="add"):
    args = ["tc", "qdisc", action, "dev", dev, "root", "handle", "a4a0:", "netem",
            "limit", "4096", "delay", f"{delay}ms"]
    if jitter:
        args.extend([f"{jitter}ms", "distribution", "normal"])
    if loss:
        args.extend(["loss", f"{loss}%"])
    execute(*namespace, *args, "rate", f"{rate}mbit", "seed", str(seed))
    print(time.time_ns(), execute(*namespace, "tc", "qdisc", "show", "dev", dev), file=sys.stderr)


async def at(target):
    await asyncio.sleep(max(0, (target - time.time_ns()) / NS))


async def compare(binary, profile, child, relay, ns_refs):
    ns = ["nsenter", "-t", str(child.pid), "-n", "--"]
    require(os.readlink(f"/proc/{child.pid}/ns/net") != os.readlink("/proc/self/ns/net"), "same namespace")
    require(os.readlink(f"/proc/{child.pid}/ns/mnt") == os.readlink("/proc/self/ns/mnt"),
            "peer outside private mount namespace")
    peer_links = execute(*ns, "ip", "-o", "link")
    require(len(peer_links.splitlines()) == 1 and ": lo:" in peer_links and "state DOWN" in peer_links,
            "fresh peer network namespace required")
    if relay:
        for prefix in ([], ns):
            execute(*prefix, "ip", "link", "set", "lo", "up")
    ips = [[f"198.18.{path}.{side+1}" for path in range(2)] for side in range(2)]
    spec = MANIFEST["profiles"].get(profile, {})
    delays = ([spec["direct_rtt_ms"] / 2, spec["relay_rtt_ms"] / 2]
              if "direct_rtt_ms" in spec else [40 if profile == "weak" else 5] * 2)
    for path, delay in enumerate(delays):
        left, right = f"g2a{path}", f"g2b{path}"
        execute("ip", "link", "add", left, "type", "veth", "peer", "name", right)
        execute("ip", "link", "set", right, "netns", str(child.pid))
        for side, (prefix, dev) in enumerate((([], left), (ns, right))):
            execute(*prefix, "ip", "addr", "add", ips[side][path]+"/30", "dev", dev)
            execute(*prefix, "ip", "link", "set", dev, "up")
            execute(*prefix, "ethtool", "-K", dev, "gro", "off", "gso", "off", "tso", "off")
            shape(prefix, dev, delay)

    async def change(start):
        if profile == "weak":
            shape([], "g2a0", 40, loss=15, jitter=5, action="change")
        elif profile == "independent":
            for path, loss in enumerate([20, 1]):
                shape([], f"g2a{path}", delays[path], loss=loss, seed=23+path, action="change")
        elif profile == "shared":
            for second in range(6):
                for ms, loss in [(400, 100), (600, 0)]:
                    await at(start + second*NS + ms*1_000_000)
                    for path, delay in enumerate(delays):
                        shape([], f"g2a{path}", delay, loss=loss, action="change")
        elif profile == "step":
            await at(start + 3*NS)
            before = time.time_ns()
            shape([], "g2a0", 5, rate=10, action="change")
            after = time.time_ns()
            print("step bracket ns", before-start, after-start, file=sys.stderr)
            return after-start
        return None

    def agent(path, test):
        return ["timeout", "50", "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
                "--no-new-privs", path, "--ignored", "--exact", test, "--nocapture"]
    cmd = agent(binary, "mixed::live::paired")
    hop = None
    if relay:
        hop = (ns + agent(relay, "relay::hop::paired"),
               [ips[1][1], ips[1][1]], [ips[0][1], ips[1][1]])
    if profile == "switch":
        result = await asyncio.wait_for(run("switch", [cmd, ns+cmd], ips, mbps=1,
                                            hop=hop, ns_refs=ns_refs), 55)
        paths, counts = result["stats"]["paths"], result["hop_counts"]
        require(all(path["received"] > 0 for path in paths.values()), "both switch paths must deliver P1")
        require(counts is not None and len(counts) == 3 and min(counts[:2]) > 0 and counts[2] >= 0,
                "authenticated relay must forward in both directions")
        return dict(diagnostic="switch", topology="private Linux netns with authenticated relay",
                    acceptance_gate=False, **result)
    trace = dict(schema=MANIFEST["schema"], profile=profile, pair_id=f"netns-{time.time_ns()}",
                 seed=23, end_ns=END, drain_ns=DRAIN, step_ns=None, arms={})
    for arm in MANIFEST["profiles"][profile]["arms"]:
        for path, delay in enumerate(delays):
            shape([], f"g2a{path}", delay, action="change")
        result = await asyncio.wait_for(run(arm, [cmd, ns+cmd], ips, change,
                                            step_trace=profile == "step", hop=hop, ns_refs=ns_refs), 55)
        trace["arms"][arm] = result["events"]
        trace["step_ns"] = result["step_ns"]
        print(arm, result["stats"], file=sys.stderr)
        for dev in ("g2a0", "g2a1"):
            print(execute("tc", "-s", "qdisc", "show", "dev", dev), file=sys.stderr)
    report(trace)
    return trace


def namespace_refs(stack, pid):
    refs = []
    for kind in ("net", "mnt"):
        fd = os.open(f"/proc/{pid}/ns/{kind}", os.O_RDONLY)
        stack.callback(os.close, fd)
        refs.append(fd)
    return refs


def main(binary, profile, relay=None):
    require(profile == "switch" or profile in MANIFEST["profiles"], "unknown profile")
    require(profile != "switch" or relay, "switch diagnostic requires an authenticated relay fixture")
    for kind in ("net", "mnt"):
        require(os.readlink(f"/proc/self/ns/{kind}") != os.readlink(f"/proc/1/ns/{kind}"), "isolation required")
    links = execute("ip", "-o", "link")
    require(len(links.splitlines()) == 1 and ": lo:" in links and "state DOWN" in links,
            "fresh network namespace required")
    with subprocess.Popen(["unshare", "-n", "sh", "-c", "echo ready; exec sleep 360"],
                          stdout=subprocess.PIPE) as child, ExitStack() as stack:
        try:
            require(child.stdout.readline() == b"ready\n", "peer startup")
            host_refs = namespace_refs(stack, 1)
            ns_refs = [host_refs + namespace_refs(stack, pid) for pid in ("self", child.pid)]
            trace = asyncio.run(compare(binary, profile, child, relay, ns_refs))
            for dev in ("g2a0", "g2a1"):
                execute("ip", "link", "del", "dev", dev)
            if relay:
                execute("ip", "link", "set", "lo", "down")
        finally:
            child.terminate()
    # The first lo up/down changes the kernel's default qdisc from noop to noqueue.
    after = execute("ip", "-o", "link")
    require(after == links or (relay and after == links.replace("qdisc noop ", "qdisc noqueue ")),
            "links remain")
    print(json.dumps(trace))


if __name__ == "__main__":
    main(*sys.argv[1:])
