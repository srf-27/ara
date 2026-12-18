"""Opt-in local control-container continuity capture. No host mappings or existing services."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
DOCKER = ("docker", "--context", "desktop-linux")
DEFAULT_RUNTIME_IMAGE = "postgres@sha256:74935e72241653ca55e0414067e6d8763aceb8a810eb51b452253ec3dcfc4336"
DEFAULT_PG_IMAGE = "postgres@sha256:f4610795587492cd4fb887c2dc3de301b813278bb6f616992061141b5f15ac36"
OWNER = "io.ara.local-continuity"
ID = re.compile("[0-9a-f]{64}")
POSTGRES_REF = re.compile(r"(?:docker.io/library/|registry-1.docker.io/library/|library/)?"
                          r"postgres@(sha256:[0-9a-f]{64})")
MAX_RECEIPT_CHARS = 20 * 1024
ARTIFACT = re.compile(r"target/codex/native-linux/(debug|release)/deps/prearranged_process-[0-9a-f]{16}")
CLOCK = time.monotonic_ns


def run(*args, env=None, input=None):
    return subprocess.run(args, cwd=ROOT, text=True, encoding="utf-8", capture_output=True,
                          timeout=40, env=env, input=input, check=True).stdout.strip()


def docker(*args, env=None):
    return run(*DOCKER, *args, env=env)


def verified_image_digest(ref, meta, *, require_pg16=False):
    requested = POSTGRES_REF.fullmatch(ref)
    if not requested:
        raise ValueError("use only a digest-pinned official PostgreSQL image")
    digest = requested[1]
    if not any(match and match[1] == digest for match in
               (POSTGRES_REF.fullmatch(name) for name in (meta.get("RepoDigests") or ()))):
        raise ValueError("requested repository digest was not found in the local RepoDigests")
    if (meta.get("Os"), meta.get("Architecture")) != ("linux", "amd64"):
        raise ValueError("requires a cached linux/amd64 fixture image")
    if require_pg16 and "PG_MAJOR=16" not in (meta.get("Config", {}).get("Env") or ()):
        raise ValueError("the fixture database must be PostgreSQL 16")
    return digest


def cached_image(ref, *, require_pg16=False):
    if not POSTGRES_REF.fullmatch(ref):
        raise ValueError("use only a digest-pinned official PostgreSQL image")
    meta, = json.loads(docker("image", "inspect", ref))
    return verified_image_digest(ref, meta, require_pg16=require_pg16)


def wsl(*args, user="nobody"):
    return ("wsl.exe", "-d", "Ubuntu", "-u", user, "--exec", *args)


def wait(check):
    end = time.monotonic() + 18
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.15)
    raise RuntimeError("local fixture did not become ready")


class Pipe:
    def __init__(self, cmd, prefix):
        self.p = subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  text=True, encoding="utf-8")
        # Exactly one response is outstanding; allow one more slot for EOF.
        self.out = queue.Queue(maxsize=2)
        self.bad_receipt = False

        def reader():
            try:
                while line := self.p.stdout.readline(MAX_RECEIPT_CHARS + 1):
                    if len(line) > MAX_RECEIPT_CHARS:
                        raise ValueError("oversized child receipt")
                    if line.startswith(prefix):
                        value = json.loads(line[len(prefix):])
                        if not isinstance(value, dict):
                            raise ValueError("invalid child receipt")
                        self.out.put_nowait(value)
            except (ValueError, OSError, queue.Full):
                self.bad_receipt = True
            finally:
                try:
                    self.out.put_nowait(None)
                except queue.Full:
                    pass
        threading.Thread(target=reader, daemon=True).start()

    def next(self):
        record = self.out.get(timeout=12)
        if self.bad_receipt:
            raise RuntimeError("invalid, oversized, or unsolicited fixture receipt")
        if record is None:
            raise RuntimeError("fixture ended before its next receipt")
        return record

    def ask(self, line):
        before = CLOCK()
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        answer = self.next()
        return answer, [before, CLOCK()]

    def finish(self):
        if self.p.wait(timeout=8) != 0:
            raise RuntimeError("fixture did not exit cleanly")

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait(timeout=5)
        self.p.stdin.close()
        self.p.stdout.close()


def capture(worker, work, runtime_image, pg_image):
    # Bind only from the trusted checkout and only to the specifically named fixture executables.
    if sys.platform != "win32" or not ARTIFACT.fullmatch(worker):
        raise ValueError("expected the Windows observer and Cargo's native Linux test artifact")
    binary = ROOT / worker
    elf = binary.parents[1] / "ara-control"
    for path in (binary, elf):
        if not path.is_file() or path.resolve() != path:
            raise ValueError("fixture binary or parent is not the expected real path")
    daemon = run("docker", "context", "inspect", "desktop-linux",
                 "--format", "{{.Endpoints.docker.Host}}")
    if daemon != "npipe:////./pipe/dockerDesktopLinuxEngine":
        raise ValueError("requires the local Docker Desktop Linux named pipe")
    runtime_digest = cached_image(runtime_image)
    pg_digest = cached_image(pg_image, require_pg16=True)
    checkout = run(*wsl("/usr/bin/pwd"))
    if not checkout.startswith("/mnt/") or not checkout.endswith("/ara"):
        raise ValueError("could not locate the trusted WSL checkout")
    owner = secrets.token_hex(16)
    env = dict(os.environ, POSTGRES_PASSWORD=secrets.token_hex(16))
    env["ARA_PROFILE_TEST_PASSWORD"] = env["POSTGRES_PASSWORD"]
    env["DATABASE_URL"] = "postgres://ara_profile_lab:" + env["POSTGRES_PASSWORD"] + "@127.0.0.1:5432/ara_profile_lab"
    owned = []
    pipes = []

    def mine(cid):
        # Perform second-factor identity/label check immediately before any transition.
        row, = json.loads(docker("inspect", "--type", "container", cid))
        if row["Id"] != cid or row["Config"]["Labels"].get(OWNER) != owner:
            raise RuntimeError("refusing a container without fixture ownership")
        hc = row["HostConfig"]
        if hc["PortBindings"] or hc["RestartPolicy"]["Name"] not in ("", "no"):
            raise RuntimeError("fixture must have no published ports or auto restart")
        return row

    def create(role, *args):
        cid = docker("create", "--pull", "never", "--label", f"{OWNER}={owner}",
                     "--name", f"ara-capture-{role}-{owner}", *args, env=env)
        if not ID.fullmatch(cid):
            raise RuntimeError("did not receive complete Docker ID")
        owned.append(cid)
        mine(cid)
        return cid

    def bind(src, dest):
        return "--mount", f"type=bind,source={src},target={dest},readonly"

    def ready(pg):
        result = subprocess.run((*DOCKER, "exec", pg, "pg_isready", "-h", "127.0.0.1",
                                 "-U", "ara_profile_lab", "-d", "ara_profile_lab"),
                                capture_output=True, timeout=4)
        return result.returncode == 0

    try:
        pg = create("pg", "--network", "none", "--tmpfs", "/var/lib/postgresql/data:rw,nosuid,nodev",
                    "--env", "POSTGRES_USER=ara_profile_lab", "--env", "POSTGRES_DB=ara_profile_lab",
                    "--env", "POSTGRES_PASSWORD", pg_image)
        docker("start", pg)
        wait(lambda: ready(pg))
        # Both helpers share only the freshly created database's isolated loopback.
        # Control/data-plane setup does not publish a single Docker port.
        private = ("--network", f"container:{pg}", "--read-only", "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges", "--user", "65532:65532")
        fixture = create("api-client", *private, "--interactive",
                         "--env", "ARA_CONTAINER_CAPTURE=local-only", "--env", "ARA_PROFILE_TEST_PORT=5432",
                         "--env", "ARA_PROFILE_TEST_PASSWORD", *bind(binary, "/fixture/control-tests"),
                         *bind(ROOT / "migrations", f"{checkout}/migrations"),
                         "--entrypoint", "/fixture/control-tests", runtime_image, "--ignored", "--exact",
                         "file_continuity::container_control_snapshot_fixture", "--nocapture")
        client = Pipe((*DOCKER, "start", "--attach", "--interactive", fixture), "ARA_DOCKER_CONTROL ")
        pipes.append(client)
        pins = work / "profile.json"
        def write_pins(value):
            temp = work / "profile.next"
            temp.write_text(json.dumps(value, separators=(",", ":")), encoding="utf-8")
            temp.replace(pins)
        write_pins(client.next()["pins"])
        service = create("control", "--label", "io.ara.capture.service=ara-control-a", *private,
                         *bind(elf, "/fixture/ara-control"),
                         *bind(work, "/profiles"),
                         "--env", "DATABASE_URL",
                         "--env", "ARA_CONTROL_AUTHORITY_SEED_HEX=" + "01" * 32,
                         "--env", "ARA_CONTROL_DEVICE_SEED_HEX=" + "02" * 32,
                         "--env", "ARA_CONTROL_HMAC_SECRET_HEX=" + "05" * 32,
                         "--entrypoint", "/bin/sh", runtime_image, "-ec",
                         "exec /fixture/ara-control --prearranged-profile --bind 127.0.0.1:18080 < /profiles/profile.json")
        rows, audit = [], []
        def event(state, interval):
            rows.append(dict(state=state, instance=service, ns=interval))
        def inspect(stage, alive):
            lo = CLOCK()
            raw = mine(service)["State"]
            hi = CLOCK()
            if raw["Running"] != alive or bool(raw["Pid"]) != alive:
                raise RuntimeError("unexpected actual Docker process state")
            if not alive and raw["Status"] != "exited":
                raise RuntimeError("container did not exit")
            audit.append(dict(stage=stage, info={k: raw[k] for k in
                          ("Status", "Pid", "ExitCode", "StartedAt", "FinishedAt")}))
            return lo, hi
        def await_control(n):
            wait(lambda: docker("logs", service).count("prearranged_listen=127.0.0.1:18080") == n)

        started = CLOCK()
        if docker("start", service) != service:
            raise RuntimeError("daemon started an unexpected control identity")
        await_control(1)
        bundle, _ = client.ask("running")
        inspect("running", True)
        event("running", [started, CLOCK()])

        helper = Pipe(("wsl.exe", "-d", "Ubuntu", "-u", "root", "--cd", checkout, "--exec",
                       "/usr/bin/timeout", "-k", "2s", "55s", "/usr/bin/unshare", "--pid", "--fork",
                       "--kill-child", "--mount-proc", "--", "/usr/bin/sh",
                       "apps/ara-control/tests/continuity/ip_lab.sh", worker), "ARA_NATIVE_IP ")
        pipes.append(helper)
        bundle["capture_count"] = 12
        proof, _ = helper.ask(json.dumps(bundle, separators=(",", ":")))
        snap_hash = hashlib.sha256(bytes.fromhex(bundle["signed"])).hexdigest()
        if proof["snapshot_sha256"] != snap_hash:
            raise RuntimeError("native worker did not use the exact authenticated control wire")
        ctx = bytes.fromhex(proof["verified_context"])
        if len(ctx) != 129 or ctx[1:17].hex() != bundle["room"]:
            raise RuntimeError("native binding does not match the room")
        items = [[], []]
        def send(seq):
            # These are observed operation intervals, not guessed packet times.
            # Read/reassembly/UDP delivery does not begin before the later receive command.
            sent, tx_ns = helper.ask(f"send {seq}")
            received, rx_ns = helper.ask(f"receive {seq}")
            if (sent["seq"], received["seq"], received["flow"]) != (seq, seq, 1):
                raise RuntimeError("packet sequence mismatch")
            if sent["ip_sha256"] != received["ip_rx_sha256"] or sent["size"] != received["size"]:
                raise RuntimeError("packet mismatch")
            payload = seq.to_bytes(8, "big") + bytes(8) + b"R" * 24
            if hashlib.sha256(payload).hexdigest() != received["app_rx_sha256"]:
                raise RuntimeError("application payload did not arrive")
            for i, (packet, times, k) in enumerate(((sent, tx_ns, "ip_sha256"), (received, rx_ns, "ip_rx_sha256"))):
                if packet["connection"] != proof["connections"][i]:
                    raise RuntimeError("the C1 stream changed")
                items[i].append(dict(verified_context=ctx.hex(), connection=packet["connection"],
                                     flow=1, seq=seq, size=packet["size"], sha256=packet[k], ns=times))
        for i in range(4):
            send(i)

        mine(service)
        n = CLOCK()
        with subprocess.Popen((*DOCKER, "stop", "--timeout", "3", service), cwd=ROOT,
                              text=True, stdout=subprocess.PIPE) as stop:
            event("stop_requested", [n, CLOCK()])
            stopped = stop.communicate(timeout=12)[0].strip()
            if stop.returncode or stopped not in (service, service[:12]):
                raise RuntimeError(f"daemon stop not confirmed: exit={stop.returncode}, id={stopped!r}")
        event("exited", inspect("exited", False))
        new, _ = client.ask("exited")
        for i in range(4, 8):
            send(i)
        inspect("remained-exited", False)
        write_pins(new["pins"])
        mine(service)
        n = CLOCK()
        with subprocess.Popen((*DOCKER, "start", service), cwd=ROOT, text=True, stdout=subprocess.PIPE) as start:
            event("restart_requested", [n, CLOCK()])
            if start.communicate(timeout=12)[0].strip() != service or start.returncode:
                raise RuntimeError("daemon restart changed the owned instance")
        await_control(2)
        recovered, recovery = client.ask("recovered")
        if recovered["snapshot_sha256"] != snap_hash:
            raise RuntimeError("control did not authenticate and serve the same snapshot")
        inspect("recovered", True)
        if audit[0]["info"]["StartedAt"] == audit[-1]["info"]["StartedAt"]:
            raise RuntimeError("no distinct Docker start observed")
        event("recovered", [recovery[0], CLOCK()])
        for i in range(8, 12):
            send(i)
        helper.finish()
        client.finish()

        streams = [dict(observer_run=owner, complete=True, peer=ctx[a:b].hex(), packets=packets)
                   for (a, b), packets in zip(((89, 121), (49, 81)), items)]
        doc = dict(source="capture", clock="observer-monotonic-ns", first_seq=0, count=12,
                   control=dict(observer_run=owner, complete=True,
                                service=mine(service)["Config"]["Labels"]["io.ara.capture.service"], events=rows),
                   sender=streams[0], receiver=streams[1])
        rec = json.dumps(doc, separators=(",", ":"))
        outcome = json.loads(run(sys.executable, "-I", "-B",
                                 str(ROOT / "deploy/control/verify_continuity.py"), "--stdin", input=rec))
        if outcome["status"] != "EVIDENCE_VALID" or [outcome[k] for k in ("before", "during", "after")] != [4] * 3:
            raise RuntimeError("the original IP verifier rejected the real capture")
        return rec, dict(states=audit, snapshot_sha256=snap_hash, result=outcome,
                         image_repo_digests={"database": pg_digest, "runtime": runtime_digest},
                         clock="observer monotonic observed intervals; staged reads; not production latency")
    finally:
        for p in reversed(pipes):
            p.close()
        for cid in reversed(owned):
            mine(cid)
            docker("rm", "--force", cid)
            if docker("ps", "-a", "--filter", f"id={cid}", "--format", "{{.ID}}"):
                raise RuntimeError("could not verify fixture cleanup")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, metavar="LINUX_TEST_ELF",
                        help="trusted Cargo test executable under target/codex")
    parser.add_argument("--runtime-image", default=DEFAULT_RUNTIME_IMAGE,
                        help="cached official PostgreSQL Debian repository digest with suitable glibc")
    parser.add_argument("--pg-image", default=DEFAULT_PG_IMAGE,
                        help="cached official PostgreSQL 16 repository digest")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ara-container-", dir=ROOT / "target/codex") as directory:
        raw, audit = capture(args.run, Path(directory), args.runtime_image, args.pg_image)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="s4-continuity-", suffix=".json",
                                     dir=ROOT / "target/codex", delete=False) as out:
        out.write(raw)
        path = Path(out.name)
    path.with_suffix(".audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    print(path.relative_to(ROOT), hashlib.sha256(raw.encode()).hexdigest(), audit["result"])


if __name__ == "__main__":
    main()
