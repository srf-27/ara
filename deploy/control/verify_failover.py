"""Disposable single-host control + database failover check (Python 3.10+).

Use --run explicitly on a local, trusted Linux/amd64 Docker daemon. This does not exercise
a production TLS edge, a physical region outage, or the Ara data plane.
Patroni roles and HTTP readiness do not independently prove DCS quorum.
"""
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROJECT = "com.docker.compose.project"
SERVICE = "com.docker.compose.service"
OWNER = "io.ara.ha.run"
DATABASES = ("patroni-pg-a", "patroni-pg-b")
# Public Ed25519 fixtures, not a production enrollment mechanism.
PEERS = (
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
)


def build_input(name):
    # Cargo resolves all workspace manifests and their targets, even for -p.
    return re.fullmatch(
        r"Cargo\.(toml|lock)|deploy/control/(Dockerfile|bootstrap-directory\.json)"
        r"|migrations/[0-9]+_[A-Za-z0-9_-]+\.sql"
        r"|crates/ara-[a-z-]+/(Cargo\.toml|src/lib\.rs)"
        r"|apps/ara-(client|control|relayd|desktop)/(Cargo\.toml|src/main\.rs)"
        r"|apps/ara-client/src/lib\.rs"
        r"|(apps/ara-control|crates/ara-(identity|proto|update))/src/(\w+/)*\w+\.rs", name
    ) is not None


def build_context(directory):
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "Cargo.toml", "Cargo.lock", "apps", "crates",
         "migrations", "deploy/control"], cwd=ROOT, timeout=15
    )
    tracked = set(files.decode().split("\0"))
    if any(p.relative_to(ROOT).as_posix() not in tracked for p in (ROOT / "migrations").glob("*.sql")):
        raise RuntimeError("untracked SQL migration; verify from a complete, tracked checkout")
    for name in sorted(tracked):
        if not build_input(name):
            continue
        source, dest = ROOT / name, directory / name
        if source.resolve() != source or not source.is_file():
            raise RuntimeError("build input must be a regular file in this checkout")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)


def checked_snapshot(snapshot, network, authority, previous=None):
    # Check the API envelope and opaque C1 bytes only. Signature verification
    # remains in ara-identity; equality here is not proof of authenticity.
    if (not isinstance(snapshot, dict)
            or not isinstance(network, str) or not re.fullmatch("[0-9a-f]{32}", network)
            or not isinstance(authority, str) or not re.fullmatch("[0-9a-f]{64}", authority)
            or snapshot.get("network_id") != network or snapshot.get("authority_peer_id") != authority):
        raise RuntimeError("invalid or changed snapshot identity")
    numeric = ("version", "issued_at_unix_secs", "refresh_after_unix_secs", "expires_at_unix_secs")
    if (any(type(snapshot.get(key)) is not int or not 0 <= snapshot[key] < 1 << 63 for key in numeric)
            or not snapshot["version"]
            or not snapshot["issued_at_unix_secs"] < snapshot["refresh_after_unix_secs"]
            <= snapshot["expires_at_unix_secs"]):
        raise RuntimeError("invalid snapshot metadata")
    frame = snapshot.get("signed_snapshot_hex")
    if not isinstance(frame, str) or len(frame) % 2 or not re.fullmatch("[0-9a-f]+", frame):
        raise RuntimeError("invalid snapshot frame")
    if previous is not None:
        if snapshot["version"] <= previous["version"]:
            raise RuntimeError("snapshot version did not advance")
        if frame == previous["signed_snapshot_hex"]:
            raise RuntimeError("snapshot frame reused under a different version")
    return snapshot


class NotReady(RuntimeError):
    pass


def probe_timeout(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NotReady("probe budget exhausted")
    return min(4, remaining)


def wait_for(description, check, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = check(deadline)
            if result and time.monotonic() < deadline:
                return result
        except (ConnectionError, TimeoutError, http.client.IncompleteRead, NotReady):
            pass
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(1, remaining))
    raise RuntimeError(f"timed out: {description}")


FIXTURE_ERRORS = (OSError, subprocess.SubprocessError, http.client.HTTPException,
                  RuntimeError, KeyError, ValueError, TypeError)


def report_failure(stage, exc):
    rc = None
    if isinstance(exc, subprocess.CalledProcessError):
        reason = "child-exit"
        rc = exc.returncode
    elif isinstance(exc, (subprocess.TimeoutExpired, TimeoutError)):
        reason = "timeout"
    elif isinstance(exc, (OSError, subprocess.SubprocessError, http.client.HTTPException)):
        reason = "io"
    else:
        reason = "validation"
    code = rc if type(rc) is int and -(2**31) <= rc < 2**32 else "na"
    print(f"BLOCKED: control/PG failover not verified: stage={stage} rc={code} reason={reason}",
          file=sys.stderr)


class Stack:
    def __init__(self):
        self.stage = "preflight"
        self.cleanup_failures = []
        self.project = "ara-verify-" + secrets.token_hex(16)
        self.owner = secrets.token_hex(16)
        self.image = self.project + ":test"
        self.env = {k: v for k, v in os.environ.items()
                    if k != "BUILDX_CONFIG" and not k.startswith(("COMPOSE_", "ARA_"))}
        self.env.update(
            COMPOSE_DISABLE_ENV_FILE="1", ARA_HA_RUN_ID=self.owner, ARA_HA_IMAGE=self.image,
            ARA_PG_SUPERUSER_PASSWORD=secrets.token_hex(32),
            ARA_PG_REPLICATION_PASSWORD=secrets.token_hex(32),
            ARA_PG_ADMIN_PASSWORD=secrets.token_hex(32),
            ARA_CONTROL_AUTHORITY_SEED_HEX=secrets.token_hex(32),
            ARA_CONTROL_HMAC_SECRET_HEX=secrets.token_hex(32),
            ARA_HA_PATRONI_A=(HERE / "patroni-a.yml").read_text(encoding="utf-8"),
            ARA_HA_PATRONI_B=(HERE / "patroni-b.yml").read_text(encoding="utf-8"),
        )
        self.cli = ["docker"]

    def docker(self, *args, timeout=20, buildx_config=None):
        # Never echo rendered Compose settings, secrets or full inspection output.
        env = self.env if buildx_config is None else {**self.env, "BUILDX_CONFIG": buildx_config}
        result = subprocess.run([*self.cli, *args], env=env, cwd=HERE,
                                stdout=subprocess.DEVNULL if args[0] == "compose" else subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, timeout=timeout, check=True)
        return (result.stdout or "").strip()

    def local_context(self):
        if any(self.env.get(k) for k in ("DOCKER_HOST", "BUILDX_BUILDER", "BUILDKIT_HOST",
                                         "DOCKER_DEFAULT_PLATFORM")):
            raise RuntimeError("use a local Docker context without host, builder or platform overrides")
        name = self.docker("context", "show")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name):
            raise RuntimeError("invalid Docker context")
        endpoint = self.docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}", name)
        if not endpoint.startswith(("unix:///", "npipe:////./pipe/")):
            raise RuntimeError("refusing non-local Docker daemon")
        self.cli += ["--context", name]
        # Only amd64 child manifests were checked for this disposable fixture.
        # Keep the index pins portable; do not enable foreign-architecture emulation.
        if self.docker("info", "--format", "{{.OSType}}/{{.Architecture}}") not in {
            "linux/amd64", "linux/x86_64",
        }:
            raise RuntimeError("the local failover fixture requires a Linux/amd64 Docker engine")
        return name

    def owned(self, kind, errors=None):
        # Never tear down by project name. An interrupted 'up' may own only a subset.
        selector = f"label={PROJECT}={self.project}"
        flags = ["--all"] if kind == "container" else []
        ids = self.docker(kind, "ls", *flags, "-q", "--no-trunc", "--filter", selector)
        label_path = ".Config.Labels" if kind == "container" else ".Labels"
        for item in ids.splitlines():
            try:
                if not re.fullmatch("[0-9a-f]{64}", item):
                    raise RuntimeError("invalid resource ID")
                labels = json.loads(self.docker(kind, "inspect", "--format",
                                                "{{json " + label_path + "}}", item)) or {}
                if not isinstance(labels, dict):
                    raise RuntimeError("invalid resource labels")
            except FIXTURE_ERRORS as exc:
                if errors is None:
                    raise
                errors.append((f"cleanup-{kind}-inspect", exc))
                continue
            if labels.get(OWNER) == self.owner and labels.get(PROJECT) == self.project:
                yield item, labels.get(SERVICE)

    def containers(self):
        services = {}
        for item, service in self.owned("container"):
            if service in services or item in services.values():
                raise RuntimeError("duplicate service or container")
            services[service] = item
        if services.keys() != {"ara-control-a", "ara-control-b", "haproxy-ha", *DATABASES,
                               "etcd-a", "etcd-b", "etcd-witness-c"}:
            raise RuntimeError("isolated stack incomplete or unexpected")
        return services

    def cleanup(self):
        errors = []
        for kind in ("container", "network"):
            try:
                items = list(self.owned(kind, errors))
            except FIXTURE_ERRORS as exc:
                errors.append((f"cleanup-{kind}-list", exc))
                continue
            for item, _ in items:
                flags = ["--force", "--volumes"] if kind == "container" else []
                try:
                    self.docker(kind, "rm", *flags, item)
                except FIXTURE_ERRORS as exc:
                    errors.append((f"cleanup-{kind}-remove", exc))
        # Remove only this invocation's image tag, never shared base images or caches.
        try:
            if self.docker("image", "ls", "-q", self.image):
                labels = json.loads(self.docker("image", "inspect", "--format",
                                                "{{json .Config.Labels}}", self.image)) or {}
                if not isinstance(labels, dict):
                    raise RuntimeError("invalid image labels")
                if labels.get(OWNER) == self.owner:
                    self.docker("image", "rm", self.image)
        except FIXTURE_ERRORS as exc:
            errors.append(("cleanup-image", exc))
        if errors:
            self.cleanup_failures.extend(errors[1:])
            raise errors[0][1]

    @contextmanager
    def temporary_directory(self, prefix, cleanup_stage):
        primary = None
        entered = False
        try:
            with tempfile.TemporaryDirectory(prefix=prefix) as directory:
                entered = True
                try:
                    yield directory
                except FIXTURE_ERRORS as exc:
                    primary = exc
                    raise
        except FIXTURE_ERRORS as exc:
            if primary is None:
                # Before yield, this is an allocation failure, not a cleanup failure.
                if entered:
                    self.stage = cleanup_stage
                raise
            if exc is primary:
                raise
            self.cleanup_failures.append((cleanup_stage, exc))
        if primary is not None:
            raise primary

    def run(self):
        context = self.local_context()
        for kind in ("container", "network", "volume"):
            flags = ["--all"] if kind == "container" else []
            for selector in (f"label={PROJECT}={self.project}", f"name={self.project}"):
                if self.docker(kind, "ls", *flags, "-q", "--filter", selector):
                    raise RuntimeError(f"occupied {kind} namespace; refusing startup")
        if self.docker("image", "ls", "-q", self.image):
            raise RuntimeError("occupied image tag; refusing startup")

        compose = ("compose", "-p", self.project, "-f", str(HERE / "docker-compose.ha.yml"))
        self.stage = "prepare"
        with self.temporary_directory("ara-ha-", "cleanup-build-dir") as directory:
            build_context(Path(directory))
            failed = False
            try:
                # Compose may lose the selected context when delegating to Buildx.
                # An empty store prevents a saved builder shadowing the local context.
                self.stage = "build"
                with self.temporary_directory("ara-ha-buildx-", "cleanup-buildx-dir") as buildx_config:
                    self.docker("buildx", "build", "--builder", context, "--load",
                                "-t", self.image, "--label", f"{OWNER}={self.owner}",
                                "-f", str(Path(directory) / "deploy/control/Dockerfile"), directory,
                                timeout=1800, buildx_config=buildx_config)
                self.stage = "up"
                self.docker(*compose, "up", "-d", "--no-recreate", "--no-build", timeout=300)
                self.stage = "inspect"
                services = self.containers()
                bound = self.docker("port", services["haproxy-ha"], "8080/tcp")
                if not re.fullmatch(r"127\.0\.0\.1:\d{1,5}", bound):
                    raise RuntimeError("ingress must be bound only on loopback")
                self.port = int(bound.split(":")[1])
                self.stage = "data-assertion"
                return self.verify(services)
            except FIXTURE_ERRORS:
                failed = True
                raise
            finally:
                prior = self.stage
                self.stage = "cleanup"
                try:
                    self.cleanup()
                except FIXTURE_ERRORS as exc:
                    if not failed:
                        raise
                    self.cleanup_failures.append(("cleanup", exc))
                self.stage = prior

    def stop(self, container_id):
        self.docker("stop", "--time", "15", container_id, timeout=30)
        if self.docker("inspect", "--format", "{{.State.Status}}", container_id) != "exited":
            raise RuntimeError("container did not exit")

    def patroni(self, observer, db, path, deadline):
        # Retry only connection failures from these read-only curl probes, never stop/cleanup.
        try:
            status = self.docker("exec", observer, "curl", "-sS", "--noproxy", "*",
                                 "--max-time", "3", "-o", "/dev/null", "-w", "%{http_code}",
                                 f"http://{db}:8008/{path}", timeout=probe_timeout(deadline))
        except subprocess.TimeoutExpired as exc:
            raise NotReady("Patroni probe timed out") from exc
        except subprocess.CalledProcessError as exc:
            if exc.returncode not in {6, 7, 28, 52, 56}:  # DNS, connect, timeout, empty reply, receive
                raise
            raise NotReady("Patroni connection not ready") from exc
        if status not in {"200", "503"}:
            raise RuntimeError("unexpected Patroni response")
        return status

    def primary(self, observer, deadline):
        states = [self.patroni(observer, db, "primary", deadline) for db in DATABASES]
        if sorted(states) != ["200", "503"]:
            return None
        active, standby = DATABASES[states.index("200")], DATABASES[states.index("503")]
        if self.patroni(observer, standby, "synchronous", deadline) == "200":
            return active, standby

    def api(self, path, headers=None, body=None, method=None, *, deadline=None):
        # Direct loopback to our own dynamically assigned HAProxy port; no redirects/proxies.
        timeout = probe_timeout(deadline) if deadline is not None else 4
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            conn.request(method or ("POST" if body is not None else "GET"), path,
                         json.dumps(body) if body is not None else None,
                         {"Content-Type": "application/json", **(headers or {})})
            response = conn.getresponse()
            if not 200 <= response.status < 300:
                if deadline is not None and response.status in (500, 502, 503, 504):
                    raise NotReady(f"ingress HTTP {response.status}")
                raise RuntimeError(f"ingress HTTP {response.status}")
            return json.loads(response.read(1 << 20))
        finally:
            conn.close()

    def verify(self, services):
        def ready(deadline, *regions):
            replies = [self.api("/readyz", deadline=deadline) for _ in range(2)]
            return all(r["status"] == "ready" for r in replies) and {r["region"] for r in replies} == set(regions)

        wait_for("both regions via HAProxy", lambda end: ready(end, "region-a", "region-b"), 180)
        headers = []
        for peer in PEERS:
            reg = self.api("/v1/devices", body={"peer_id": peer, "display_name": "ha-verify"})
            headers.append({"x-ara-peer-id": peer, "Authorization": "Bearer " + reg["auth_token"]})
        owner, member = headers
        # Avoid an automatic refresh during the bounded fault and recovery windows.
        room = self.api("/v1/rooms", owner, {"room_name": "ha-verify", "snapshot_ttl_secs": 900})
        network = room["network_id"]
        authority = room["snapshot"]["authority_peer_id"]
        created = checked_snapshot(room["snapshot"], network, authority)
        joined = self.api("/v1/rooms/join", member, {"room_code": room.pop("room_code")})
        if joined["network_id"] != network:
            raise RuntimeError("wrong room")
        path = "/v1/rooms/" + network
        before = checked_snapshot(joined["snapshot"], network, authority, created)

        def publish(previous):
            reply = self.api(path + "/snapshots", owner, {})
            return checked_snapshot(reply, network, authority, previous)

        def read_back(expected):
            reply = self.api(path + "/snapshots/latest", member)
            if checked_snapshot(reply, network, authority) != expected:
                raise RuntimeError("prior write lost or snapshot changed")

        def lease(generation):
            candidate = {"addr": "192.0.2.10:51820", "transport": "quic", "priority": 100}
            data = {"generation": generation, "ttl_secs": 30, "candidates": [candidate]}
            self.api(path + "/candidates", owner, data, "PUT")
            leases = self.api(path + "/candidates", member)
            if not any(row["peer_id"] == PEERS[0] and row["generation"] == generation
                       and row["candidates"] == [candidate] for row in leases):
                raise RuntimeError("candidate lease not visible to peer")

        def confirm_ownership():
            if self.containers() != services:
                raise RuntimeError("container ownership changed")

        control = services["ara-control-a"]
        lease(1)
        confirm_ownership()
        self.stage = "control-fault"
        self.stop(control)
        wait_for("surviving control ingress", lambda end: ready(end, "region-b"))
        read_back(before)
        lease(2)
        after_control = publish(before)

        # End the control fault first. Never start a replacement or combine two outages.
        confirm_ownership()
        if self.docker("inspect", "--format", "{{.State.Status}}", control) != "exited":
            raise RuntimeError("control instance not stopped")
        self.docker("start", control, timeout=30)
        wait_for("control recovery", lambda end: ready(end, "region-a", "region-b"))

        self.stage = "db-precheck"
        observer = services["ara-control-b"]
        active, standby = wait_for("unique primary and sync standby", lambda end: self.primary(observer, end))
        confirm_ownership()
        # Observations are not an atomic fence. Abort on drift rather than retargeting.
        deadline = time.monotonic() + 20
        if not ready(deadline, "region-a", "region-b"):
            raise RuntimeError("control readiness changed")
        if self.primary(observer, deadline) != (active, standby) or time.monotonic() >= deadline:
            raise RuntimeError("database roles changed or timed out")
        self.stage = "db-fault"
        self.stop(services[active])
        wait_for("promotion of former synchronous standby",
                 lambda end: self.patroni(observer, standby, "primary", end) == "200")
        wait_for("database ingress recovery", lambda end: ready(end, "region-a", "region-b"))
        self.stage = "db-assertion"
        read_back(after_control)
        after_pg = publish(after_control)
        read_back(after_pg)
        versions = "/".join(str(s["version"]) for s in (before, after_control, after_pg))
        return f"control A+B -> B -> A+B; {active} -> {standby}; versions {versions}"


def main(args):
    print("NOT RUN: Ara data-plane continuity, real regional outage and production authentication.")
    if args != ["--run"]:
        print("BLOCKED: pass --run only for a disposable local Docker fixture.", file=sys.stderr)
        return 2
    stack = None
    try:
        stack = Stack()
        print(f"Local verification project: {stack.project}")
        summary = stack.run()
    except FIXTURE_ERRORS as exc:
        # Don't disclose HTTP bodies, credentials or Docker output on failures.
        stage = stack.stage if stack else "preflight"
        report_failure(stage, exc)
        if stack:
            for cleanup_stage, failure in stack.cleanup_failures:
                report_failure(cleanup_stage, failure)
        return 1
    print(f"PASS: disposable control/PG fixture only: {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
