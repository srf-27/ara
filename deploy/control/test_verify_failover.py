"""No Docker, network, credentials or real cluster needed."""
import io
import os
from pathlib import Path
import re
import subprocess
import unittest
from unittest.mock import call, patch

HERE = Path(__file__).resolve().parent


class DeploymentSafety(unittest.TestCase):
    def test_wrappers_cannot_operate_on_default_stack(self):
        for ext in ("sh", "ps1"):
            wrapper = (HERE / f"verify-failover.{ext}").read_text()
            self.assertNotIn("docker compose", wrapper)
            self.assertIn("verify_failover.py", wrapper)
        compose = (HERE / "docker-compose.ha.yml").read_text()
        self.assertNotIn("container_name:", compose)
        self.assertNotIn("context: ../..", compose)
        self.assertIn("127.0.0.1::8080", compose)
        self.assertNotIn("COPY . .", (HERE / "Dockerfile").read_text())

    def test_patroni_can_read_local_replication_timeline_with_scram(self):
        for node in ("a", "b"):
            with self.subTest(node=node):
                config = (HERE / f"patroni-{node}.yml").read_text()
                self.assertIn("    - local replication replicator scram-sha-256", config.splitlines())

    def test_external_images_use_digest_pins(self):
        compose = (HERE / "docker-compose.ha.yml").read_text()
        uses = re.findall(r"^ +image:[ \t]+(\S+)(?:[ \t]+(\S+))?$", compose, re.MULTILINE)
        images = [ref or prefix for prefix, ref in uses if not prefix.startswith(("$", "*"))]
        # shortcut: this fixture uses single-line instructions; review any new syntax before extending the list.
        dockerfile = (HERE / "Dockerfile").read_text(encoding="utf-8-sig")
        self.assertNotRegex(dockerfile, r"(?im)^[ \t]*#[ \t]*(?:syntax|escape)[ \t]*=",
                            "use the bundled Dockerfile frontend and default escape")
        self.assertRegex(dockerfile, r"\A(?:[ \t]*(?:#[^\n]*)?\n)*FROM ",
                         "only blank lines and # comments may precede the first FROM")
        self.assertNotRegex(dockerfile, r"(?m)\\[ \t]*$", "keep fixture instructions on one line")
        stages = re.findall(r"(?im)^[ \t]*(?:FROM|COPY|USER)[ \t]+.*$", dockerfile)
        rust = ("docker.io/library/rust:1.95.0-bookworm@sha256:"
                "6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1")
        self.assertEqual(stages, [
            f"FROM {rust} AS builder",
            "COPY Cargo.toml Cargo.lock ./",
            "COPY crates/ crates/",
            "COPY apps/ apps/",
            "COPY migrations/*.sql migrations/",
            f"FROM {rust}",
            "COPY --from=builder /src/target/release/ara-control /app/ara-control",
            "COPY migrations/*.sql /app/migrations/",
            "COPY deploy/control/bootstrap-directory.json /app/bootstrap-directory.json",
            "USER 65532:65532",
        ], "only copy from the local builder or context; set USER in the final stage")
        self.assertEqual({s.split("@")[0] for s in images}, {
            "ghcr.io/zalando/spilo-16:3.3-p3",
            "quay.io/coreos/etcd:v3.5.17",
            "docker.io/library/haproxy:3.0-alpine",
        })
        self.assertEqual(len(images), 3)
        for ref in images:
            self.assertRegex(ref, r"@sha256:[0-9a-f]{64}$")
        self.assertEqual(compose.count("image: *etcd-image"), 2)

    def test_only_locked_fetch_needs_build_network(self):
        dockerfile = (HERE / "Dockerfile").read_text()
        commands = re.findall(r"(?im)^[ \t]*(?:ENV|RUN|ADD|USER)[ \t]+.*$", dockerfile)
        self.assertEqual(commands, [
            "ENV RUSTUP_AUTO_INSTALL=0",
            "RUN --network=none rustup run 1.95.0 rustc --version && rustup run 1.95.0 cargo --version",
            "RUN cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu",
            "RUN --network=none cargo +1.95.0 build --release --frozen -p ara-control",
            "USER 65532:65532",
            "RUN --network=none curl --version && grep -q '^-----BEGIN CERTIFICATE-----$' "
            "/etc/ssl/certs/ca-certificates.crt",
        ])

    def test_external_crates_have_canonical_source_and_checksum(self):
        lock = (HERE.parents[1] / "Cargo.lock").read_text(encoding="utf-8")
        packages = lock.split("[[package]]\n")[1:]
        self.assertTrue(packages)
        for package in packages:
            if package.startswith('name = "ara-') and not re.search(r"(?m)^source\s*=", package):
                continue
            self.assertRegex(package, r'(?m)^source = "registry\+https://github\.com/rust-lang/crates\.io-index"\n'
                                      r'checksum = "[0-9a-f]{64}"$')

    def test_engine_is_native_linux_amd64_before_any_mutation(self):
        import verify_failover as ha
        for platform in ("linux/amd64", "linux/x86_64", "linux/arm64", "windows/x86_64", ""):
            with self.subTest(platform=platform):
                stack = ha.Stack()
                for key in ("DOCKER_HOST", "BUILDX_BUILDER", "BUILDKIT_HOST", "DOCKER_DEFAULT_PLATFORM"):
                    stack.env.pop(key, None)
                replies = ["local", "unix:///var/run/docker.sock", platform]
                with patch.object(stack, "docker", side_effect=replies) as docker:
                    if platform in {"linux/amd64", "linux/x86_64"}:
                        stack.local_context()
                    else:
                        with self.assertRaisesRegex(RuntimeError, "requires a Linux/amd64"):
                            stack.run()
                    self.assertEqual([c.args[0] for c in docker.call_args_list],
                                     ["context", "context", "info"])
        stack = ha.Stack()
        stack.env["DOCKER_DEFAULT_PLATFORM"] = "linux/arm64"
        with patch.object(stack, "docker") as docker:
            with self.assertRaisesRegex(RuntimeError, "platform overrides"):
                stack.run()
            docker.assert_not_called()

    def test_project_collision_never_runs_or_cleans(self):
        import verify_failover as ha
        stack = ha.Stack()
        with patch.object(stack, "local_context"), \
             patch.object(stack, "docker", return_value="already-exists") as docker:
            with self.assertRaises(RuntimeError):
                stack.run()
            self.assertEqual(docker.call_count, 1)
            self.assertIn("ls", docker.call_args.args)

    def test_partial_startup_cleanup_is_by_owned_id_only(self):
        import verify_failover as ha
        stack = ha.Stack()
        owned, foreign = "a" * 64, "b" * 64

        def cli(*args, **kwargs):
            if args[:2] == ("container", "ls"):
                return f"{owned}\n{foreign}"
            if args[:2] == ("container", "inspect"):
                return ha.json.dumps({
                    ha.OWNER: stack.owner if args[-1] == owned else "other",
                    ha.PROJECT: stack.project,
                    ha.SERVICE: "ara-control-a",
                })
            return ""

        with patch.object(stack, "docker", side_effect=cli) as docker:
            stack.cleanup()
        removes = [c.args for c in docker.call_args_list if "rm" in c.args]
        self.assertEqual(len(removes), 1)
        self.assertIn(owned, removes[0])
        self.assertNotIn(foreign, removes[0])

    def test_stop_failure_propagates(self):
        import verify_failover as ha
        stack = ha.Stack()
        with patch.object(stack, "docker", side_effect=subprocess.CalledProcessError(1, "stop")):
            with self.assertRaises(subprocess.CalledProcessError):
                stack.stop("a" * 64)

    def test_primary_is_not_assumed_to_be_a(self):
        import verify_failover as ha
        stack = ha.Stack()
        with patch.object(stack, "patroni", side_effect=["503", "200", "200"]):
            self.assertEqual(stack.primary("id", ha.time.monotonic() + 10), ("patroni-pg-b", "patroni-pg-a"))
        for results in (["200", "200"], ["503", "503"], ["200", "503", "503"]):
            with patch.object(stack, "patroni", side_effect=results):
                self.assertIsNone(stack.primary("id", ha.time.monotonic() + 10))

    def test_context_never_has_private_inputs(self):
        import verify_failover as ha
        for name in (".git/config", ".env", "docs/handoff/a.md", "target/a",
                     "apps/ara-control/.env", "apps/ara-control/src/keys.pem",
                     "deploy/control/secret", "crates/ara-core/tests/test.rs"):
            self.assertFalse(ha.build_input(name), name)
        for name in ("Cargo.lock", "Cargo.toml", "apps/ara-control/src/main.rs",
                     "crates/ara-proto/src/ipc/mod.rs", "migrations/0002_repair.sql",
                     "apps/ara-desktop/Cargo.toml"):
            self.assertTrue(ha.build_input(name), name)

    def test_driver_does_not_run_implicitly(self):
        import verify_failover as ha
        with patch.object(ha.Stack, "run") as run:
            self.assertNotEqual(ha.main([]), 0)
            run.assert_not_called()

    def test_fresh_credentials_per_run_and_no_compose_env_inheritance(self):
        import verify_failover as ha
        with patch.dict(os.environ, COMPOSE_FILE="other.yml", ARA_CONTROL_HMAC_SECRET_HEX="production"):
            stack = ha.Stack()
            self.assertNotIn("COMPOSE_FILE", stack.env)
            self.assertNotEqual(stack.env["ARA_CONTROL_HMAC_SECRET_HEX"], "production")
            self.assertNotEqual(stack.project, ha.Stack().project)

    def test_remote_docker_context_refused_before_start(self):
        import verify_failover as ha
        stack = ha.Stack()
        with patch.object(stack, "docker", side_effect=["remote", "ssh://example.invalid"]) as docker:
            with self.assertRaises(RuntimeError):
                stack.local_context()
            self.assertFalse(any("compose" in c.args for c in docker.call_args_list))

    def test_redacted_failure_stages(self):
        import verify_failover as ha

        def docker(*args, **kwargs):
            if stack.stage == stage:
                raise subprocess.CalledProcessError(17, ["SECRET"], "SECRET", "SECRET")
            if args[0] == "port":
                return "127.0.0.1:1234"
            return ""

        for stage in ("preflight", "build", "up", "data-assertion", "cleanup"):
            stack = ha.Stack()
            with (
                self.subTest(stage=stage),
                patch.object(ha, "Stack", return_value=stack),
                patch.object(stack, "local_context", return_value="local"),
                patch.object(stack, "docker", side_effect=docker),
                patch.object(stack, "containers", return_value={"haproxy-ha": "mock"}),
                patch.object(stack, "verify", side_effect=RuntimeError("SECRET")
                             if stage == "data-assertion" else None),
                patch.object(ha, "build_context"),
                patch.object(ha.tempfile, "TemporaryDirectory") as temp,
                patch("sys.stderr", new_callable=io.StringIO) as err,
                patch("sys.stdout", new_callable=io.StringIO) as out,
            ):
                temp.return_value.__enter__.return_value = "mock"
                self.assertEqual(ha.main(["--run"]), 1)
                detail = "na reason=validation" if stage == "data-assertion" else "17 reason=child-exit"
                stages = [stage]
                if stage == "cleanup":
                    stages.extend(["cleanup-network-list", "cleanup-image"])
                self.assertEqual(err.getvalue().splitlines(), [
                    f"BLOCKED: control/PG failover not verified: stage={name} rc={detail}"
                    for name in stages
                ])
                self.assertNotIn("SECRET", out.getvalue())

    def test_cleanup_does_not_mask_primary_failure(self):
        import verify_failover as ha

        stack = ha.Stack()
        def docker(*args, **kwargs):
            if stack.stage == "build":
                raise subprocess.CalledProcessError(17, ["SECRET"], "SECRET", "SECRET")
            return ""

        with (
            patch.object(ha, "Stack", return_value=stack),
            patch.object(stack, "local_context", return_value="local"),
            patch.object(stack, "docker", side_effect=docker),
            patch.object(stack, "cleanup", side_effect=subprocess.TimeoutExpired("SECRET", 5)),
            patch.object(ha, "build_context"),
            patch.object(ha.tempfile, "TemporaryDirectory") as temp,
            patch("sys.stderr", new_callable=io.StringIO) as err,
        ):
            temp.return_value.__enter__.return_value = "mock"
            self.assertEqual(ha.main(["--run"]), 1)
        self.assertEqual(err.getvalue().splitlines(), [
            "BLOCKED: control/PG failover not verified: stage=build rc=17 reason=child-exit",
            "BLOCKED: control/PG failover not verified: stage=cleanup rc=na reason=timeout",
        ])

    def test_directory_exit_failures_preserve_primary_or_fail_alone(self):
        import verify_failover as ha
        from unittest.mock import MagicMock

        for stage in ("cleanup-buildx-dir", "cleanup-build-dir"):
            for primary in (True, False):
                stack = ha.Stack()
                outer, inner = MagicMock(), MagicMock()
                outer.__enter__.return_value = "outer"
                inner.__enter__.return_value = "inner"
                target = inner if stage == "cleanup-buildx-dir" else outer
                target.__exit__.side_effect = PermissionError("SECRET")

                def docker(*args, **kwargs):
                    if primary and stack.stage == "build":
                        raise subprocess.CalledProcessError(42, ["SECRET"])
                    return "127.0.0.1:1234" if args[0] == "port" else ""

                with (
                    self.subTest(stage=stage, primary=primary),
                    patch.object(ha, "Stack", return_value=stack),
                    patch.object(stack, "local_context", return_value="local"),
                    patch.object(stack, "docker", side_effect=docker),
                    patch.object(stack, "containers", return_value={"haproxy-ha": "mock"}),
                    patch.object(stack, "verify", return_value="mock success"),
                    patch.object(stack, "cleanup") as clean,
                    patch.object(ha, "build_context"),
                    patch.object(ha.tempfile, "TemporaryDirectory", side_effect=[outer, inner]),
                    patch("sys.stderr", new_callable=io.StringIO) as err,
                    patch("sys.stdout", new_callable=io.StringIO) as out,
                ):
                    self.assertEqual(ha.main(["--run"]), 1)
                    expected = ["BLOCKED: control/PG failover not verified: stage=build rc=42 reason=child-exit"] if primary else []
                    expected.append(f"BLOCKED: control/PG failover not verified: stage={stage} rc=na reason=io")
                    self.assertEqual(err.getvalue().splitlines(), expected)
                    self.assertNotIn("PASS:", out.getvalue())
                    clean.assert_called_once()
                    inner.__exit__.assert_called_once()
                    outer.__exit__.assert_called_once()

    def test_partial_up_error_still_scopes_cleanup(self):
        import verify_failover as ha
        stack = ha.Stack()

        def docker(*args, **kwargs):
            if "up" in args:
                raise subprocess.CalledProcessError(1, "up")
            return ""

        with patch.object(stack, "local_context", return_value="local"), \
             patch.object(stack, "docker", side_effect=docker) as cli, \
             patch.object(stack, "cleanup") as clean, patch.object(ha, "build_context"), \
             patch.object(ha.tempfile, "TemporaryDirectory") as temp:
            temp.return_value.__enter__.return_value = "mock"
            with self.assertRaises(subprocess.CalledProcessError):
                stack.run()
        clean.assert_called_once()
        args = next(c.args for c in cli.call_args_list if "up" in c.args)
        self.assertEqual(args[:3], ("compose", "-p", stack.project))
        self.assertIn("--no-build", args)
        self.assertFalse(any("down" in c.args for c in cli.call_args_list))

    def test_build_uses_only_verified_local_context_and_private_builder_store(self):
        import verify_failover as ha

        # The inherited Buildx store could contain a remote builder named desktop-linux.
        # Make sure the real subprocess boundary can only see our per-run store on build.
        original = "externally-selected-builder-store"
        with patch.dict(os.environ, BUILDX_CONFIG=original):
            stack = ha.Stack()
            base = ("docker", "--context", "desktop-linux")
            context = "private-source-copy"
            isolated = "private-empty-buildx-config"

            def launch(args, *, env, **kwargs):
                self.assertEqual(os.environ["BUILDX_CONFIG"], original)
                cmd = tuple(args)
                reply = ""
                if cmd[1:] == ("context", "show"):
                    reply = "desktop-linux"
                elif cmd[1:3] == ("context", "inspect"):
                    self.assertEqual(cmd[-1], "desktop-linux")
                    reply = "npipe:////./pipe/dockerDesktopLinuxEngine"
                else:
                    self.assertEqual(cmd[:3], base)
                    if cmd[3] == "info":
                        reply = "linux/x86_64"
                if "build" in cmd:
                    self.assertEqual(cmd[3:], (
                        "buildx", "build", "--builder", "desktop-linux", "--load",
                        "-t", stack.image, "--label", f"{ha.OWNER}={stack.owner}",
                        "-f", str(Path(context) / "deploy/control/Dockerfile"), context,
                    ))
                    self.assertEqual(env["BUILDX_CONFIG"], isolated)
                    self.assertFalse("BUILDX_CONFIG" in stack.env, "store leaked into the stack environment")
                    self.assertNotEqual(isolated, context)
                    raise subprocess.CalledProcessError(1, "build")
                self.assertFalse("BUILDX_CONFIG" in env, "builder store leaked into a non-build command")
                return subprocess.CompletedProcess(args, 0, stdout=reply)

            # Isolate only the inputs to this test, not the process' Docker config.
            for key in ("DOCKER_HOST", "BUILDX_BUILDER", "BUILDKIT_HOST", "DOCKER_DEFAULT_PLATFORM"):
                stack.env.pop(key, None)
            with patch.object(ha.subprocess, "run", side_effect=launch) as cli, \
                 patch.object(ha, "build_context") as copy, \
                 patch.object(ha.tempfile, "TemporaryDirectory") as temp:
                source = temp.return_value
                local_buildx = unittest.mock.MagicMock()
                source.__enter__.return_value = context
                local_buildx.__enter__.return_value = isolated
                temp.side_effect = [source, local_buildx]
                with self.assertRaises(subprocess.CalledProcessError):
                    stack.run()

            copy.assert_called_once_with(Path(context))
            self.assertEqual(temp.call_args_list,
                             [call(prefix="ara-ha-"), call(prefix="ara-ha-buildx-")])
            local_buildx.__exit__.assert_called_once()
            source.__exit__.assert_called_once()
            commands = [c.args[0] for c in cli.call_args_list]
            self.assertEqual(sum("build" in c for c in commands), 1)
            self.assertFalse(any(op in c for c in commands for op in ("up", "create", "use", "start", "push")))

    def test_survivor_promotion_and_prior_write_checked(self):
        import verify_failover as ha
        services = {"ara-control-a": "api-a", "ara-control-b": "api-b",
                    "patroni-pg-a": "pg-a", "patroni-pg-b": "pg-b"}
        stack = ha.Stack()
        generation = None
        network = "09" * 16
        prefix = "/v1/rooms/" + network

        def snapshot(version):
            return {"network_id": network, "authority_peer_id": "ab" * 32,
                    "version": version, "issued_at_unix_secs": 10,
                    "refresh_after_unix_secs": 910, "expires_at_unix_secs": 1000,
                    "signed_snapshot_hex": f"{version:02x}" * 100}

        def api(path, headers=None, body=None, method=None, *, deadline=None):
            nonlocal generation
            if path == "/readyz":
                region, status = next(readiness)
                return {"region": region, "status": status}
            if path == "/v1/devices":
                return {"auth_token": "dummy"}
            if path == "/v1/rooms":
                return {"room_code": "000000", "network_id": network, "snapshot": snapshot(1)}
            if path == "/v1/rooms/join":
                return {"network_id": network, "snapshot": snapshot(2)}
            if path == prefix + "/candidates":
                if method == "PUT":
                    generation = body
                    return
                return [{"peer_id": ha.PEERS[0], **generation}]
            if path == prefix + "/snapshots":
                self.assertEqual(headers["x-ara-peer-id"], ha.PEERS[0])
                answer = snapshot(next(versions))
                if scenario == "authority":
                    answer["authority_peer_id"] = "cd" * 32
                if scenario == "reused-frame":
                    answer["signed_snapshot_hex"] = snapshot(2)["signed_snapshot_hex"]
                return answer
            if path == prefix + "/snapshots/latest":
                self.assertEqual(headers["x-ara-peer-id"], ha.PEERS[1])
                version = 2 + sum(c.args[0] == prefix + "/snapshots" for c in http.call_args_list)
                self.assertEqual(stop.call_count, 1 if version == 2 else 2)
                if (scenario, version) in (("lost", 3), ("lost-new-write", 4)):
                    return snapshot(version - 1)
                answer = snapshot(version)
                if (scenario, version) in (("control-corrupt", 2), ("pg-corrupt", 3)):
                    answer["signed_snapshot_hex"] = "bb" * 100
                if (scenario, version) == ("pg-other-room", 3):
                    answer["network_id"] = "99" * 16
                if (scenario, version) == ("pg-bad-time", 3):
                    answer["issued_at_unix_secs"] = 10.0  # numerically equal, invalid wire type
                return answer
            self.fail("unexpected API path")

        services.update({"haproxy-ha": "proxy", "etcd-a": "e-a", "etcd-b": "e-b",
                         "etcd-witness-c": "e-c"})

        def cli(*args, **kwargs):
            if args == ("start", "api-a"):
                self.assertEqual(stop.call_args_list, [call("api-a")])
                if scenario == "start-timeout":
                    # Synthetic timeout. A missing or different deadline must also fail this fixture.
                    self.assertEqual(kwargs, {"timeout": 30})
                    raise subprocess.TimeoutExpired("docker start", kwargs["timeout"])
                return "api-a"
            if args == ("inspect", "--format", "{{.State.Status}}", "api-a"):
                if scenario == "running" or any(c.args[0] == "start" for c in docker.call_args_list):
                    return "running"
                return "exited"
            self.fail(f"unexpected Docker operation: {args[0]}")

        def probe_once(description, check, timeout=90):
            # No sleep or service retry in a failing fixture scenario.
            result = check(ha.time.monotonic() + timeout)
            if not result:
                raise RuntimeError(description)
            return result

        def stop_owned(item):
            if item == "pg-b":
                self.assertIn(("start", "api-a"), [c.args for c in docker.call_args_list])
                self.assertEqual(rest.call_count, 6)

        for scenario, error in (
            ("happy", None), ("lost", "prior write lost"),
            ("control-corrupt", "prior write lost"), ("pg-corrupt", "prior write lost"),
            ("lost-new-write", "prior write lost"), ("authority", "snapshot identity"),
            ("reused-frame", "snapshot frame"), ("pg-other-room", "snapshot identity"),
            ("pg-bad-time", "snapshot metadata"),
            ("unready", "control recovery"), ("start-timeout", None),
            ("pg-unready", "database ingress recovery"), ("replaced", "ownership changed"),
            ("conflict", "duplicate"), ("stale", "database roles changed"),
            ("sync", "database roles changed"), ("running", "not stopped"),
            ("flat", "did not advance"), ("stale-control", "control readiness changed"),
            ("late-replacement", "incomplete"),
        ):
            with self.subTest(scenario=scenario):
                both = [("region-a", "ready"), ("region-b", "ready")]
                survivor = [both[1], both[1]]
                post_pg = [("region-a", "unready"), both[1]] if scenario == "pg-unready" else both
                readiness = iter(both + survivor + (survivor if scenario == "unready" else both)
                                 + (survivor if scenario == "stale-control" else both) + post_pg)
                versions = iter([2 if scenario == "flat" else 3, 4])
                ids = [(item, service) for service, item in services.items()]
                recovery = ids
                if scenario == "replaced":
                    recovery = [("new-id", "ara-control-a"), *ids[1:]]
                elif scenario == "conflict":
                    recovery = ids + [("extra-id", "ara-control-a")]
                final_ids = ids[:-1] if scenario == "late-replacement" else ids
                role = ["503", "200", "200"]
                second = {"stale": ["200", "503", "200"], "sync": ["503", "200", "503"]}
                with patch.object(stack, "api", side_effect=api) as http, \
                     patch.object(stack, "docker", side_effect=cli) as docker, \
                     patch.object(stack, "owned", side_effect=[ids, recovery, final_ids]), \
                     patch.object(stack, "stop", side_effect=stop_owned) as stop, \
                     patch.object(ha, "wait_for", side_effect=probe_once), \
                     patch.object(stack, "patroni", side_effect=role + second.get(scenario, role) + ["200"]) as rest:
                    if scenario == "start-timeout":
                        with self.assertRaises(subprocess.TimeoutExpired) as raised:
                            stack.verify(services)
                        self.assertEqual(raised.exception.timeout, 30)
                        docker.assert_called_with("start", "api-a", timeout=30)
                    elif error:
                        with self.assertRaisesRegex(RuntimeError, error):
                            stack.verify(services)
                    else:
                        self.assertIn("versions 2/3/4", stack.verify(services))
                        self.assertEqual([c.args[0][len(prefix):] for c in http.call_args_list
                                          if "/snapshots" in c.args[0]],
                                         ["/snapshots/latest", "/snapshots", "/snapshots/latest",
                                          "/snapshots", "/snapshots/latest"])
                    expected = [call("api-a")]
                    if scenario in ("happy", "lost", "pg-unready", "pg-corrupt", "lost-new-write",
                                    "pg-other-room", "pg-bad-time"):
                        expected.append(call("pg-b"))
                        self.assertEqual(rest.call_args.args[:3], ("api-b", "patroni-pg-a", "primary"))
                    self.assertEqual(stop.call_args_list, expected)
                    if scenario in ("start-timeout", "unready"):
                        rest.assert_not_called()
                    if scenario == "pg-unready":
                        # The synthetic database versions are healthy; readiness alone must block success.
                        self.assertEqual([c.args[0] for c in http.call_args_list
                                          if "/snapshots" in c.args[0]],
                                         [prefix + "/snapshots/latest", prefix + "/snapshots"])
                    starts = [c.args for c in docker.call_args_list if c.args[0] == "start"]
                    not_started = scenario in ("replaced", "conflict", "running", "flat",
                                               "authority", "reused-frame", "control-corrupt")
                    self.assertEqual(starts, [] if not_started else [("start", "api-a")])

    def test_untracked_migration_refused_before_build(self):
        import verify_failover as ha
        with patch.object(ha.subprocess, "check_output", return_value=b"Cargo.toml\0"), \
             patch.object(ha.shutil, "copyfile") as copyfile:
            with self.assertRaisesRegex(RuntimeError, "untracked SQL migration"):
                ha.build_context(Path("not-used"))
            copyfile.assert_not_called()

    def test_patroni_cold_start_retries_then_recovers(self):
        import verify_failover as ha
        stack = ha.Stack()
        transient = [subprocess.CalledProcessError(code, "curl") for code in (6, 7, 28, 52, 56)]
        transient.append(subprocess.TimeoutExpired("probe", 4))
        with patch.object(stack, "docker", side_effect=[*transient, "503", "200"]) as cli, \
             patch.object(ha.time, "sleep") as sleep:
            def probe(deadline):
                return stack.patroni("id", "patroni-pg-b", "primary", deadline) == "200"

            self.assertTrue(ha.wait_for("promotion", probe))
        self.assertEqual(sleep.call_count, len(transient) + 1)
        self.assertEqual(cli.call_count, len(transient) + 2)

    def test_patroni_timeout_obeys_remaining_budget(self):
        import verify_failover as ha
        stack = ha.Stack()
        clock = [10.0]

        def timeout(*args, **kwargs):
            clock[0] += kwargs["timeout"]
            raise subprocess.TimeoutExpired("probe", kwargs["timeout"])

        with patch.object(stack, "docker", side_effect=timeout) as cli, \
             patch.object(ha.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(ha.time, "sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "timed out: promotion"):
                ha.wait_for("promotion", lambda end: stack.primary("id", end), timeout=2.5)
        self.assertEqual(cli.call_count, 1)
        self.assertEqual(cli.call_args.kwargs["timeout"], 2.5)
        sleep.assert_not_called()

    def test_patroni_terminal_failure_and_stop_timeout_are_not_retried(self):
        import verify_failover as ha
        stack = ha.Stack()
        for result, error in (("bad-status", RuntimeError), ("401", RuntimeError),
                              (subprocess.CalledProcessError(127, "exec"), subprocess.CalledProcessError),
                              (FileNotFoundError("docker"), FileNotFoundError)):
            with patch.object(stack, "docker", side_effect=[result]) as cli, \
                 patch.object(ha.time, "sleep") as sleep:
                with self.assertRaises(error):
                    ha.wait_for("promotion", lambda end: stack.primary("id", end))
                self.assertEqual(cli.call_count, 1)
                sleep.assert_not_called()
        with patch.object(stack, "docker", side_effect=subprocess.TimeoutExpired("stop", 30)) as cli:
            with self.assertRaises(subprocess.TimeoutExpired):
                stack.stop("a" * 64)
            cli.assert_called_once()

    def test_cleanup_skips_unverifiable_id_but_removes_other_owned_containers(self):
        import verify_failover as ha
        stack = ha.Stack()
        first, missing, last = ("a" * 64, "b" * 64, "c" * 64)

        def cli(*args):
            if args[:2] == ("container", "ls"):
                return "\n".join((first, missing, last))
            if args[:2] == ("container", "inspect"):
                if args[-1] == missing:
                    raise subprocess.CalledProcessError(1, "inspect")
                return ha.json.dumps({ha.OWNER: stack.owner, ha.PROJECT: stack.project})
            return ""

        with patch.object(stack, "docker", side_effect=cli) as docker:
            with self.assertRaises(subprocess.CalledProcessError):
                stack.cleanup()
        self.assertEqual([c.args[-1] for c in docker.call_args_list if "rm" in c.args],
                         [first, last])

    def test_cleanup_continues_after_individual_removal_error(self):
        import verify_failover as ha
        stack = ha.Stack()
        c1, c2, net1 = "a" * 64, "b" * 64, "c" * 64
        removed = []

        def cli(*args, **kwargs):
            if args[:2] == ("container", "ls"):
                return f"{c1}\n{c2}"
            if args[:2] == ("network", "ls"):
                return net1
            if args[:2] == ("image", "ls"):
                return "imgid"
            if args[1] == "inspect":
                return ha.json.dumps({
                    ha.OWNER: stack.owner,
                    ha.PROJECT: stack.project,
                    ha.SERVICE: "ara-control-a",
                })
            if args[1] == "rm":
                removed.append(args)
                if c1 in args:
                    raise subprocess.CalledProcessError(1, "rm")
            return ""

        with patch.object(stack, "docker", side_effect=cli):
            with self.assertRaises(subprocess.CalledProcessError):
                stack.cleanup()
        self.assertEqual(len(removed), 4)
        self.assertTrue(any(c2 in r for r in removed))
        self.assertTrue(any(net1 in r for r in removed))
        self.assertTrue(any(stack.image in r for r in removed))
