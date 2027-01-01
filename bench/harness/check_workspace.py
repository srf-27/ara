"""S0 native build checks. Desktop window probes run separately."""

import argparse
import fnmatch
import hashlib
import os
from pathlib import Path
import re
import subprocess


LIBS = {"ara-proto", "ara-identity", "ara-transport", "ara-core", "ara-platform",
        "ara-proxy", "ara-transfer", "ara-relay", "ara-update"}
APPS = {"ara-client", "ara-control", "ara-desktop", "ara-relayd"}
FORBIDDEN_TRACKED = ("*.key", "*.pem", "tmp-bench-data/*")
GLIBC_RE = re.compile(r"GLIBC_(\d+)\.(\d+)")


def check_tree(lines):
    required = LIBS | APPS | {"quinn", "quinn-udp", "rustls", "ring"}
    for line in lines:
        if not line:  # Cargo separates workspace roots with blank lines.
            continue
        package, features = line.removesuffix(" (*)").rsplit("|", 1)
        name, version = package.split()[:2]
        required.discard(name)
        if name in {"aws-lc-rs", "iroh", "netstack-smoltcp"} or (
                name == "quinn-udp" and version.startswith("v0.6.")):
            raise ValueError(f"unexpected build dependency: {name} {version}")
        provider = {"rustls": "ring", "quinn": "rustls-ring"}.get(name)
        if provider and provider not in features.split(","):
            raise ValueError(f"{name} {version} missing {provider}")
    if required:
        raise ValueError(f"incomplete workspace tree: {sorted(required)}")


def digest(path):
    if not path.is_file() or not path.stat().st_size:
        raise ValueError(f"missing or empty artifact: {path.name}")
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def check_help(binary):
    help_text = subprocess.check_output([binary, "--help"], stdin=subprocess.DEVNULL,
                                        timeout=15, encoding="utf-8")
    if not any(line.startswith(f"Usage: {binary.name} ") for line in help_text.splitlines()):
        raise ValueError(f"missing command usage for {binary.name}")


def check_version(binary):
    out = subprocess.check_output([binary, "--version"], stdin=subprocess.DEVNULL,
                                  timeout=15, encoding="utf-8").strip()
    if not out.startswith(f"{binary.stem} "):
        raise ValueError(f"unexpected --version output for {binary.name}: {out!r}")


def parse_max_glibc(symbol_text):
    versions = [(int(a), int(b)) for a, b in GLIBC_RE.findall(symbol_text)]
    return max(versions) if versions else None


def check_linux_glibc(binary, max_glibc):
    limit = tuple(int(p) for p in max_glibc.split(".", 1))
    last_err = None
    for cmd in (["readelf", "-Ws", str(binary)], ["objdump", "-T", str(binary)]):
        try:
            text = subprocess.check_output(cmd, stdin=subprocess.DEVNULL, timeout=30,
                                           encoding="utf-8", errors="replace")
            found = parse_max_glibc(text)
            if found is not None and found > limit:
                raise ValueError(
                    f"{binary.name} requires GLIBC_{found[0]}.{found[1]} > {limit[0]}.{limit[1]}"
                )
            return found
        except FileNotFoundError as exc:
            last_err = exc
    raise ValueError(f"neither readelf nor objdump available to check glibc: {last_err}")


def git_ls_files(*args):
    return subprocess.check_output(["git", "ls-files", *args], stdin=subprocess.DEVNULL,
                                   timeout=15, encoding="utf-8").splitlines()


def check_no_tracked_secrets(tracked_files=None):
    ignored = []
    if tracked_files is None:
        tracked_files = git_ls_files()
        # Private file names live in untracked .git/info/exclude, so catch any tracked
        # file the ignore rules cover instead of naming them in this public script.
        ignored = git_ls_files("-ci", "--exclude-standard")
    bad = ignored + [
        path for path in tracked_files
        if any(fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(Path(path).name, pat)
               for pat in FORBIDDEN_TRACKED)
    ]
    if bad:
        raise ValueError(f"forbidden tracked secret/scratch files: {sorted(bad)}")


def check_native(directory, max_glibc=None, binaries=None, target=None):
    if Path(".git").exists():
        check_no_tracked_secrets()
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], timeout=15, encoding="utf-8")
    host, = [line.removeprefix("host: ") for line in version.splitlines() if line.startswith("host: ")]
    tree_target = target or host
    if binaries is None:
        tree = subprocess.check_output([
            "cargo", "+1.95.0", "tree", "--color", "never", "--locked", "--workspace", "--target", tree_target,
            "--edges", "normal,build", "--prefix", "none", "--format", "{p}|{f}",
        ], timeout=120)
        print(tree_target, "Cargo.lock", digest(Path("Cargo.lock")), "tree", hashlib.sha256(tree).hexdigest())
        lines = tree.decode("utf-8").splitlines()
        check_tree(lines)
        for line in sorted(set(lines)):
            if line.startswith(("rustls ", "quinn ", "quinn-udp ", "ring ")) and not line.endswith(" (*)"):
                print(line)
        names = sorted(APPS | {"ara-tcp-bridge"})
    else:
        names = [n.strip() for n in binaries.split(",") if n.strip()]
        if not names:
            raise ValueError("--binaries must list at least one binary")
    for name in names:
        binary = directory / (name + ".exe" if os.name == "nt" else name)
        print(name, digest(binary))
        check_help(binary)
        check_version(binary)
        if max_glibc is not None:
            found = check_linux_glibc(binary, max_glibc)
            print(binary.name, f"max_glibc={found}")
        print(binary.name, "--help/--version OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--max-glibc", default=None, help="Fail if any Linux binary requires GLIBC > X.Y (use 0.0 for static musl)")
    parser.add_argument("--binaries", default=None, help="Comma-separated subset of binaries to verify (skips full workspace tree check)")
    parser.add_argument("--target", default=None, help="Target triple for cargo tree (defaults to host)")
    args = parser.parse_args()
    check_native(
        args.directory.resolve(strict=True),
        max_glibc=args.max_glibc,
        binaries=args.binaries,
        target=args.target,
    )
