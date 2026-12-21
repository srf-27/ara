"""S0 native build checks. Desktop window probes run separately."""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess


LIBS = {"ara-proto", "ara-identity", "ara-transport", "ara-core", "ara-platform",
        "ara-proxy", "ara-transfer", "ara-relay"}
APPS = {"ara-client", "ara-control", "ara-desktop", "ara-relayd"}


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


def check_native(directory):
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], timeout=15, encoding="utf-8")
    target, = [line.removeprefix("host: ") for line in version.splitlines() if line.startswith("host: ")]
    tree = subprocess.check_output([
        "cargo", "+1.95.0", "tree", "--color", "never", "--locked", "--workspace", "--target", target,
        "--edges", "normal,build", "--prefix", "none", "--format", "{p}|{f}",
    ], timeout=120)
    print(target, "Cargo.lock", digest(Path("Cargo.lock")), "tree", hashlib.sha256(tree).hexdigest())
    lines = tree.decode("utf-8").splitlines()
    check_tree(lines)
    for line in sorted(set(lines)):
        if line.startswith(("rustls ", "quinn ", "quinn-udp ", "ring ")) and not line.endswith(" (*)"):
            print(line)
    for name in sorted(APPS | {"ara-tcp-bridge"}):
        binary = directory / (name + ".exe" if os.name == "nt" else name)
        print(name, digest(binary))
        if name != "ara-desktop":
            check_help(binary)
            print(binary.name, "--help OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    check_native(args.directory.resolve(strict=True))
