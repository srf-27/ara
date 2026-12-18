"""Private Linux C5 kernel fixture. No host routes, namespaces or settings are modified."""
import fcntl
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys


def require(ok, what):
    if not ok:
        raise RuntimeError(what)


def netid():
    return os.stat("/proc/self/ns/net").st_ino


def ip(*args):
    subprocess.run(["/usr/sbin/ip", *args], check=True, timeout=1)


def endpoint(i, outer):
    # Started ONLY by the unprivileged Rust consumer in its own new user+net namespaces.
    require(netid() != outer and socket.if_nameindex() == [(1, "lo")], "new endpoint netns required")
    require(Path("/proc/self/uid_map").read_text().split() == ["0", "65534", "1"], "unprivileged userns required")
    control = socket.socket(fileno=0)
    address = f"10.0.0.{i+1}"
    with socket.socket() as tcp, socket.socket() as marker:
        cookie = int.from_bytes(tcp.getsockopt(socket.SOL_SOCKET, 71, 8), sys.byteorder)
        devname = f"a{cookie:x}"
        require(len(devname) < 16, "invalid device name")
        tun = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
        # Linux UAPI TUNSETIFF, IFF_TUN | IFF_NO_PI. No checksum/GSO offload requested.
        fcntl.ioctl(tun, 0x400454ca, struct.pack("16sH", devname.encode(), 0x1001))
        dev_ns = fcntl.ioctl(tun, 0x54e3)  # TUNGETDEVNETNS
        require(os.fstat(dev_ns).st_ino == netid(), "TUN is not in endpoint netns")
        ipv6 = Path(f"/proc/sys/net/ipv6/conf/{devname}/disable_ipv6")
        if ipv6.exists():
            ipv6.write_text("1")
            require(ipv6.read_text().strip() == "1", "could not disable IPv6 on private TUN")
        ip("link", "set", devname, "mtu", "1146", "up")
        ip("address", "add", address + "/24", "dev", devname)
        req = struct.pack("16si",devname.encode(), 0)
        mtu = struct.unpack_from("i", fcntl.ioctl(tcp,0x8921,req),16)[0]
        require(mtu == 1146, "TUN MTU")
        tcp.setblocking(False)
        tcp.bind((address, (40001, 443)[i]))
        if i:
            tcp.listen(1)
        # An independent socket inode proves the supplied proc table belongs to THIS netns.
        marker.bind((address, 0))
        marker.listen(1)
        table = os.open("/proc/self/net/tcp", os.O_RDONLY | os.O_CLOEXEC)
        cc = tcp.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 32).rstrip(b"\0").decode()
        msg = f"{netid()} {cookie} {mtu} {cc}".encode()
        socket.send_fds(control, [msg], [tun, tcp.fileno(), table, dev_ns, marker.fileno()])
        # Process exit drops ALL helper copies, including the peer control socket.


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--endpoint" and sys.argv[2] in {"0","1"}:
        endpoint(int(sys.argv[2]), int(sys.argv[3]))
        return
    if len(sys.argv) != 3 or sys.argv[2] not in {"raw","split","fixture","raw_smoke","split_smoke","split_tail_fin","raw_prepared","split_prepared"}:
        raise SystemExit("unshare -nm --propagation private -- python3 kernel_host.py BINARY raw|split|fixture|raw_smoke|split_smoke|split_tail_fin")
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    require(netid() != os.stat("/proc/1/ns/net").st_ino and socket.if_nameindex()==[(1,"lo")],
            "fresh private outer net namespace required")
    ip("link", "set", "lo", "up")
    mode = sys.argv[2]
    print(f"C5_KERNEL outer={netid()} inner_mtu=1146 netem=not_used loss=software_independent "
          f"group=1 outer_cc=quinn_bbr mode={mode} kernel={os.uname().release}", flush=True)
    # No untrusted variable, inherited credential, privileged supplementary group or capability
    # reaches the benchmark. The Rust consumer re-verifies its process status before any I/O.
    cmd = ["/usr/bin/setpriv","--reuid=65534","--regid=65534","--clear-groups","--no-new-privs",
           "--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all","--", binary,
           f"c5_lab::kernel::{mode}", "--ignored", "--exact", "--nocapture"]
    # Ordinary modes never preallocate a socket. Only the separately named admission experiment
    # sets a limit on its own three ephemeral loopback sockets, before dropping all privileges.
    prepared = mode in {"raw_prepared","split_prepared"}
    sockets = []
    if prepared:
        for _ in range(3):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 0))
            s.setblocking(False)
            s.setsockopt(socket.SOL_SOCKET, 33, 2 << 20)  # SO_RCVBUFFORCE is per socket
            require(s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) == 4 << 20, "actual 4 MiB required")
            sockets.append(s)
        print("C5_KERNEL_PREPARED receive_bytes=4194304 sockets=3 route=private_loopback sysctl_changed=false gate=NOT_EVALUATED",flush=True)
    ref = os.memfd_create("ara-c5-namespace", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    manifest = f'ARA-C5-V1 {os.stat("/proc/1/ns/net").st_ino} {netid()}'
    if prepared:
        manifest += " " + " ".join(str(os.fstat(s.fileno()).st_ino) for s in sockets)
    os.write(ref, manifest.encode())
    os.lseek(ref, 0, os.SEEK_SET)
    os.fchmod(ref, 0o444)
    fcntl.fcntl(ref, fcntl.F_ADD_SEALS,
                fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
    if prepared:
        issuer, receipt = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        socket.send_fds(issuer, [b"ARA_C5_PREPARED_V1"], [ref, *(s.fileno() for s in sockets)])
        os.dup2(receipt.fileno(), 0, inheritable=True)
    else:
        os.dup2(ref, 0, inheritable=True)
    os.closerange(3, os.sysconf("SC_OPEN_MAX"))
    os.execve(cmd[0], cmd, {"PATH":"/usr/bin:/bin", "LANG":"C"})


if __name__=="__main__":
    main()
