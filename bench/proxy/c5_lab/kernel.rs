//! Real Linux application TCP in private namespaces, fed into the very same Raw/Split code.
//! This diagnostic does not promote software loss injection to native netem acceptance.
use super::{CHUNK, Mail, bdp, gone, tcp};
use ara_proto::IpPacket;
use bytes::Bytes;
use socket2::Socket;
use std::{
    cell::{Cell, RefCell},
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, SocketAddr},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{fs::MetadataExt, net::UnixStream},
    },
    process::{Command, Stdio},
    rc::Rc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest, unix::AsyncFd},
    net::{TcpListener, TcpSocket},
    time::sleep,
};

pub(super) struct Host {
    tun: File,
    socket: Socket,
    tcp_table: File,
    done: Rc<[Cell<bool>; 2]>,
}

thread_local! { static HOSTS: RefCell<[Option<Host>; 2]> = const { RefCell::new([None, None]) }; }

pub(super) fn take(i: usize) -> Option<Host> {
    HOSTS.with_borrow_mut(|h| h[i].take())
}

fn reject(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

pub(super) fn check_process() -> io::Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    let field = |n: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(n))
            .map(str::trim)
    };
    let nobody = |n| field(n).is_some_and(|x| x.split_whitespace().eq(["65534"; 4]));
    if !nobody("Uid:")
        || !nobody("Gid:")
        || field("Groups:") != Some("")
        || field("NoNewPrivs:") != Some("1")
        || !["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"]
            .iter()
            .all(|n| field(n) == Some("0000000000000000"))
        || !fs::read_to_string("/proc/self/net/dev")?
            .lines()
            .filter_map(|s| s.split_once(':'))
            .map(|p| p.0.trim())
            .eq(["lo"])
    {
        return Err(reject(
            "refusing non-isolated or privileged Rust data plane",
        ));
    }
    Ok(())
}

fn check_consumer(prepared: bool) -> io::Result<()> {
    check_process()?;
    let stdin = io::stdin().as_fd().try_clone_to_owned()?;
    let (proof, receipts) = if prepared {
        use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
        let channel = Socket::from(stdin);
        if channel.domain()? != socket2::Domain::UNIX
            || channel.r#type()? != socket2::Type::SEQPACKET
            || getsockopt(&channel, PeerCredentials)?.uid() != 0
        {
            return Err(reject("untrusted prepared-socket issuer"));
        }
        channel.set_read_timeout(Some(Duration::from_secs(2)))?;
        let (tag, mut fds) = bundle(channel.as_raw_fd(), 4)?;
        if tag != "ARA_C5_PREPARED_V1" {
            return Err(reject("wrong admission protocol"));
        }
        (File::from(fds.remove(0)), fds)
    } else {
        (File::from(stdin), Vec::new())
    };
    let txt = read_proof(proof)?;
    let words = txt.split_ascii_whitespace().collect::<Vec<_>>();
    let outer = fs::metadata("/proc/self/ns/net")?.ino();
    if words.len() != (if prepared { 6 } else { 3 })
        || words[0] != "ARA-C5-V1"
        || words[2].parse::<u64>().ok() != Some(outer)
    {
        return Err(reject("proof does not bind this namespace"));
    }
    let initial = words[1].parse::<u64>().map_err(io::Error::other)?;
    if initial == outer
        || initial == 0
        || fs::metadata("/proc/1/ns/net").is_ok_and(|m| m.ino() != initial)
    {
        return Err(reject("initial namespace reference mismatch"));
    }
    if prepared {
        let own = cookie(&UnixStream::pair()?.0)?;
        let mut sockets = Vec::new();
        for (index, fd) in receipts.into_iter().enumerate() {
            let inode = fs::metadata(format!("/proc/self/fd/{}", fd.as_raw_fd()))?.ino();
            let sock = Socket::from(fd);
            let local = sock.local_addr()?.as_socket();
            if words[index + 3].parse::<u64>().ok() != Some(inode)
                || cookie(&sock)? != own
                || sock.domain()? != socket2::Domain::IPV4
                || sock.r#type()? != socket2::Type::DGRAM
                || sock.protocol()? != Some(socket2::Protocol::UDP)
                || !sock.nonblocking()?
                || !local.is_some_and(|a| a.ip() == Ipv4Addr::LOCALHOST && a.port() != 0)
                || sock.peer_addr().is_ok()
                || sock.recv_buffer_size()? != bdp::kernel_buffer_size()
            {
                return Err(reject("prepared socket identity/buffer mismatch"));
            }
            let socket: std::net::UdpSocket = sock.into();
            if sockets
                .iter()
                .any(|old: &std::net::UdpSocket| old.local_addr().ok() == local)
            {
                return Err(reject("duplicate prepared socket"));
            }
            println!(
                "prepared_udp index={index} ns={outer} inode={inode} local={} actual_rcvbuf={}",
                socket.local_addr()?,
                bdp::kernel_buffer_size()
            );
            sockets.push(socket);
        }
        let arr = sockets
            .try_into()
            .map_err(|_| reject("expected exactly three prepared sockets"))?;
        PREPARED.with_borrow_mut(|v| {
            assert!(v.replace(arr).is_none());
        });
    }
    Ok(())
}

pub(super) fn read_proof(proof: File) -> io::Result<String> {
    let meta = proof.metadata()?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.mode() & 0o777 != 0o444
        || meta.len() > 256
        || fs::read_link(format!("/proc/self/fd/{}", proof.as_raw_fd()))?.to_string_lossy()
            != "/memfd:ara-c5-namespace (deleted)"
    {
        return Err(reject("missing sealed namespace reference"));
    }
    // SAFETY: fcntl(F_GET_SEALS) takes a borrowed, valid fd and no third argument.
    let seals = unsafe { nix::libc::fcntl(proof.as_raw_fd(), nix::libc::F_GET_SEALS) };
    if seals
        != nix::libc::F_SEAL_SEAL
            | nix::libc::F_SEAL_GROW
            | nix::libc::F_SEAL_SHRINK
            | nix::libc::F_SEAL_WRITE
    {
        return Err(reject("invalid namespace proof seals"));
    }
    let mut txt = String::new();
    (&proof).read_to_string(&mut txt)?;
    Ok(txt)
}

pub(super) fn cookie(fd: &impl AsRawFd) -> io::Result<u64> {
    let mut value = 0u64;
    let mut size = size_of::<u64>() as nix::libc::socklen_t;
    // SAFETY: fd remains borrowed and both output pointers are valid for their declared sizes.
    let rc = unsafe {
        nix::libc::getsockopt(
            fd.as_raw_fd(),
            nix::libc::SOL_SOCKET,
            nix::libc::SO_NETNS_COOKIE,
            (&mut value as *mut u64).cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if size as usize != size_of::<u64>() || value == 0 {
        return Err(reject("missing kernel namespace cookie"));
    }
    Ok(value)
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) fn bundle(fd: RawFd, count: usize) -> io::Result<(String, Vec<OwnedFd>)> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
    let mut bytes = [0u8; 128];
    // Linux SCM_MAX_FD is 253. Even on a wrong-sized bundle, own and drop all rights.
    let mut control = nix::cmsg_space!([RawFd; 253]);
    let mut iov = [io::IoSliceMut::new(&mut bytes)];
    let msg = recvmsg::<()>(fd, &mut iov, Some(&mut control), MsgFlags::MSG_CMSG_CLOEXEC)?;
    let mut owned = Vec::new();
    let mut unexpected = false;
    for item in msg.cmsgs()? {
        match item {
            ControlMessageOwned::ScmRights(fds) => {
                // SAFETY: recvmsg installs new, independently owned close-on-exec FDs in THIS
                // process; none originates from an environment number or existing Rust object.
                owned.extend(
                    fds.into_iter()
                        .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) }),
                );
            }
            _ => unexpected = true,
        }
    }
    let size = msg.bytes;
    if msg
        .flags
        .intersects(MsgFlags::MSG_CTRUNC | MsgFlags::MSG_TRUNC)
        || unexpected
        || owned.len() != count
    {
        return Err(reject("incomplete helper bundle"));
    }
    let text = std::str::from_utf8(&bytes[..size]).map_err(io::Error::other)?;
    Ok((text.to_owned(), owned))
}

fn receive_host(i: usize, done: Rc<[Cell<bool>; 2]>, outer: u64) -> io::Result<(Host, u64, u64)> {
    let (channel, peer) = UnixStream::pair()?;
    channel.set_read_timeout(Some(Duration::from_secs(4)))?;
    let own = cookie(&channel)?;
    let helper = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../bench/proxy/c5_lab/kernel_host.py");
    let mut child = ChildGuard(
        Command::new("/usr/bin/unshare")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--user",
                "--map-root-user",
                "--net",
                "--",
                "/usr/bin/python3",
                "-I",
            ])
            .arg(helper)
            .arg("--endpoint")
            .arg(i.to_string())
            .arg(outer.to_string())
            .stdin(Stdio::from(OwnedFd::from(peer)))
            .stdout(Stdio::null())
            .spawn()?,
    );
    let (text, owned) = bundle(channel.as_raw_fd(), 5)?;
    let limit = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(exit) = child.0.try_wait()? {
            if !exit.success() {
                return Err(reject("endpoint helper failed"));
            }
            break;
        }
        if Instant::now() >= limit {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let fields = text.split_ascii_whitespace().collect::<Vec<_>>();
    if fields.len() != 4 || fields[2] != "1146" {
        return Err(reject("unexpected helper metadata"));
    }
    let id: u64 = fields[0].parse().map_err(io::Error::other)?;
    let expected: u64 = fields[1].parse().map_err(io::Error::other)?;
    let [tun, socket, table, devns, marker]: [OwnedFd; 5] = owned
        .try_into()
        .map_err(|_| reject("unexpected fd count"))?;
    let info = |fd: &OwnedFd| fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()));
    let path = |fd: &OwnedFd| fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()));
    let iff = format!("a{expected:x}");
    if id == outer
        || expected == own
        || File::from(devns).metadata()?.ino() != id
        || path(&tun)? != std::path::Path::new("/dev/net/tun")
        || !info(&tun)?
            .lines()
            .any(|l| l.strip_prefix("iff:").is_some_and(|n| n.trim() == iff))
        || !path(&table)?.ends_with("net/tcp")
        || cookie(&socket)? != expected
        || cookie(&marker)? != expected
    {
        return Err(reject("endpoint/TUN namespace provenance mismatch"));
    }
    let marker = File::from(marker);
    let marker_inode = marker.metadata()?.ino().to_string();
    let mut table = File::from(table);
    let mut rows = String::new();
    // The socket passed by SCM_RIGHTS is the marker's last owner after the helper exits;
    // keep it alive while checking its exact inode in this proc table.
    table.read_to_string(&mut rows)?;
    if !rows.lines().any(|r| {
        let f: Vec<_> = r.split_whitespace().collect();
        f.get(3) == Some(&"0A") && f.get(9) == Some(&marker_inode.as_str())
    }) {
        return Err(reject(
            "proc table does not contain the same-namespace listener inode",
        ));
    }
    let socket = Socket::from(socket);
    if socket.domain()? != socket2::Domain::IPV4
        || socket.r#type()? != socket2::Type::STREAM
        || socket.protocol()? != Some(socket2::Protocol::TCP)
        || !socket.nonblocking()?
        || socket.is_listener()? != (i == 1)
        || socket.local_addr()?.as_socket() != Some(address(i))
    {
        return Err(reject("wrong native TCP role"));
    }
    eprintln!(
        "kernel_host={i} private_netns={id} cookie={expected} mtu=1146 inner_cc={} local={} sndbuf={} rcvbuf={}",
        fields[3],
        address(i),
        socket.send_buffer_size()?,
        socket.recv_buffer_size()?
    );
    Ok((
        Host {
            tun: tun.into(),
            socket,
            tcp_table: table,
            done,
        },
        id,
        expected,
    ))
}

thread_local! { static PREPARED: RefCell<Option<[std::net::UdpSocket;3]>> = const { RefCell::new(None) }; }
pub(super) fn take_prepared() -> Option<[std::net::UdpSocket; 3]> {
    PREPARED.with_borrow_mut(Option::take)
}
fn install(prepared: bool) -> io::Result<()> {
    check_consumer(prepared)?;
    install_endpoints()
}

pub(super) fn install_endpoints() -> io::Result<()> {
    let outer = fs::metadata("/proc/self/ns/net")?.ino();
    let done = Rc::new([Cell::new(false), Cell::new(false)]);
    let (a, an, ac) = receive_host(0, done.clone(), outer)?;
    let (b, bn, bc) = receive_host(1, done, outer)?;
    if an == bn || ac == bc {
        return Err(reject("endpoint namespaces must be different"));
    }
    HOSTS.with_borrow_mut(|v| {
        assert!(v.iter().all(Option::is_none));
        *v = [Some(a), Some(b)];
    });
    Ok(())
}

fn address(i: usize) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(10, 0, 0, i as u8 + 1), [40001, 443][i]))
}

// This /proc/net/tcp FD was opened in the matching private endpoint namespace.
fn endpoint_state(i: usize, table: &mut File) -> io::Result<Option<String>> {
    table.seek(SeekFrom::Start(0))?;
    let mut rows = String::new();
    table.read_to_string(&mut rows)?;
    let ends = ["0100000A:9C41", "0200000A:01BB"];
    for row in rows.lines().skip(1) {
        let mut fields = row.split_ascii_whitespace().skip(1);
        if fields.next() == Some(ends[i]) && fields.next() == Some(ends[1 - i]) {
            return Ok(fields.next().map(str::to_owned));
        }
    }
    Ok(None)
}

#[derive(Default)]
struct ControlTrace(std::collections::VecDeque<[i64; 6]>);
impl ControlTrace {
    fn record(&mut self, i: usize, from_kernel: bool, bytes: &[u8]) {
        use smoltcp::wire::{Ipv4Packet, TcpPacket};
        let ip = Ipv4Packet::new_unchecked(bytes);
        let tcp = TcpPacket::new_unchecked(ip.payload());
        if self.0.is_empty() && !tcp.fin() && !tcp.rst() {
            return;
        }
        if self.0.len() == 12 {
            self.0.pop_front();
        }
        let flags = i64::from(tcp.syn()) * 2
            + i64::from(tcp.fin())
            + i64::from(tcp.rst()) * 4
            + i64::from(tcp.ack()) * 16;
        self.0.push_back([
            i64::from(from_kernel),
            i64::from(tcp.seq_number().0),
            i64::from(tcp.ack_number().0),
            flags,
            tcp.payload().len() as i64,
            i64::from(tcp.window_len()),
        ]);
        if tcp.rst() {
            eprintln!(
                "kernel_reset endpoint={i} last12=[from_kernel,seq,ack,flags,bytes,window] {:?}",
                self.0
            );
        }
    }
}

fn set_tcp_notsent_lowat(fd: RawFd, bytes: u32) -> io::Result<()> {
    const TCP_NOTSENT_LOWAT: nix::libc::c_int = 25;
    // SAFETY: fd is a live TCP socket borrowed by the caller; bytes is valid for size_of::<u32>().
    let rc = unsafe {
        nix::libc::setsockopt(
            fd,
            nix::libc::IPPROTO_TCP,
            TCP_NOTSENT_LOWAT,
            (&bytes as *const u32).cast(),
            size_of::<u32>() as nix::libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) async fn drive(
    host: Host,
    i: usize,
    split: bool,
    mut ip: Mail<IpPacket>,
    mut app: Mail<Bytes>,
    meter: Option<&bdp::Meter>,
) -> io::Result<()> {
    let Host {
        tun,
        socket,
        mut tcp_table,
        done,
    } = host;
    // SAFETY: this owned File is never reopened or replaced while the registration is live.
    let tun = unsafe { AsyncFd::register(tun) }?;
    let trace = SMOKE.get().then(|| RefCell::new(ControlTrace::default()));
    let tx_open = ip.tx.clone();
    let to_wire = async {
        loop {
            let permit = match ip.tx.reserve().await {
                Ok(permit) => permit,
                Err(_) => return std::future::pending::<io::Result<()>>().await,
            };
            // Read past the permitted MTU so even a truncated oversized packet is rejected.
            let mut buf = [0u8; 2048];
            let n = tun
                .async_io(Interest::READABLE, |f| (&*f).read(&mut buf))
                .await?;
            if n == 0 || n > 1146 {
                return Err(io::Error::other("native TUN MTU/EOF"));
            }
            if let Some(t) = &trace {
                t.borrow_mut().record(i, true, &buf[..n]);
            }
            permit.send(tcp::packet(Bytes::copy_from_slice(&buf[..n])));
            if let Some(m) = meter {
                let mut c = m.counts.get();
                c.ip_tx += 1;
                m.counts.set(c);
            }
        }
    };
    let from_wire = async {
        while let Some(p) = ip.rx.recv().await {
            let p = tcp::bypass(1 - i, p)?;
            if let Some(t) = &trace {
                t.borrow_mut().record(i, false, &p.payload);
            } // validate exactly the expected inbound IPv4/TCP tuple and checksum
            let n = tun
                .async_io(Interest::WRITABLE, |f| (&*f).write(&p.payload))
                .await?;
            if n != p.payload.len() {
                return Err(io::Error::other("short TUN write"));
            }
            if let Some(m) = meter {
                let mut c = m.counts.get();
                c.ip_rx += 1;
                m.counts.set(c);
            }
        }
        std::future::pending::<io::Result<()>>().await
    };
    let application = async {
        let stream = if i == 0 {
            TcpSocket::from_std_stream(socket.into())
                .connect(address(1))
                .await?
        } else {
            let (s, peer) = TcpListener::from_std(socket.into())?.accept().await?;
            assert_eq!(peer, address(0));
            s
        };
        assert_eq!(
            (stream.local_addr()?, stream.peer_addr()?),
            (address(i), address(1 - i))
        );
        // Both actual FD endpoints and the corresponding TCP table must see this live flow.
        if !matches!(
            endpoint_state(i, &mut tcp_table)?.as_deref(),
            Some("01" | "08")
        ) {
            return Err(reject(
                "connected native TCP absent from verified proc table",
            ));
        }
        if i == 1 && COALESCE_FIN.get() {
            socket2::SockRef::from(&stream).set_tcp_cork(true)?;
        }
        let mut last_lowat = if split && meter.is_some() {
            let initial = 16_384u32;
            set_tcp_notsent_lowat(stream.as_raw_fd(), initial)?;
            Some(initial)
        } else {
            None
        };
        let (mut rd, mut wr) = stream.into_split();
        let send = async {
            while let Some(b) = app.rx.recv().await {
                if b.is_empty() {
                    return wr.shutdown().await;
                }
                if let (Some(prev), Some(m)) = (&mut last_lowat, meter) {
                    let next = m.write_limit.get().clamp(16_384, bdp::HOST) as u32;
                    if next != *prev {
                        set_tcp_notsent_lowat(wr.as_ref().as_raw_fd(), next)?;
                        *prev = next;
                    }
                }
                wr.write_all(&b).await?;
            }
            Err(gone("native writer lost without FIN"))
        };
        let read = async {
            let mut buf = [0u8; CHUNK];
            loop {
                let n = rd.read(&mut buf).await?;
                app.tx
                    .send(Bytes::copy_from_slice(&buf[..n]))
                    .await
                    .map_err(gone)?;
                if n == 0 {
                    return Ok::<_, io::Error>(());
                }
            }
        };
        tokio::try_join!(send, read)?;
        drop((rd, wr));
        loop {
            let state = endpoint_state(i, &mut tcp_table)?;
            if state.is_none() || state.as_deref() == Some("06") {
                println!(
                    "kernel_host={i} app_fd_closed=true both_fin=true time_wait={} tcb_released={}",
                    state.is_some(),
                    state.is_none()
                );
                done[i].set(true);
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        while !done[1 - i].get() {
            sleep(Duration::from_millis(10)).await;
        }
        // Let the terminating Split proxy consume the final ACK and complete its own timers.
        if split {
            tx_open.closed().await;
        }
        Ok(())
    };
    tokio::select! {
        result = application => result,
        result = to_wire => result,
        result = from_wire => result,
    }
}

fn run(split: bool, prepared: bool) {
    install(prepared).expect("run with the isolated kernel_host.py launcher");
    bdp::kernel_arm(split, prepared);
}

#[test]
#[ignore = "Linux two-namespace kernel TCP, one Raw BBR diagnostic arm only"]
fn raw() {
    run(false, false);
}

#[test]
#[ignore = "Linux two-namespace kernel TCP, one Split BBR diagnostic arm only"]
fn split() {
    run(true, false);
}

#[test]
#[ignore = "no traffic: validate the two independent unprivileged kernel endpoints"]
fn fixture() {
    install(false).unwrap();
    assert!(take(0).is_some() && take(1).is_some());
    println!("kernel_fixture=PASS data_packets=0");
}

thread_local! { static SMOKE: Cell<bool> = const { Cell::new(false) }; static COALESCE_FIN: Cell<bool> = const { Cell::new(false) }; }
fn smoke(split: bool) {
    SMOKE.set(true);
    install(false).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(25), bdp::kernel_smoke(split))
                .await
                .expect("native same-path smoke timed out")
                .expect("native same-path smoke failed");
        });
}

#[test]
#[ignore = "private Linux TUN/TCP Raw path integrity only, not throughput"]
fn raw_smoke() {
    smoke(false);
}

#[test]
#[ignore = "private Linux TUN/TCP Split path integrity only, not throughput"]
fn split_smoke() {
    smoke(true);
}

#[test]
#[ignore = "diagnostic: Linux reply tail and FIN coalesced; not a throughput arm"]
fn split_tail_fin() {
    COALESCE_FIN.set(true);
    smoke(true);
}

#[test]
#[ignore = "opt-in: private preprovisioned 4 MiB UDP sockets, Raw BBR; not ordinary/native acceptance"]
fn raw_prepared() {
    run(false, true);
}
#[test]
#[ignore = "opt-in: private preprovisioned 4 MiB UDP sockets, Split BBR; not ordinary/native acceptance"]
fn split_prepared() {
    run(true, true);
}
