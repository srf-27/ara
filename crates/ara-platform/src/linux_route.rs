//! Add-only recovery of one fixed route on an ephemeral TUN in the isolated lab.
use crate::{OsTunDevice, batch_bench};
use ipnet::Ipv4Net;
use serde_json::Value;
use std::{
    fs,
    io::{self, ErrorKind},
    net::Ipv4Addr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::Command,
    time::{Duration, Instant},
};

pub const LAB_ADDRESS: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 1), 24);
pub const LAB_ROUTE: &str = "198.19.0.0/24";
const PROTOCOL: &str = "99";
const METRIC: &str = "4242";

fn ip(args: &[&str]) -> io::Result<Vec<u8>> {
    let out = Command::new("/usr/sbin/ip")
        .env_clear()
        .env("LC_ALL", "C")
        .args(args)
        .output()?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ))
    }
}

fn present(device: &str) -> io::Result<bool> {
    let output = ip(&[
        "-4", "-j", "-N", "route", "show", "table", "main", "exact", LAB_ROUTE,
    ])?;
    let rows: Vec<Value> = serde_json::from_slice(&output).map_err(io::Error::other)?;
    match rows.as_slice() {
        [] => Ok(false),
        [row]
            if row["dst"] == LAB_ROUTE
                && row["dev"] == device
                && (row["protocol"] == PROTOCOL || row["protocol"] == 99)
                && (row["scope"] == "link" || row["scope"] == "253" || row["scope"] == 253)
                && row["metric"] == 4242
                && row["flags"].as_array().is_some_and(Vec::is_empty)
                && row.as_object().is_some_and(|o| {
                    o.keys().all(|k| {
                        matches!(
                            k.as_str(),
                            "dst" | "dev" | "protocol" | "scope" | "metric" | "flags"
                        )
                    })
                }) =>
        {
            Ok(true)
        }
        _ => Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "conflicting route in the lab prefix",
        )),
    }
}

impl OsTunDevice {
    /// Start a new generation's route ownership without adopting a pre-existing row.
    pub fn install_isolated_lab_route(&self) -> io::Result<()> {
        if !self.ensure_isolated_lab_route()? {
            return Err(ErrorKind::AlreadyExists.into());
        }
        Ok(())
    }

    /// Confirm or reinsert the fixed lab route for this live device; never replace or delete
    /// a row. This is not a general RouteTable writer: Linux route dumps are not a CAS.
    pub fn ensure_isolated_lab_route(&self) -> io::Result<bool> {
        let name = self.lab_route_device_name()?;
        if present(&name)? {
            return Ok(false);
        }
        // Kernel add is exclusive for the exact key. A competing other-metric row is
        // detected on readback; this path never overwrites or removes it.
        ip(&[
            "-4", "route", "add", LAB_ROUTE, "dev", &name, "proto", PROTOCOL, "scope", "link",
            "metric", METRIC, "table", "main",
        ])?;
        if !present(&name)? {
            return Err(io::Error::other("lab route missing after add"));
        }
        Ok(true)
    }

    /// Subscribe in the device's own private namespace before installing the route.
    pub fn observe_isolated_lab_route(&self) -> io::Result<LabRouteMonitor<'_>> {
        self.lab_route_device_name()?;
        Ok(LabRouteMonitor {
            device: self,
            notifications: route_notifications()?,
            next_audit: Instant::now(),
        })
    }

    fn lab_route_device_name(&self) -> io::Result<String> {
        batch_bench::require_linux_lab()?;
        let current = fs::read_link("/proc/thread-self/ns/net")?;
        if self.isolated_route_netns.as_ref() != Some(&current) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        if self.interrupt.is_trigger() {
            return Err(ErrorKind::Interrupted.into());
        }
        // The name comes from TUNGETIFF on the open descriptor, not a caller-supplied name.
        let name = match self.inner.name() {
            Ok(name) => name,
            Err(err) if err.raw_os_error() == Some(libc::EBADFD) => {
                self.interrupt.trigger()?;
                return Err(ErrorKind::UnexpectedEof.into());
            }
            Err(err) => return Err(err),
        };
        let links = fs::read_to_string("/proc/thread-self/net/dev")?;
        let names: Vec<_> = links
            .lines()
            .filter_map(|line| line.split_once(':'))
            .map(|(n, _)| n.trim())
            .collect();
        if names.len() != 2 || !names.contains(&"lo") || !names.contains(&name.as_str()) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(name)
    }
}

fn route_notifications() -> io::Result<OwnedFd> {
    // SAFETY: socket returns a fresh kernel descriptor; we take ownership only on success.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a newly opened descriptor and not owned elsewhere.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: zero initializes all sockaddr_nl fields and its reserved padding.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_groups = (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_ROUTE) as u32;
    // SAFETY: addr is a live, initialized sockaddr_nl and its actual length is supplied.
    let bound = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bound != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

pub enum LabRouteWake {
    Tun,
    Audit,
}

/// A receive-only watcher, tied to one live device. Messages never prove route ownership.
pub struct LabRouteMonitor<'a> {
    device: &'a OsTunDevice,
    notifications: OwnedFd,
    next_audit: Instant,
}

impl LabRouteMonitor<'_> {
    /// Wait on network changes or TUN I/O on the CLI's single owner thread.
    pub fn wait(&mut self, deadline: Instant) -> io::Result<LabRouteWake> {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(ErrorKind::TimedOut.into());
            }
            if self.device.interrupt.is_trigger() {
                return Err(ErrorKind::Interrupted.into());
            }
            let active = now >= self.next_audit;
            let mut fds = [
                libc::pollfd {
                    fd: self.device.inner.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: if active {
                        self.notifications.as_raw_fd()
                    } else {
                        -1
                    },
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let until = if active {
                deadline
            } else {
                deadline.min(self.next_audit)
            };
            let millis = (until - now)
                .as_nanos()
                .div_ceil(1_000_000)
                .min(i32::MAX as u128) as i32;
            // SAFETY: fds remains writable storage for exactly two poll descriptors.
            let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
            if result < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Ok(LabRouteWake::Tun);
            }
            if fds[1].revents & (libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Err(ErrorKind::BrokenPipe.into());
            }
            if fds[1].revents & (libc::POLLIN | libc::POLLERR) != 0 {
                let wake = drain_hints(|| self.receive_hint())?;
                self.next_audit = Instant::now() + Duration::from_millis(50);
                return Ok(wake);
            }
            if fds[0].revents & libc::POLLIN != 0 {
                return Ok(LabRouteWake::Tun);
            }
        }
    }

    fn receive_hint(&self) -> io::Result<()> {
        let mut byte = 0u8;
        // SAFETY: one byte of writable storage is supplied. MSG_TRUNC discards the message.
        let read = unsafe {
            libc::recv(
                self.notifications.as_raw_fd(),
                (&mut byte as *mut u8).cast(),
                1,
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            )
        };
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn drain_hints(mut receive: impl FnMut() -> io::Result<()>) -> io::Result<LabRouteWake> {
    // Overflow itself is a dirty hint. Audit from the kernel, not from an incomplete stream.
    for _ in 0..64 {
        if let Err(err) = receive() {
            if err.raw_os_error() == Some(libc::ENOBUFS) || err.kind() == ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == ErrorKind::WouldBlock {
                break;
            }
            return Err(err);
        }
    }
    Ok(LabRouteWake::Audit)
}

#[cfg(test)]
mod notification_tests {
    use super::*;

    #[test]
    fn lost_and_continuous_hints_request_a_bounded_live_audit() {
        let mut reads = 0;
        let overflow = drain_hints(|| {
            reads += 1;
            if reads == 1 {
                Err(io::Error::from_raw_os_error(libc::ENOBUFS))
            } else {
                Err(ErrorKind::WouldBlock.into())
            }
        })
        .unwrap();
        assert!(matches!(overflow, LabRouteWake::Audit));
        assert_eq!(reads, 2);

        reads = 0;
        let busy = drain_hints(|| {
            reads += 1;
            Ok(())
        })
        .unwrap();
        assert!(matches!(busy, LabRouteWake::Audit));
        assert_eq!(reads, 64);
    }
}
