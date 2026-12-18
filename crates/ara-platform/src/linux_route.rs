//! Add-only recovery of one fixed route on an ephemeral TUN in the isolated lab.
use crate::{OsTunDevice, batch_bench};
use ipnet::Ipv4Net;
use serde_json::Value;
use std::{
    fs,
    io::{self, ErrorKind},
    net::Ipv4Addr,
    process::Command,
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
        batch_bench::require_linux_lab()?;
        if fs::read_link("/proc/thread-self/ns/net").ok().as_ref()
            != self.isolated_route_netns.as_ref()
            || self.isolated_route_netns.is_none()
        {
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
}
