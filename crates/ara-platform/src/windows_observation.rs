//! Read-only sampling of an already opened Windows device. The driver
//! getters use a cached interface index. These diagnostics cannot establish
//! adapter ownership, carrier availability, or physical egress.

use crate::{DeviceGeneration, OsTunDevice, recovery::RecoveryEvent};
use std::{io, net::IpAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsLinkObservation {
    AddressMtu {
        /// The source object's generation, not an OS identity attestation.
        generation: DeviceGeneration,
        /// Addresses only; tun-rs does not return prefix lengths here.
        addresses: Vec<IpAddr>,
        ipv4_mtu: Option<u16>,
        ipv6_mtu: Option<u16>,
    },
    Interrupted(DeviceGeneration),
}

impl WindowsLinkObservation {
    /// Only the owning object's actual interrupt can prove generation loss here.
    pub fn loss_event(&self) -> Option<RecoveryEvent> {
        match self {
            Self::Interrupted(generation) => Some(RecoveryEvent::DeviceLost(*generation)),
            Self::AddressMtu { .. } => None,
        }
    }
}

impl OsTunDevice {
    /// Read addresses and MTUs of configured address families. Call from a
    /// platform worker; separate native reads are not atomic. Do not use them
    /// to attest RouteSnapshot::live_owner or construct a PhysicalExit.
    pub fn observe_windows_link(&self) -> io::Result<WindowsLinkObservation> {
        observe(
            self.generation,
            || self.interrupt.is_trigger(),
            || self.inner.addresses(),
            || self.inner.mtu(),
            || self.inner.mtu_v6(),
        )
    }
}

fn observe(
    generation: DeviceGeneration,
    interrupted: impl Fn() -> bool,
    addresses: impl FnOnce() -> io::Result<Vec<IpAddr>>,
    ipv4_mtu: impl FnOnce() -> io::Result<u16>,
    ipv6_mtu: impl FnOnce() -> io::Result<u16>,
) -> io::Result<WindowsLinkObservation> {
    if interrupted() {
        return Ok(WindowsLinkObservation::Interrupted(generation));
    }
    let sample = (|| {
        let mut addresses = addresses()?;
        addresses.sort_unstable();
        addresses.dedup();
        let ipv4_mtu = addresses
            .iter()
            .any(IpAddr::is_ipv4)
            .then(ipv4_mtu)
            .transpose()?;
        let ipv6_mtu = addresses
            .iter()
            .any(IpAddr::is_ipv6)
            .then(ipv6_mtu)
            .transpose()?;
        Ok(WindowsLinkObservation::AddressMtu {
            generation,
            addresses,
            ipv4_mtu,
            ipv6_mtu,
        })
    })();
    if interrupted() {
        return Ok(WindowsLinkObservation::Interrupted(generation));
    }
    sample
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, io::ErrorKind};

    #[test]
    fn windows_sample_only_queries_observed_families_and_is_not_loss_proof() {
        let address = "2001:db8::1".parse::<IpAddr>().unwrap();
        let sample = observe(
            DeviceGeneration(7),
            || false,
            || Ok(vec![address, address]),
            || panic!("IPv4 absent"),
            || Ok(1450),
        )
        .unwrap();
        assert_eq!(
            sample,
            WindowsLinkObservation::AddressMtu {
                generation: DeviceGeneration(7),
                addresses: vec![address],
                ipv4_mtu: None,
                ipv6_mtu: Some(1450)
            }
        );
        assert_eq!(sample.loss_event(), None);
    }

    #[test]
    fn windows_interruption_maps_to_exact_generation_before_or_during_sampling() {
        for already_interrupted in [false, true] {
            let interrupted = Cell::new(already_interrupted);
            let event = observe(
                DeviceGeneration(11),
                || interrupted.get(),
                || {
                    assert!(!already_interrupted, "a stopped device cannot be queried");
                    interrupted.set(true);
                    Err(ErrorKind::NotFound.into())
                },
                || panic!("no address sample"),
                || panic!("no address sample"),
            )
            .unwrap();
            assert_eq!(
                event.loss_event(),
                Some(RecoveryEvent::DeviceLost(DeviceGeneration(11)))
            );
        }
    }

    #[test]
    fn windows_unclassified_getter_error_is_not_device_loss() {
        let error = observe(
            DeviceGeneration(9),
            || false,
            || Err(ErrorKind::Interrupted.into()),
            || panic!("no address sample"),
            || panic!("no address sample"),
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Interrupted);
    }
}

#[cfg(test)]
mod route_evidence;
