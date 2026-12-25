//! Private single-row, single-peer predicate. No calls into Windows.
//! Agreement is evidence of stability, never a write capability.
use crate::recovery::RouteOwner;
use ipnet::IpNet;
use std::{net::IpAddr, num::NonZeroU64};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Adapter {
    pub guid: u128,
    pub luid: u64,
    pub index: u32,
}

impl Adapter {
    pub fn valid(self) -> bool {
        self.guid != 0 && self.luid != 0 && self.index != 0
    }

    pub fn distinct(self, other: Self) -> bool {
        self.guid != other.guid && self.luid != other.luid && self.index != other.index
    }
}

/// A live service-issued lease, not fields recovered from a historical route.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub owner: RouteOwner,
    pub lease_epoch: NonZeroU64,
    pub endpoint_epoch: NonZeroU64,
    pub compartment: u32,
    pub device: Adapter,
    pub physical: Adapter,
    pub source: IpAddr,
    pub peer: IpAddr,
}

/// Every row belongs to the sampled compartment. Zero next hop denotes on-link.
/// Preserve scope on *all* raw rows; this predicate cannot project scoped IPs.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Row {
    pub adapter: Adapter,
    pub prefix: IpNet,
    pub prefix_scope: u32,
    pub next_hop: IpAddr,
    pub hop_scope: u32,
    pub site_prefix_len: u8,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    pub metric: u32,
    pub protocol: i32,
    pub origin: i32,
    pub loopback: bool,
    pub autoconfigure: bool,
    pub publish: bool,
    pub immortal: bool,
}

impl Row {
    pub fn key(self) -> (Adapter, IpNet, u32, IpAddr, u32) {
        (
            self.adapter,
            self.prefix,
            self.prefix_scope,
            self.next_hop,
            self.hop_scope,
        )
    }

    pub fn usable(self) -> bool {
        self.prefix_scope == 0
            && self.hop_scope == 0
            && self.prefix.addr().is_ipv4() == self.next_hop.is_ipv4()
            && self.site_prefix_len <= if self.next_hop.is_ipv4() { 32 } else { 128 }
            && self.valid_lifetime > 0
            && self.preferred_lifetime <= self.valid_lifetime
            && !self.loopback
    }
}

/// GetBestInterfaceEx index and GetBestRoute2 row for the same source and target.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Lookup {
    pub target: IpAddr,
    pub source: IpAddr,
    pub best_index: u32,
    pub row: Row,
}

#[derive(Clone)]
pub struct Sample {
    // None on lost lease, incomplete capture or failure of any native identity,
    // physical-media, source-address, compartment or epoch proof.
    pub live: Option<Binding>,
    pub rows: Vec<Row>,
    pub peer: Lookup,
    pub gateway: Option<Lookup>,
}

pub fn safe_unicast(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(ip) => !ip.is_broadcast() && !ip.is_link_local(),
            IpAddr::V6(ip) => {
                // Windows still uses a zone for deprecated fec0::/10 addresses.
                ip.to_ipv4().is_none()
                    && !ip.is_unicast_link_local()
                    && (ip.segments()[0] & 0xffc0) != 0xfec0
            }
        }
}

/// Fail closed on any tie or more specific route. The OS, not this predicate,
/// must select the route. Never synthesize a best route from metric ordering.
pub fn matches_lookup(binding: Binding, rows: &[Row], lookup: Lookup, target: IpAddr) -> bool {
    let route = lookup.row;
    if lookup.source != binding.source
        || lookup.target != target
        || lookup.best_index != binding.physical.index
        || route.adapter != binding.physical
        || !route.usable()
        || !route.prefix.contains(&target)
    {
        return false;
    }
    let mut candidates = rows.iter().filter(|r| {
        r.prefix.contains(&target) && r.prefix.prefix_len() >= route.prefix.prefix_len()
    });
    candidates.next() == Some(&route) && candidates.next().is_none()
}

/// The receipt is the service's original successful create/readback under
/// this uninterrupted binding. None means unknown, not permission to add.
pub fn stable_match(
    receipt: (Binding, Row),
    mut before: Sample,
    mut after: Sample,
) -> Option<IpNet> {
    let (bound, owned) = receipt;
    if before.live != Some(bound)
        || after.live != Some(bound)
        || before.peer != after.peer
        || before.gateway != after.gateway
        || bound.owner.generation.0 == 0
        || bound.compartment != 1 // NET_IF_COMPARTMENT_ID_PRIMARY
        || !bound.device.valid()
        || !bound.physical.valid()
        || !bound.device.distinct(bound.physical)
        || owned.adapter != bound.device
        || !owned.usable()
        || owned.prefix.prefix_len() == 0
        || !owned.next_hop.is_unspecified()
        || bound.peer.is_ipv4() != bound.source.is_ipv4()
        || bound.peer == bound.source
        || !safe_unicast(bound.peer)
        || !safe_unicast(bound.source)
        || owned.prefix.contains(&bound.peer)
        || owned.prefix.contains(&bound.source)
    {
        return None;
    }

    before.rows.sort_unstable();
    after.rows.sort_unstable();
    if before.rows != after.rows {
        return None;
    }
    let rows = &before.rows;
    if rows.windows(2).any(|pair| pair[0].key() == pair[1].key()) {
        return None;
    }
    let mut seen = false;
    for row in rows {
        if row.prefix != row.prefix.trunc()
            || !row.adapter.valid()
            || [bound.device, bound.physical]
                .iter()
                .any(|&id| id != row.adapter && !id.distinct(row.adapter))
        {
            return None;
        }
        if row.prefix == owned.prefix {
            if seen || *row != owned {
                return None;
            }
            seen = true;
        }
    }
    if !seen || !matches_lookup(bound, rows, before.peer, bound.peer) {
        return None;
    }

    let hop = before.peer.row.next_hop;
    if hop.is_unspecified() {
        return before.gateway.is_none().then_some(owned.prefix);
    }
    let via = before.gateway?;
    (safe_unicast(hop)
        && hop != bound.peer
        && hop != bound.source
        && !owned.prefix.contains(&hop)
        && matches_lookup(bound, rows, via, hop)
        && via.row.next_hop.is_unspecified())
    .then_some(owned.prefix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceGeneration;

    fn id(n: u64) -> NonZeroU64 {
        NonZeroU64::new(n).unwrap()
    }

    fn fixture() -> ((Binding, Row), Sample) {
        let device = Adapter {
            guid: 10,
            luid: 11,
            index: 12,
        };
        let physical = Adapter {
            guid: 20,
            luid: 21,
            index: 22,
        };
        let bound = Binding {
            owner: RouteOwner {
                service: id(1),
                interface: id(2),
                generation: DeviceGeneration(3),
            },
            lease_epoch: id(7),
            endpoint_epoch: id(8),
            compartment: 1,
            device,
            physical,
            source: "192.0.2.5".parse().unwrap(),
            peer: "203.0.113.5".parse().unwrap(),
        };
        let owned = Row {
            adapter: device,
            prefix: "100.64.0.0/24".parse().unwrap(),
            prefix_scope: 0,
            next_hop: "0.0.0.0".parse().unwrap(),
            hop_scope: 0,
            site_prefix_len: 0,
            valid_lifetime: u32::MAX,
            preferred_lifetime: u32::MAX,
            metric: 5,
            protocol: 3,
            origin: 0,
            loopback: false,
            autoconfigure: false,
            publish: false,
            immortal: false,
        };
        let local = Row {
            adapter: physical,
            prefix: "192.0.2.0/24".parse().unwrap(),
            ..owned
        };
        let egress = Row {
            prefix: "0.0.0.0/0".parse().unwrap(),
            next_hop: "192.0.2.1".parse().unwrap(),
            ..local
        };
        let peer = Lookup {
            target: bound.peer,
            source: bound.source,
            best_index: physical.index,
            row: egress,
        };
        let gateway = Some(Lookup {
            target: egress.next_hop,
            row: local,
            ..peer
        });
        let sample = Sample {
            live: Some(bound),
            rows: vec![owned, local, egress],
            peer,
            gateway,
        };
        ((bound, owned), sample)
    }

    #[test]
    fn unscoped_binding_rejects_the_entire_ipv6_site_local_range() {
        for address in ["fe80::1", "febf::1", "fec0::1", "ff00::1", "feff:ffff::1"] {
            assert!(!safe_unicast(address.parse().unwrap()), "{address}");
        }
        for address in ["2001:db8::1", "fd00::1", "192.168.2.7"] {
            assert!(safe_unicast(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn missing_lease_stops_the_native_reader_before_sampling() {
        let (receipt, _) = fixture();
        let result = windows_read::observe(&receipt, || None);
        assert!(matches!(result, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn stable_physical_route_sees_full_key_and_ignores_order() {
        let (receipt, before) = fixture();
        let mut after = before.clone();
        after.rows.reverse();
        assert_eq!(stable_match(receipt, before, after), Some(receipt.1.prefix));
    }

    #[test]
    fn stable_on_link_requires_no_gateway() {
        let (mut receipt, mut sample) = fixture();
        receipt.0.peer = "192.0.2.10".parse().unwrap();
        sample.live = Some(receipt.0);
        sample.peer = Lookup {
            target: receipt.0.peer,
            ..sample.gateway.unwrap()
        };
        assert!(stable_match(receipt, sample.clone(), sample.clone()).is_none());
        sample.gateway = None;
        assert_eq!(
            stable_match(receipt, sample.clone(), sample),
            Some(receipt.1.prefix)
        );
    }

    #[test]
    fn duplicate_keys_including_equal_keys_with_changed_metric_are_not_collapsed() {
        for index in 0..3 {
            for delta in [0, 1] {
                let (receipt, mut sample) = fixture();
                let mut extra = sample.rows[index];
                extra.metric += delta;
                sample.rows.push(extra);
                assert!(stable_match(receipt, sample.clone(), sample).is_none());
            }
        }
    }

    #[test]
    fn stale_creation_receipt_never_follows_a_new_binding() {
        let (receipt, valid) = fixture();
        for i in 0..9 {
            let mut changed = valid.clone();
            let live = changed.live.as_mut().unwrap();
            match i {
                0 => live.device.guid += 1,
                1 => live.compartment += 1,
                2 => live.device.index += 1,
                3 => live.device.luid += 1,
                4 => live.owner.generation.0 += 1,
                5 => live.lease_epoch = id(99),
                6 => live.endpoint_epoch = id(99),
                7 => live.physical.guid += 1,
                _ => changed.live = None,
            }
            assert!(stable_match(receipt, valid.clone(), changed.clone()).is_none());
            assert!(stable_match(receipt, changed.clone(), changed).is_none());
        }
    }

    #[test]
    fn gateway_change_is_rejected_even_with_consistent_new_lookup_and_table() {
        let (receipt, before) = fixture();
        let mut after = before.clone();
        let new_hop = "192.0.2.2".parse().unwrap();
        after.rows[2].next_hop = new_hop;
        after.peer.row.next_hop = new_hop;
        after.gateway.as_mut().unwrap().target = new_hop;
        assert!(stable_match(receipt, after.clone(), after.clone()).is_some());
        assert!(stable_match(receipt, before, after).is_none());
    }

    #[test]
    fn matching_prefix_cannot_hide_other_owners_or_row_changes() {
        for i in 0..9 {
            let (receipt, mut sample) = fixture();
            let owned = &mut sample.rows[0];
            match i {
                0 => owned.metric += 1,
                1 => owned.protocol += 1,
                2 => owned.origin += 1,
                3 => owned.publish = true,
                4 => owned.adapter.guid += 1,
                5 => owned.adapter.index += 1,
                6 => owned.next_hop = "100.64.0.3".parse().unwrap(),
                7 => sample.rows.push(Row {
                    adapter: receipt.0.physical,
                    ..receipt.1
                }),
                _ => {
                    sample.rows.remove(0);
                }
            }
            assert!(stable_match(receipt, sample.clone(), sample).is_none());
        }
    }

    #[test]
    fn forced_or_unproven_or_recursive_egress_does_not_match() {
        for i in 0..8 {
            let (receipt, mut sample) = fixture();
            match i {
                0 => sample.peer.best_index = receipt.0.device.index,
                1 => sample.gateway.as_mut().unwrap().best_index += 1,
                2 => sample.peer.source = "192.0.2.6".parse().unwrap(),
                3 => sample.gateway = None,
                4 => sample.rows.push(Row {
                    prefix: "203.0.113.5/32".parse().unwrap(),
                    ..receipt.1
                }),
                5 => sample.rows.push(Row {
                    prefix: "192.0.2.1/32".parse().unwrap(),
                    ..receipt.1
                }),
                6 => {
                    sample.rows[1].next_hop = "192.0.2.8".parse().unwrap();
                    sample.gateway.as_mut().unwrap().row = sample.rows[1];
                }
                _ => {
                    sample.rows[2].hop_scope = 1;
                    sample.peer.row = sample.rows[2];
                }
            }
            assert!(stable_match(receipt, sample.clone(), sample).is_none());
        }
    }
}

mod windows_read;
pub use windows_read::observe;
