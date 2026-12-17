//! Read-only IP Helper diagnostics. A stable table alone does not establish ownership.
use super::{Adapter, Binding, Row, safe_unicast};
use ipnet::IpNet;
use std::{
    collections::BTreeMap,
    io::{self, ErrorKind},
    mem::offset_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::{self, NonNull},
};
use windows::{
    Win32::{
        Foundation::WIN32_ERROR,
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceGuidToLuid, FreeMibTable, GetCurrentThreadCompartmentId,
                GetIfEntry2, GetIpForwardTable2, GetUnicastIpAddressEntry, IF_TYPE_ETHERNET_CSMACD,
                IF_TYPE_IEEE80211, MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
                MIB_UNICASTIPADDRESS_ROW,
            },
            Ndis::{
                IfOperStatusUp, MediaConnectStateConnected, NET_IF_ADMIN_STATUS_UP,
                NET_IF_COMPARTMENT_ID_PRIMARY, NET_LUID_LH, TUNNEL_TYPE_NONE,
            },
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0,
            IpDadStatePreferred, SCOPE_ID, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
            ScopeLevelGlobal,
        },
    },
    core::GUID,
};

const MAX_ROWS: usize = 16_384;
const MAX_INTERFACES: usize = 256;
const GLOBAL_SCOPE_WITHOUT_ZONE: u32 = (ScopeLevelGlobal.0 as u32) << 28;

#[derive(PartialEq, Eq)]
struct SourceStamp {
    created_at: i64,
    mib_scope: u32,
}

fn status(code: WIN32_ERROR) -> io::Result<()> {
    if code.0 == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.0 as i32))
    }
}

fn unknown() -> io::Error {
    io::Error::new(
        ErrorKind::WouldBlock,
        "unstable or unproven Windows route observations",
    )
}

/// Trusted caller retains the original receipt and observes an uninterrupted
/// service lease, including the exact source, peer and compartment of its flow.
/// No adoption by name/index, no ownership inference from a route table.
pub(super) fn observe(
    receipt: &(Binding, Row),
    live_lease: impl Fn() -> Option<Binding>,
) -> io::Result<Vec<Row>> {
    let binding = receipt.0;
    if binding.owner.generation.0 == 0
        || !binding.device.valid()
        || !binding.physical.valid()
        || !binding.device.distinct(binding.physical)
        || receipt.1.adapter != binding.device
        || !safe_unicast(binding.source)
        || !safe_unicast(binding.peer)
        || binding.source.is_ipv4() != binding.peer.is_ipv4()
        || binding.source == binding.peer
        || binding.compartment != NET_IF_COMPARTMENT_ID_PRIMARY
        || live_lease() != Some(binding)
    {
        return Err(unknown());
    }
    let first = gather(binding, &live_lease)?;
    let second = gather(binding, &live_lease)?;
    if first != second {
        return Err(unknown());
    }
    Ok(second.1)
}

fn gather(
    binding: Binding,
    live_lease: &impl Fn() -> Option<Binding>,
) -> io::Result<(SourceStamp, Vec<Row>)> {
    let first = verify_binding(binding, live_lease)?;
    let table = Table::read()?;
    let mut rows = Vec::new();
    let mut adapters = BTreeMap::new();
    table.decode(&mut rows, &mut adapters)?;
    for adapter in adapters.into_values() {
        if (adapter != binding.device && !adapter.distinct(binding.device))
            || (adapter != binding.physical && !adapter.distinct(binding.physical))
        {
            return Err(unknown());
        }
    }
    if verify_binding(binding, live_lease)? != first {
        return Err(unknown());
    }
    // Sort every returned route without filtering, dedup, or claiming identity from Age.
    rows.sort_unstable();
    Ok((first, rows))
}

fn verify_binding(
    binding: Binding,
    live_lease: &impl Fn() -> Option<Binding>,
) -> io::Result<SourceStamp> {
    let current = || {
        // SAFETY: read-only query on this synchronous worker's current thread.
        live_lease() == Some(binding)
            && unsafe { GetCurrentThreadCompartmentId() }.0 == binding.compartment
    };
    if !current() {
        return Err(unknown());
    }
    verify_guid(binding.device, false)?;
    verify_guid(binding.physical, true)?;
    let stamp = source_stamp(binding)?;
    current().then_some(stamp).ok_or_else(unknown)
}

fn verify_guid(expected: Adapter, physical: bool) -> io::Result<()> {
    let mut resolved = NET_LUID_LH::default();
    let guid = GUID::from_u128(expected.guid);
    // SAFETY: the SDK reads/writes initialized stack objects for this call.
    status(unsafe { ConvertInterfaceGuidToLuid(&guid, &mut resolved) })?;
    // SAFETY: IP Helper returned a NET_LUID. Use its SDK scalar representation.
    if unsafe { resolved.Value } != expected.luid {
        return Err(unknown());
    }
    let (actual, info) = interface(expected.luid, expected.index)?;
    // HardwareInterface (bit 0), ConnectorPresent (bit 2), neither filter nor endpoint.
    let flags = info.InterfaceAndOperStatusFlags._bitfield;
    if actual != expected
        || info.OperStatus != IfOperStatusUp
        || info.AdminStatus != NET_IF_ADMIN_STATUS_UP
        || (physical
            && (flags & 0b1000_0111 != 0b0000_0101
                || info.MediaConnectState != MediaConnectStateConnected
                || info.TunnelType != TUNNEL_TYPE_NONE
                || !matches!(info.Type, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)))
    {
        return Err(unknown());
    }
    Ok(())
}

fn interface(luid: u64, index: u32) -> io::Result<(Adapter, MIB_IF_ROW2)> {
    if luid == 0 || index == 0 {
        return Err(unknown());
    }
    let mut info = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    };
    // SAFETY: SDK initializes the stack row on success.
    status(unsafe { GetIfEntry2(&mut info) })?;
    // SAFETY: use the documented scalar representation of returned NET_LUID.
    let actual_luid = unsafe { info.InterfaceLuid.Value };
    let adapter = Adapter {
        guid: info.InterfaceGuid.to_u128(),
        luid: actual_luid,
        index: info.InterfaceIndex,
    };
    if !adapter.valid() || index != adapter.index || luid != adapter.luid {
        return Err(unknown());
    }
    Ok((adapter, info))
}

fn source_stamp(binding: Binding) -> io::Result<SourceStamp> {
    let mut row = MIB_UNICASTIPADDRESS_ROW {
        Address: encode_address(binding.source),
        InterfaceLuid: NET_LUID_LH {
            Value: binding.physical.luid,
        },
        ..Default::default()
    };
    // SAFETY: initialized source + LUID key in a correctly sized output buffer.
    status(unsafe { GetUnicastIpAddressEntry(&raw mut row) })?;
    // SAFETY: only read initialized SDK fields. Read BOOLEAN as a byte, not a Rust bool.
    let (luid, skip) = unsafe {
        (
            row.InterfaceLuid.Value,
            (&raw const row.SkipAsSource).cast::<u8>().read(),
        )
    };
    if luid != binding.physical.luid
        || row.InterfaceIndex != binding.physical.index
        || row.DadState != IpDadStatePreferred
        || row.ValidLifetime == 0
        || row.PreferredLifetime == 0
        || skip != 0
    {
        return Err(unknown());
    }
    Ok(SourceStamp {
        created_at: row.CreationTimeStamp,
        mib_scope: check_source_scope(binding.source, row.Address, row.ScopeId)?,
    })
}

fn check_source_scope(
    expected: IpAddr,
    address: SOCKADDR_INET,
    scope: SCOPE_ID,
) -> io::Result<u32> {
    // SAFETY: SCOPE_ID.Value is the SDK's scalar view (28-bit zone, 4-bit level).
    let value = unsafe { scope.Anonymous.Value };
    // The SDK can clear the scope of a global address (mstcpip.h). Zero
    // does not prove global: first verify the independently classified IP.
    if !safe_unicast(expected)
        || decode_address(address)? != (expected, 0)
        || !matches!(value, 0 | GLOBAL_SCOPE_WITHOUT_ZONE)
    {
        return Err(unknown());
    }
    Ok(value)
}

fn encode_address(address: IpAddr) -> SOCKADDR_INET {
    let mut encoded = SOCKADDR_INET::default();
    match address {
        IpAddr::V4(address) => {
            encoded.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(address.octets()),
                    },
                },
                ..Default::default()
            }
        }
        IpAddr::V6(address) => {
            encoded.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: address.octets(),
                    },
                },
                ..Default::default()
            }
        }
    }
    encoded
}

fn decode_address(address: SOCKADDR_INET) -> io::Result<(IpAddr, u32)> {
    // SAFETY: the common family tag at offset zero selects the SDK union member.
    unsafe {
        match address.si_family {
            AF_INET if address.Ipv4.sin_port == 0 => Ok((
                Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into(),
                0,
            )),
            AF_INET6 if address.Ipv6.sin6_port == 0 && address.Ipv6.sin6_flowinfo == 0 => Ok((
                Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte).into(),
                address.Ipv6.Anonymous.sin6_scope_id,
            )),
            _ => Err(unknown()),
        }
    }
}

/// Own exactly the successful GetIpForwardTable2 allocation.
struct Table(NonNull<MIB_IPFORWARD_TABLE2>);

impl Drop for Table {
    fn drop(&mut self) {
        // SAFETY: exactly one drop of the pointer returned by the SDK allocator.
        unsafe { FreeMibTable(self.0.as_ptr().cast()) }
    }
}

impl Table {
    fn read() -> io::Result<Self> {
        let mut table = ptr::null_mut();
        // SAFETY: the output is an initialized stack pointer; SDK allocates on success.
        status(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) })?;
        NonNull::new(table).map(Self).ok_or_else(unknown)
    }

    fn decode(&self, rows: &mut Vec<Row>, adapters: &mut BTreeMap<u64, Adapter>) -> io::Result<()> {
        let base = self.0.as_ptr();
        if !base.is_aligned() {
            return Err(unknown());
        }
        // SAFETY: successful SDK allocation contains the header. Table is a
        // trailing array; offset_of! accounts for header padding.
        let count = unsafe { (&raw const (*base).NumEntries).read() } as usize;
        if count > MAX_ROWS {
            return Err(unknown());
        }
        rows.try_reserve_exact(count).map_err(io::Error::other)?;
        // SAFETY: SDK reports the initialized row count in this one allocation.
        // Derive from the allocation base, not from Rust's [Row; 1] placeholder.
        let start = unsafe {
            base.cast::<u8>()
                .add(offset_of!(MIB_IPFORWARD_TABLE2, Table))
                .cast::<MIB_IPFORWARD_ROW2>()
        };
        if !start.is_aligned() {
            return Err(unknown());
        }
        for i in 0..count {
            // SAFETY: i < the SDK count, and all fields read below are initialized.
            // SDK BOOLEANs are bytes; do not create a Rust reference to the row.
            let row = unsafe {
                let p = start.add(i);
                let luid = (*p).InterfaceLuid.Value;
                let index = (*p).InterfaceIndex;
                let adapter = if let Some(&known) = adapters.get(&luid) {
                    if known.index != index {
                        return Err(unknown());
                    }
                    known
                } else {
                    if adapters.len() >= MAX_INTERFACES {
                        return Err(unknown());
                    }
                    let (current, _) = interface(luid, index)?;
                    adapters.insert(luid, current);
                    current
                };
                let (prefix, prefix_scope) = decode_address((*p).DestinationPrefix.Prefix)?;
                let prefix = IpNet::new(prefix, (*p).DestinationPrefix.PrefixLength)
                    .map_err(|_| unknown())?;
                let (next_hop, hop_scope) = decode_address((*p).NextHop)?;
                if prefix != prefix.trunc() || prefix.addr().is_ipv4() != next_hop.is_ipv4() {
                    return Err(unknown());
                }
                Row {
                    adapter,
                    prefix,
                    prefix_scope,
                    next_hop,
                    hop_scope,
                    site_prefix_len: (*p).SitePrefixLength,
                    valid_lifetime: (*p).ValidLifetime,
                    preferred_lifetime: (*p).PreferredLifetime,
                    metric: (*p).Metric,
                    protocol: (*p).Protocol.0,
                    origin: (*p).Origin.0,
                    loopback: (&raw const (*p).Loopback).cast::<u8>().read() != 0,
                    autoconfigure: (&raw const (*p).AutoconfigureAddress).cast::<u8>().read() != 0,
                    publish: (&raw const (*p).Publish).cast::<u8>().read() != 0,
                    immortal: (&raw const (*p).Immortal).cast::<u8>().read() != 0,
                }
            };
            rows.push(row);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Networking::WinSock::{SCOPE_ID_0, ScopeLevelLink, ScopeLevelSite};

    fn mib_scope(raw: u32) -> SCOPE_ID {
        SCOPE_ID {
            Anonymous: SCOPE_ID_0 { Value: raw },
        }
    }

    #[test]
    #[ignore = "opt in to local read-only IP Helper route and interface metadata queries"]
    fn native_table_read_decode_twice() {
        fn sample(n: usize) -> Vec<Row> {
            let table = Table::read().unwrap_or_else(|e| panic!("read {n}: {:?}", e.kind()));
            let mut rows = Vec::new();
            let mut adapters = BTreeMap::new();
            table
                .decode(&mut rows, &mut adapters)
                .unwrap_or_else(|e| panic!("decode {n}: {:?}", e.kind()));
            // SAFETY: decode checked alignment; the SDK allocation is still live.
            let raw = unsafe { (&raw const (*table.0.as_ptr()).NumEntries).read() } as usize;
            assert!((1..=MAX_ROWS).contains(&raw));
            assert_eq!(rows.len(), raw);
            assert!(!adapters.is_empty());

            let mut stable = rows.clone();
            stable.sort();
            rows.sort_unstable();
            assert!(rows == stable, "sample {n}: sorted multiset changed");
            let dups = rows.windows(2).filter(|w| w[0] == w[1]).count();
            let v4 = rows.iter().filter(|r| r.prefix.addr().is_ipv4()).count();
            println!(
                "sample={n} raw={raw} decoded={} v4={v4} v6={} adapters={} duplicates={dups}",
                rows.len(),
                raw - v4,
                adapters.len()
            );
            rows
        }

        let first = sample(1);
        let second = sample(2);
        assert!(first == second, "native route observations changed");
    }

    #[test]
    fn sockaddr_ip_bytes_stay_in_network_order() {
        let v4: IpAddr = "203.0.113.47".parse().unwrap();
        let v6: IpAddr = "2001:db8:1234:5678:9abc:def0:1357:2468".parse().unwrap();
        let v4_bytes = [203, 0, 113, 47];
        let v6_bytes = [
            0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x13, 0x57,
            0x24, 0x68,
        ];
        // SAFETY: encode_address selects the corresponding family/member.
        unsafe {
            assert_eq!(
                encode_address(v4).Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                v4_bytes
            );
            assert_eq!(encode_address(v6).Ipv6.sin6_addr.u.Byte, v6_bytes);
        }
        let raw_v4 = SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4_bytes),
                    },
                },
                ..Default::default()
            },
        };
        let raw_v6 = SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6_bytes },
                },
                ..Default::default()
            },
        };
        assert_eq!(decode_address(raw_v4).unwrap(), (v4, 0));
        assert_eq!(decode_address(raw_v6).unwrap(), (v6, 0));
    }

    #[test]
    fn global_source_checks_both_scope_fields_but_raw_decode_preserves_scope() {
        for address in ["192.168.2.7", "2001:db8::1", "fd00::1"] {
            let ip = address.parse().unwrap();
            let native = encode_address(ip);
            for scope in [0, GLOBAL_SCOPE_WITHOUT_ZONE] {
                assert_eq!(
                    check_source_scope(ip, native, mib_scope(scope)).unwrap(),
                    scope
                );
            }
            for scope in [
                7,
                (ScopeLevelLink.0 as u32) << 28,
                (ScopeLevelSite.0 as u32) << 28,
                GLOBAL_SCOPE_WITHOUT_ZONE | 7,
                15 << 28,
            ] {
                assert!(check_source_scope(ip, native, mib_scope(scope)).is_err());
            }
        }
        for address in ["2001:db8::1", "fe80::1", "fec0::1", "feff:ffff::1"] {
            let ip = address.parse().unwrap();
            let mut native = encode_address(ip);
            let raw_scope = ((ScopeLevelSite.0 as u32) << 28) | 17;
            native.Ipv6.Anonymous.sin6_scope_id = raw_scope;
            assert_eq!(decode_address(native).unwrap(), (ip, raw_scope));
            assert!(check_source_scope(ip, native, mib_scope(0)).is_err());
        }
        for address in ["fe80::1", "fec0::1"] {
            let ip = address.parse().unwrap();
            for scope in [0, GLOBAL_SCOPE_WITHOUT_ZONE] {
                assert!(check_source_scope(ip, encode_address(ip), mib_scope(scope)).is_err());
            }
        }
        assert!(
            check_source_scope(
                "192.0.2.1".parse().unwrap(),
                encode_address("192.0.2.2".parse().unwrap()),
                mib_scope(0),
            )
            .is_err()
        );
    }

    #[test]
    fn invalid_family_port_or_flow_does_not_decode_as_a_route_address() {
        assert!(
            decode_address(SOCKADDR_INET {
                si_family: AF_UNSPEC
            })
            .is_err()
        );
        let mut v4 = encode_address("192.0.2.1".parse().unwrap());
        let mut v6 = encode_address("2001:db8::1".parse().unwrap());
        v4.Ipv4.sin_port = 443u16.to_be();
        v6.Ipv6.sin6_port = 443u16.to_be();
        assert!(decode_address(v4).is_err());
        assert!(decode_address(v6).is_err());
        let mut flow_only = encode_address("2001:db8::1".parse().unwrap());
        flow_only.Ipv6.sin6_flowinfo = 1u32.to_be();
        assert!(decode_address(flow_only).is_err());
    }
}
