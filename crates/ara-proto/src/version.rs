//! Component identities, strict SemVer 2.0.0 parsing/ordering, and protocol compatibility ranges.

use std::{cmp::Ordering, fmt};

pub const CONTROL_API_RANGE: ProtocolRange = ProtocolRange::new(1, 1);
pub const CLIENT_IPC_RANGE: ProtocolRange = ProtocolRange::new(1, 2);
pub const DESKTOP_IPC_RANGE: ProtocolRange = ProtocolRange::new(2, 2);
pub const PEER_PROTOCOL_RANGE: ProtocolRange = ProtocolRange::new(2, 2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Component {
    Control,
    Client,
    Desktop,
}

impl Component {
    pub const ALL: [Self; 3] = [Self::Control, Self::Client, Self::Desktop];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Client => "client",
            Self::Desktop => "desktop",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "control" => Some(Self::Control),
            "client" => Some(Self::Client),
            "desktop" => Some(Self::Desktop),
            _ => None,
        }
    }

    pub const fn binary_name(self) -> &'static str {
        match self {
            Self::Control => "ara-control",
            Self::Client => "ara-client",
            Self::Desktop => "ara-desktop",
        }
    }

    pub const fn tag_prefix(self) -> &'static str {
        match self {
            Self::Control => "control/v",
            Self::Client => "client/v",
            Self::Desktop => "desktop/v",
        }
    }

    pub const fn channel_tag(self) -> &'static str {
        match self {
            Self::Control => "latest-control",
            Self::Client => "latest-client",
            Self::Desktop => "latest-desktop",
        }
    }
}

impl fmt::Display for Component {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionError {
    Empty,
    InvalidFormat(String),
}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("version string is empty"),
            Self::InvalidFormat(s) => write!(f, "invalid SemVer 2.0.0 version: {s}"),
        }
    }
}

impl std::error::Error for VersionError {}

/// Strict SemVer 2.0.0 version without build metadata (`+...` rejected).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

fn parse_numeric_part(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok()
}

fn valid_pre_ident(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return false;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) && s.len() > 1 && s.starts_with('0') {
        return false;
    }
    true
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self, VersionError> {
        if raw.is_empty() {
            return Err(VersionError::Empty);
        }
        if raw.contains('+') || raw.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(VersionError::InvalidFormat(raw.to_owned()));
        }
        let (core, pre) = match raw.split_once('-') {
            Some((c, p)) => {
                if p.is_empty() || !p.split('.').all(valid_pre_ident) {
                    return Err(VersionError::InvalidFormat(raw.to_owned()));
                }
                (c, Some(p.to_owned()))
            }
            None => (raw, None),
        };
        let mut parts = core.split('.');
        let (Some(maj_s), Some(min_s), Some(pat_s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(VersionError::InvalidFormat(raw.to_owned()));
        };
        let (Some(major), Some(minor), Some(patch)) = (
            parse_numeric_part(maj_s),
            parse_numeric_part(min_s),
            parse_numeric_part(pat_s),
        ) else {
            return Err(VersionError::InvalidFormat(raw.to_owned()));
        };
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pre {
            Some(pre) => write!(f, "{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

fn cmp_pre_ident(a: &str, b: &str) -> Ordering {
    let a_num = a.bytes().all(|c| c.is_ascii_digit());
    let b_num = b.bytes().all(|c| c.is_ascii_digit());
    match (a_num, b_num) {
        (true, true) => a
            .parse::<u128>()
            .ok()
            .zip(b.parse::<u128>().ok())
            .map_or_else(
                || a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
                |(x, y)| x.cmp(&y),
            ),
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.cmp(b),
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => {
                    let mut ai = a.split('.');
                    let mut bi = b.split('.');
                    loop {
                        match (ai.next(), bi.next()) {
                            (Some(x), Some(y)) => {
                                let ord = cmp_pre_ident(x, y);
                                if ord != Ordering::Equal {
                                    return ord;
                                }
                            }
                            (None, Some(_)) => return Ordering::Less,
                            (Some(_), None) => return Ordering::Greater,
                            (None, None) => return Ordering::Equal,
                        }
                    }
                }
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolRange {
    pub min: u32,
    pub max: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompatibilityError {
    InvalidRange {
        protocol: &'static str,
        range: ProtocolRange,
    },
    ProtocolConflict {
        protocol: &'static str,
        local: ProtocolRange,
        remote: ProtocolRange,
    },
}

impl fmt::Display for CompatibilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRange { protocol, range } => {
                write!(
                    f,
                    "invalid {protocol} protocol range: {}-{}",
                    range.min, range.max
                )
            }
            Self::ProtocolConflict {
                protocol,
                local,
                remote,
            } => write!(
                f,
                "{protocol} protocol conflict: local {}-{} incompatible with remote {}-{}",
                local.min, local.max, remote.min, remote.max
            ),
        }
    }
}

impl std::error::Error for CompatibilityError {}

impl ProtocolRange {
    pub const fn new(min: u32, max: u32) -> Self {
        Self { min, max }
    }

    pub const fn is_valid(&self) -> bool {
        self.min > 0 && self.min <= self.max
    }

    pub fn negotiate(&self, other: Self) -> Result<u32, CompatibilityError> {
        self.negotiate_named("protocol", other)
    }

    pub fn negotiate_named(
        &self,
        protocol: &'static str,
        other: Self,
    ) -> Result<u32, CompatibilityError> {
        if !self.is_valid() {
            return Err(CompatibilityError::InvalidRange {
                protocol,
                range: *self,
            });
        }
        if !other.is_valid() {
            return Err(CompatibilityError::InvalidRange {
                protocol,
                range: other,
            });
        }
        let lo = self.min.max(other.min);
        let hi = self.max.min(other.max);
        if lo <= hi {
            Ok(hi)
        } else {
            Err(CompatibilityError::ProtocolConflict {
                protocol,
                local: *self,
                remote: other,
            })
        }
    }

    pub fn format_header(&self) -> String {
        format!("{}-{}", self.min, self.max)
    }

    pub fn parse_header(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let (min_s, max_s) = trimmed.split_once('-')?;
        if min_s.is_empty()
            || max_s.is_empty()
            || !min_s.bytes().all(|b| b.is_ascii_digit())
            || !max_s.bytes().all(|b| b.is_ascii_digit())
            || (min_s.len() > 1 && min_s.starts_with('0'))
            || (max_s.len() > 1 && max_s.starts_with('0'))
        {
            return None;
        }
        let min = min_s.parse::<u32>().ok()?;
        let max = max_s.parse::<u32>().ok()?;
        let range = Self::new(min, max);
        range.is_valid().then_some(range)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProtocolSet {
    pub control_api: Option<ProtocolRange>,
    pub ipc: Option<ProtocolRange>,
    pub peer: Option<ProtocolRange>,
}

impl ProtocolSet {
    pub const fn for_component(component: Component) -> Self {
        match component {
            Component::Control => Self {
                control_api: Some(CONTROL_API_RANGE),
                ipc: None,
                peer: None,
            },
            Component::Client => Self {
                control_api: Some(CONTROL_API_RANGE),
                ipc: Some(CLIENT_IPC_RANGE),
                peer: Some(PEER_PROTOCOL_RANGE),
            },
            Component::Desktop => Self {
                control_api: None,
                ipc: Some(DESKTOP_IPC_RANGE),
                peer: None,
            },
        }
    }

    pub fn check_compatible(&self, other: &Self) -> Result<(), CompatibilityError> {
        if let (Some(a), Some(b)) = (self.control_api, other.control_api) {
            a.negotiate_named("control_api", b)?;
        }
        if let (Some(a), Some(b)) = (self.ipc, other.ipc) {
            a.negotiate_named("ipc", b)?;
        }
        if let (Some(a), Some(b)) = (self.peer, other.peer) {
            a.negotiate_named("peer", b)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parse_and_ordering() {
        let cases = [
            "0.0.1",
            "0.1.0-alpha.1",
            "0.1.0-alpha.2",
            "0.1.0-alpha.10",
            "0.1.0-alpha.beta",
            "0.1.0-beta",
            "0.1.0-rc.1",
            "0.1.0",
            "0.2.0",
            "1.0.0",
            "1.10.0",
        ];
        let parsed: Vec<SemVer> = cases.iter().map(|s| SemVer::parse(s).unwrap()).collect();
        for pair in parsed.windows(2) {
            assert!(pair[0] < pair[1], "{} should be < {}", pair[0], pair[1]);
        }
        for (raw, ver) in cases.iter().zip(parsed.iter()) {
            assert_eq!(ver.to_string(), *raw);
        }
        for bad in [
            "",
            "1.2",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "1.2.3+build",
            "1.2.3-",
            "1.2.3-01",
            " 1.2.3",
            "v1.2.3",
        ] {
            assert!(SemVer::parse(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn protocol_range_negotiation_and_conflicts() {
        let a = ProtocolRange::new(1, 2);
        let b = ProtocolRange::new(2, 3);
        assert_eq!(a.negotiate(b).unwrap(), 2);
        assert_eq!(ProtocolRange::parse_header("1-2"), Some(a));
        assert!(ProtocolRange::parse_header("0-1").is_none());
        assert!(ProtocolRange::parse_header("3-2").is_none());
        assert!(ProtocolRange::parse_header("01-2").is_none());
        assert!(ProtocolRange::parse_header("1-2-3").is_none());

        let conflict = ProtocolRange::new(1, 1).negotiate_named("ipc", ProtocolRange::new(2, 3));
        assert!(matches!(
            conflict,
            Err(CompatibilityError::ProtocolConflict {
                protocol: "ipc",
                ..
            })
        ));
    }

    #[test]
    fn protocol_set_allows_cross_version_when_overlapping_and_rejects_conflict() {
        let client = ProtocolSet::for_component(Component::Client);
        let desktop = ProtocolSet::for_component(Component::Desktop);
        let control = ProtocolSet::for_component(Component::Control);
        assert!(client.check_compatible(&desktop).is_ok());
        assert!(client.check_compatible(&control).is_ok());
        assert!(desktop.check_compatible(&control).is_ok());

        let future_desktop = ProtocolSet {
            control_api: None,
            ipc: Some(ProtocolRange::new(3, 4)),
            peer: None,
        };
        assert!(matches!(
            client.check_compatible(&future_desktop),
            Err(CompatibilityError::ProtocolConflict {
                protocol: "ipc",
                ..
            })
        ));
    }
}
