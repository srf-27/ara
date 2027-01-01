//! Tailscale-style single-line passkey (`arakey1_...`) codec.
//! Zero extra dependencies: uses canonical Prost encoding + strict RFC 4648 base64url (no padding).

use std::fmt;

use prost::Message;
use zeroize::Zeroize;

use crate::{ErrorCode, PeerId};

pub const PASSKEY_VERSION: u32 = 1;
pub const PASSKEY_PREFIX: &str = "arakey1_";
pub const CREDENTIAL_PREFIX: &str = "arakey-auth-";
pub const MAX_PASSKEY_INPUT_BYTES: usize = 16 * 1024;
pub const MAX_PASSKEY_URL_LEN: usize = 256;
pub const MAX_PASSKEY_LABEL_LEN: usize = 128;
pub const PASSKEY_SECRET_LEN: usize = 16;
pub const PASSKEY_LEGACY_SECRET_LEN: usize = 24;
pub const PASSKEY_KEY_ID_LEN: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum PasskeyKind {
    Unspecified = 0,
    Enrollment = 1,
}

#[derive(Clone, PartialEq, Message)]
struct WirePasskey {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(enumeration = "PasskeyKind", tag = "2")]
    kind: i32,
    #[prost(string, tag = "3")]
    control_url: String,
    #[prost(bytes = "vec", tag = "4")]
    authority_peer_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    secret: Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    key_id: Vec<u8>,
    #[prost(string, tag = "7")]
    label: String,
    #[prost(uint64, optional, tag = "8")]
    expires_at_unix_secs: Option<u64>,
    #[prost(uint32, optional, tag = "9")]
    max_uses: Option<u32>,
}

/// Decoded passkey credential. `Debug` and `Display` ALWAYS redact `secret`.
#[derive(Clone, PartialEq, Eq)]
pub struct PasskeyToken {
    pub version: u32,
    pub kind: PasskeyKind,
    pub control_url: String,
    pub authority_peer_id: PeerId,
    pub secret: Vec<u8>,
    pub key_id: [u8; PASSKEY_KEY_ID_LEN],
    pub label: String,
    pub expires_at_unix_secs: Option<u64>,
    pub max_uses: Option<u32>,
}

impl Drop for PasskeyToken {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for PasskeyToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyToken")
            .field("version", &self.version)
            .field("kind", &self.kind)
            .field("control_url", &self.control_url)
            .field("authority_peer_id", &encode_hex(&self.authority_peer_id.0))
            .field("key_id", &encode_hex(&self.key_id))
            .field("secret", &"[REDACTED]")
            .field("label", &self.label)
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .field("max_uses", &self.max_uses)
            .finish()
    }
}

impl fmt::Display for PasskeyToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            PasskeyKind::Enrollment => "enrollment",
            PasskeyKind::Unspecified => "unspecified",
        };
        write!(
            f,
            "Passkey({kind}, id={}, url={}, label={:?})",
            encode_hex(&self.key_id),
            self.control_url,
            self.label
        )
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedControlUrl {
    pub is_tls: bool,
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub addr: Option<std::net::SocketAddr>,
    pub host_header: String,
    pub canonical_url: String,
}

/// Strictly parse and canonicalize a control-plane URL (`https://` or loopback `http://`).
/// Shared single source of truth across `ara-proto`, `ara-control`, and `ara-client`.
pub fn parse_control_url(raw: &str) -> Result<ParsedControlUrl, ErrorCode> {
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};

    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_PASSKEY_URL_LEN
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x21 || b == 0x7f)
    {
        return Err(ErrorCode::InvalidFrame);
    }
    let (is_tls, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err(ErrorCode::InvalidFrame);
    };
    let (authority, raw_path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains(['?', '#', '@']) {
        return Err(ErrorCode::InvalidFrame);
    }
    let base_path = raw_path.trim_end_matches('/').to_owned();
    if !base_path.is_empty() && base_path.contains(['?', '#']) {
        return Err(ErrorCode::InvalidFrame);
    }
    let (host, port, host_header) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ip_part, tail)) = bracketed.split_once(']') else {
            return Err(ErrorCode::InvalidFrame);
        };
        let ipv6: Ipv6Addr = ip_part.parse().map_err(|_| ErrorCode::InvalidFrame)?;
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ErrorCode::InvalidFrame);
            }
            p.parse::<u16>().map_err(|_| ErrorCode::InvalidFrame)?
        } else {
            return Err(ErrorCode::InvalidFrame);
        };
        let canonical_ip = ipv6.to_string();
        let hdr = if port == default_port {
            format!("[{canonical_ip}]")
        } else {
            format!("[{canonical_ip}]:{port}")
        };
        (canonical_ip, port, hdr)
    } else {
        let (h, p_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if h.is_empty() || h.contains([':', '[', ']']) {
            return Err(ErrorCode::InvalidFrame);
        }
        let port = match p_opt {
            None => default_port,
            Some(p) => {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ErrorCode::InvalidFrame);
                }
                p.parse::<u16>().map_err(|_| ErrorCode::InvalidFrame)?
            }
        };
        let hdr = if port == default_port {
            h.to_owned()
        } else {
            format!("{h}:{port}")
        };
        (h.to_owned(), port, hdr)
    };
    if host.is_empty() || port == 0 {
        return Err(ErrorCode::InvalidFrame);
    }
    let addr = host
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port));
    if !is_tls {
        let Some(sock) = addr else {
            return Err(ErrorCode::Forbidden);
        };
        if !sock.ip().is_loopback() || !base_path.is_empty() {
            return Err(ErrorCode::Forbidden);
        }
    }
    let scheme = if is_tls { "https" } else { "http" };
    let canonical_url = format!("{scheme}://{host_header}{base_path}");
    Ok(ParsedControlUrl {
        is_tls,
        host,
        port,
        base_path,
        addr,
        host_header,
        canonical_url,
    })
}

pub fn valid_control_url(url: &str) -> bool {
    parse_control_url(url).is_ok()
}

/// RFC 4648 base64url encoder without padding.
pub fn base64url_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0usize;
    while i + 3 <= input.len() {
        let n =
            (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8) | u32::from(input[i + 2]);
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(TBL[((n >> 6) & 63) as usize] as char);
        out.push(TBL[(n & 63) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = u32::from(input[i]) << 16;
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
        }
        2 => {
            let n = (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8);
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            out.push(TBL[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Strict RFC 4648 base64url decoder without padding (rejects invalid chars and non-zero trailing bits).
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, ErrorCode> {
    let val = |b: u8| -> Result<u8, ErrorCode> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err(ErrorCode::InvalidFrame),
        }
    };
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(ErrorCode::InvalidLength);
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let a = u32::from(val(bytes[i])?);
        let b = u32::from(val(bytes[i + 1])?);
        let c = u32::from(val(bytes[i + 2])?);
        let d = u32::from(val(bytes[i + 3])?);
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        i += 4;
    }
    match bytes.len() - i {
        2 => {
            let a = u32::from(val(bytes[i])?);
            let b = val(bytes[i + 1])?;
            if (b & 0x0f) != 0 {
                return Err(ErrorCode::InvalidFrame);
            }
            let n = (a << 18) | (u32::from(b) << 12);
            out.push((n >> 16) as u8);
        }
        3 => {
            let a = u32::from(val(bytes[i])?);
            let b = u32::from(val(bytes[i + 1])?);
            let c = val(bytes[i + 2])?;
            if (c & 0x03) != 0 {
                return Err(ErrorCode::InvalidFrame);
            }
            let n = (a << 18) | (b << 12) | (u32::from(c) << 6);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
        }
        _ => {}
    }
    Ok(out)
}

impl PasskeyToken {
    pub fn validate(&self) -> Result<(), ErrorCode> {
        if self.version != PASSKEY_VERSION {
            return Err(ErrorCode::UnsupportedVersion);
        }
        if self.kind != PasskeyKind::Enrollment {
            return Err(ErrorCode::InvalidFrame);
        }
        if !valid_control_url(&self.control_url) {
            return Err(ErrorCode::InvalidFrame);
        }
        if self.label.chars().count() > MAX_PASSKEY_LABEL_LEN
            || self
                .label
                .chars()
                .any(|c| c == '\0' || c == '\r' || c == '\n')
        {
            return Err(ErrorCode::InvalidFrame);
        }
        if self.expires_at_unix_secs == Some(0) || self.max_uses == Some(0) {
            return Err(ErrorCode::InvalidFrame);
        }
        if !matches!(
            self.secret.len(),
            PASSKEY_SECRET_LEN | PASSKEY_LEGACY_SECRET_LEN
        ) {
            return Err(ErrorCode::InvalidLength);
        }
        Ok(())
    }

    pub fn key_id_hex(&self) -> String {
        encode_hex(&self.key_id)
    }

    pub fn secret_hex(&self) -> String {
        encode_hex(&self.secret)
    }

    pub fn encode_credential(&self) -> Result<String, ErrorCode> {
        self.validate()?;
        let mut bytes = zeroize::Zeroizing::new(self.key_id.to_vec());
        bytes.extend_from_slice(&self.secret);
        Ok(format!("{CREDENTIAL_PREFIX}{}", base64url_encode(&bytes)))
    }

    pub fn from_credential(
        raw: &str,
        control_url: &str,
        authority_peer_id: PeerId,
    ) -> Result<Self, ErrorCode> {
        let payload = raw
            .trim()
            .strip_prefix(CREDENTIAL_PREFIX)
            .ok_or(ErrorCode::InvalidFrame)?;
        let short_len = ((PASSKEY_KEY_ID_LEN + PASSKEY_SECRET_LEN) * 8).div_ceil(6);
        let legacy_len = ((PASSKEY_KEY_ID_LEN + PASSKEY_LEGACY_SECRET_LEN) * 8).div_ceil(6);
        if payload.len() != short_len && payload.len() != legacy_len {
            return Err(ErrorCode::InvalidLength);
        }
        let bytes = zeroize::Zeroizing::new(base64url_decode(payload)?);
        let (id, secret) = bytes
            .split_at_checked(PASSKEY_KEY_ID_LEN)
            .ok_or(ErrorCode::InvalidLength)?;
        let token = Self {
            version: PASSKEY_VERSION,
            kind: PasskeyKind::Enrollment,
            control_url: control_url.to_owned(),
            authority_peer_id,
            key_id: id.try_into().map_err(|_| ErrorCode::InvalidLength)?,
            secret: secret.to_vec(),
            label: String::new(),
            expires_at_unix_secs: None,
            max_uses: None,
        };
        token.validate()?;
        Ok(token)
    }

    pub fn encode_token(&self) -> Result<String, ErrorCode> {
        self.validate()?;
        let wire = WirePasskey {
            version: self.version,
            kind: self.kind as i32,
            control_url: self.control_url.clone(),
            authority_peer_id: self.authority_peer_id.0.to_vec(),
            secret: self.secret.clone(),
            key_id: self.key_id.to_vec(),
            label: self.label.clone(),
            expires_at_unix_secs: self.expires_at_unix_secs,
            max_uses: self.max_uses,
        };
        let encoded = wire.encode_to_vec();
        Ok(format!("{PASSKEY_PREFIX}{}", base64url_encode(&encoded)))
    }

    pub fn decode_token(raw: &str) -> Result<Self, ErrorCode> {
        let trimmed = raw.trim();
        if trimmed.len() > MAX_PASSKEY_INPUT_BYTES {
            return Err(ErrorCode::InvalidLength);
        }
        let payload_b64 = trimmed
            .strip_prefix(PASSKEY_PREFIX)
            .ok_or(ErrorCode::InvalidFrame)?;
        if payload_b64.is_empty() {
            return Err(ErrorCode::InvalidFrame);
        }
        let bytes = base64url_decode(payload_b64)?;
        let wire = WirePasskey::decode(bytes.as_slice()).map_err(|_| ErrorCode::InvalidFrame)?;
        if wire.encode_to_vec() != bytes {
            return Err(ErrorCode::InvalidFrame);
        }
        let kind = PasskeyKind::try_from(wire.kind).map_err(|_| ErrorCode::InvalidFrame)?;
        let auth: [u8; 32] = wire
            .authority_peer_id
            .try_into()
            .map_err(|_| ErrorCode::InvalidLength)?;
        if !matches!(
            wire.secret.len(),
            PASSKEY_SECRET_LEN | PASSKEY_LEGACY_SECRET_LEN
        ) {
            return Err(ErrorCode::InvalidLength);
        }
        let key_id: [u8; PASSKEY_KEY_ID_LEN] = wire
            .key_id
            .try_into()
            .map_err(|_| ErrorCode::InvalidLength)?;
        let token = Self {
            version: wire.version,
            kind,
            control_url: wire.control_url,
            authority_peer_id: PeerId(auth),
            secret: wire.secret,
            key_id,
            label: wire.label,
            expires_at_unix_secs: wire.expires_at_unix_secs,
            max_uses: wire.max_uses,
        };
        token.validate()?;
        Ok(token)
    }
}

/// Accept a single-line `arakey1_...` token string (ignoring optional whitespace, BOM, or `#` comments).
pub fn parse_passkey_input(raw: &str) -> Result<PasskeyToken, ErrorCode> {
    if raw.len() > MAX_PASSKEY_INPUT_BYTES {
        return Err(ErrorCode::InvalidLength);
    }
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(ErrorCode::InvalidFrame);
    }
    let mut found: Option<&str> = None;
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if found.is_some() {
            return Err(ErrorCode::InvalidFrame);
        }
        found = Some(l);
    }
    PasskeyToken::decode_token(found.ok_or(ErrorCode::InvalidFrame)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_does_not_encode_server_or_policy() {
        let mut tok = sample(PasskeyKind::Enrollment, Some(100), Some(1));
        let credential = tok.encode_credential().unwrap();
        tok.control_url = "https://different.example".into();
        tok.authority_peer_id = PeerId([5; 32]);
        tok.label.clear();
        tok.expires_at_unix_secs = None;
        tok.max_uses = None;
        assert_eq!(credential, tok.encode_credential().unwrap());
        assert_eq!(
            PasskeyToken::from_credential(&credential, &tok.control_url, tok.authority_peer_id),
            Ok(tok.clone())
        );
        assert!(PasskeyToken::from_credential(&credential, "", tok.authority_peer_id).is_err());
        assert!(
            PasskeyToken::from_credential(
                &credential[1..],
                &tok.control_url,
                tok.authority_peer_id
            )
            .is_err()
        );
    }

    fn sample(kind: PasskeyKind, exp: Option<u64>, max_uses: Option<u32>) -> PasskeyToken {
        PasskeyToken {
            version: PASSKEY_VERSION,
            kind,
            control_url: "https://ara.example.com:8443".to_owned(),
            authority_peer_id: PeerId([0xab; 32]),
            secret: vec![0xcd; PASSKEY_SECRET_LEN],
            key_id: [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0],
            label: "team-invite".to_owned(),
            expires_at_unix_secs: exp,
            max_uses,
        }
    }

    #[test]
    fn short_128bit_credential_and_legacy_24byte_compat() {
        let short = sample(PasskeyKind::Enrollment, None, Some(1));
        let short_cred = short.encode_credential().unwrap();
        assert_eq!(short_cred.len(), 44);
        assert!(short_cred.starts_with(CREDENTIAL_PREFIX));
        assert_eq!(
            PasskeyToken::from_credential(&short_cred, &short.control_url, short.authority_peer_id)
                .unwrap()
                .secret,
            short.secret
        );

        let mut legacy = sample(PasskeyKind::Enrollment, None, Some(1));
        legacy.secret = vec![0xef; PASSKEY_LEGACY_SECRET_LEN];
        let legacy_cred = legacy.encode_credential().unwrap();
        assert_eq!(legacy_cred.len(), 55);
        assert_eq!(
            PasskeyToken::from_credential(
                &legacy_cred,
                &legacy.control_url,
                legacy.authority_peer_id
            )
            .unwrap()
            .secret,
            legacy.secret
        );
        let legacy_tok = legacy.encode_token().unwrap();
        assert_eq!(PasskeyToken::decode_token(&legacy_tok), Ok(legacy));

        for bad_len in [0usize, 15, 17] {
            let mut bad = sample(PasskeyKind::Enrollment, None, Some(1));
            bad.secret = vec![0x11; bad_len];
            assert_eq!(bad.validate(), Err(ErrorCode::InvalidLength));
        }
    }

    #[test]
    fn passkey_token_roundtrip_and_redaction() {
        for (kind, exp, uses) in [
            (PasskeyKind::Enrollment, Some(1_800_000_000), Some(1)),
            (PasskeyKind::Enrollment, None, None),
            (PasskeyKind::Enrollment, Some(1_800_003_600), Some(5)),
            (PasskeyKind::Enrollment, None, Some(1)),
        ] {
            let tok = sample(kind, exp, uses);
            let encoded = tok.encode_token().unwrap();
            assert!(encoded.starts_with(PASSKEY_PREFIX));
            assert_eq!(PasskeyToken::decode_token(&encoded), Ok(tok.clone()));
            assert_eq!(parse_passkey_input(&encoded), Ok(tok.clone()));

            let commented = format!("\u{feff}# Ara passkey export\n\n  {encoded}  \n# end\n");
            assert_eq!(parse_passkey_input(&commented), Ok(tok.clone()));

            let dbg = format!("{tok:?}");
            let disp = format!("{tok}");
            assert!(!dbg.contains(&tok.secret_hex()));
            assert!(dbg.contains("[REDACTED]"));
            assert!(!disp.contains(&tok.secret_hex()));
        }

        let mut loop_tok = sample(PasskeyKind::Enrollment, None, None);
        loop_tok.control_url = "http://127.0.0.1:8080".to_owned();
        assert_eq!(
            PasskeyToken::decode_token(&loop_tok.encode_token().unwrap()),
            Ok(loop_tok)
        );
    }

    #[test]
    fn passkey_rejects_bad_url_non_canonical_and_oversize() {
        let mut bad_url = sample(PasskeyKind::Enrollment, None, None);
        bad_url.control_url = "http://example.com:8080".to_owned();
        assert!(bad_url.encode_token().is_err());

        let mut zero_exp = sample(PasskeyKind::Enrollment, Some(0), None);
        assert!(zero_exp.encode_token().is_err());
        zero_exp.expires_at_unix_secs = None;
        zero_exp.max_uses = Some(0);
        assert!(zero_exp.encode_token().is_err());

        // Non-zero trailing padding bits in base64url must fail.
        assert!(base64url_decode("AB").is_err());
        assert!(base64url_decode("AAB").is_err());
        assert!(base64url_decode("abc=").is_err());
        assert!(parse_passkey_input(&"a".repeat(MAX_PASSKEY_INPUT_BYTES + 1)).is_err());
        let good = sample(PasskeyKind::Enrollment, None, Some(1))
            .encode_token()
            .unwrap();
        assert!(parse_passkey_input(&format!("{good}\n{good}")).is_err());
        assert!(
            parse_passkey_input(&format!(
                "{{\"format\":\"ara-passkey-v1\",\"token\":\"{good}\"}}"
            ))
            .is_err()
        );
    }

    #[test]
    fn c09_parse_control_url_strictly_validates_and_canonicalizes() {
        for bad in [
            "",
            "ftp://ctrl.example.com",
            "https://:8443",
            "https://host:0",
            "https://host:abc",
            "https://host:99999",
            "https://[::1",
            "https://[::1]:bad",
            "https://foo:bar:8443",
            "https://user:pass@ctrl.example.com",
            "https://ctrl.example.com/api?x=1",
            "https://ctrl.example.com/api#frag",
            "http://example.com:8080",
            "http://127.0.0.1:8080/sub",
            "http://127.0.0.1:bad",
        ] {
            assert!(!valid_control_url(bad), "expected reject for {bad:?}");
        }
        let tls = parse_control_url("https://ctrl.example.com:443/api/").unwrap();
        assert_eq!(tls.canonical_url, "https://ctrl.example.com/api");
        assert_eq!(tls.addr, None);
        assert!(tls.is_tls);
        let v6 = parse_control_url("https://[2001:0db8::1]:8443/").unwrap();
        assert_eq!(v6.canonical_url, "https://[2001:db8::1]:8443");
        let lo = parse_control_url("http://127.0.0.2:80/").unwrap();
        assert_eq!(lo.canonical_url, "http://127.0.0.2");
        assert!(lo.addr.unwrap().ip().is_loopback());
        let lo_def = parse_control_url("http://127.0.0.1").unwrap();
        assert_eq!(lo_def.port, 80);
    }
}
