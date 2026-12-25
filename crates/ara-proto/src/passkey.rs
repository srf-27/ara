//! Tailscale-style passkey (`arakey1_...`) and `.arakey` document codec.
//! Zero extra dependencies: uses canonical Prost encoding + strict RFC 4648 base64url (no padding).

use std::fmt;

use prost::Message;
use zeroize::Zeroize;

use crate::{ErrorCode, PeerId};

pub const PASSKEY_VERSION: u32 = 1;
pub const PASSKEY_PREFIX: &str = "arakey1_";
pub const PASSKEY_FILE_FORMAT: &str = "ara-passkey-v1";
pub const MAX_PASSKEY_INPUT_BYTES: usize = 16 * 1024;
pub const MAX_PASSKEY_URL_LEN: usize = 256;
pub const MAX_PASSKEY_LABEL_LEN: usize = 128;
pub const PASSKEY_SECRET_LEN: usize = 24;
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
    pub secret: [u8; PASSKEY_SECRET_LEN],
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

pub fn valid_control_url(url: &str) -> bool {
    if url.is_empty()
        || url.len() > MAX_PASSKEY_URL_LEN
        || url
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x21 || b == 0x7f)
    {
        return false;
    }
    if let Some(rest) = url.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        return !authority.is_empty() && !authority.contains(['?', '#', '@']);
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains(['/', '?', '#', '@']) {
            return false;
        }
        return authority.starts_with("127.0.0.1:") || authority.starts_with("[::1]:");
    }
    false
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

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Minimal strict JSON string field extractor for `.arakey` documents (`"token": "..."`).
fn extract_json_token(raw: &str) -> Result<String, ErrorCode> {
    let Some(format_pos) = raw.find("\"format\"") else {
        return Err(ErrorCode::InvalidFrame);
    };
    let fmt_val = extract_json_string_after(&raw[format_pos + 8..])?;
    if fmt_val != PASSKEY_FILE_FORMAT {
        return Err(ErrorCode::UnsupportedVersion);
    }
    let Some(tok_pos) = raw.find("\"token\"") else {
        return Err(ErrorCode::InvalidFrame);
    };
    extract_json_string_after(&raw[tok_pos + 7..])
}

fn extract_json_string_after(slice: &str) -> Result<String, ErrorCode> {
    let rest = slice.trim_start();
    let rest = rest
        .strip_prefix(':')
        .ok_or(ErrorCode::InvalidFrame)?
        .trim_start();
    let rest = rest.strip_prefix('"').ok_or(ErrorCode::InvalidFrame)?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Ok(out),
            '\\' => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                _ => return Err(ErrorCode::InvalidFrame),
            },
            c if (c as u32) < 0x20 => return Err(ErrorCode::InvalidFrame),
            c => out.push(c),
        }
    }
    Err(ErrorCode::InvalidFrame)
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
        Ok(())
    }

    pub fn key_id_hex(&self) -> String {
        encode_hex(&self.key_id)
    }

    pub fn secret_hex(&self) -> String {
        encode_hex(&self.secret)
    }

    pub fn encode_token(&self) -> Result<String, ErrorCode> {
        self.validate()?;
        let wire = WirePasskey {
            version: self.version,
            kind: self.kind as i32,
            control_url: self.control_url.clone(),
            authority_peer_id: self.authority_peer_id.0.to_vec(),
            secret: self.secret.to_vec(),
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
        let secret: [u8; PASSKEY_SECRET_LEN] = wire
            .secret
            .try_into()
            .map_err(|_| ErrorCode::InvalidLength)?;
        let key_id: [u8; PASSKEY_KEY_ID_LEN] = wire
            .key_id
            .try_into()
            .map_err(|_| ErrorCode::InvalidLength)?;
        let token = Self {
            version: wire.version,
            kind,
            control_url: wire.control_url,
            authority_peer_id: PeerId(auth),
            secret,
            key_id,
            label: wire.label,
            expires_at_unix_secs: wire.expires_at_unix_secs,
            max_uses: wire.max_uses,
        };
        token.validate()?;
        Ok(token)
    }

    pub fn encode_file_document(&self) -> Result<String, ErrorCode> {
        let token = self.encode_token()?;
        let kind_str = match self.kind {
            PasskeyKind::Enrollment => "enrollment",
            PasskeyKind::Unspecified => return Err(ErrorCode::InvalidFrame),
        };
        let exp = match self.expires_at_unix_secs {
            Some(v) => v.to_string(),
            None => "null".to_owned(),
        };
        let max_u = match self.max_uses {
            Some(v) => v.to_string(),
            None => "null".to_owned(),
        };
        Ok(format!(
            "{{\n  \"format\": \"{PASSKEY_FILE_FORMAT}\",\n  \"kind\": \"{kind_str}\",\n  \"key_id\": \"{}\",\n  \"label\": \"{}\",\n  \"control_url\": \"{}\",\n  \"expires_at_unix_secs\": {exp},\n  \"max_uses\": {max_u},\n  \"token\": \"{token}\"\n}}\n",
            self.key_id_hex(),
            json_escape(&self.label),
            json_escape(&self.control_url),
        ))
    }
}

/// Accept either a bare/commented `arakey1_...` token string or an `.arakey` JSON document.
pub fn parse_passkey_input(raw: &str) -> Result<PasskeyToken, ErrorCode> {
    if raw.len() > MAX_PASSKEY_INPUT_BYTES {
        return Err(ErrorCode::InvalidLength);
    }
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(ErrorCode::InvalidFrame);
    }
    if trimmed.starts_with('{') {
        let tok_str = extract_json_token(trimmed)?;
        return PasskeyToken::decode_token(&tok_str);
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

    fn sample(kind: PasskeyKind, exp: Option<u64>, max_uses: Option<u32>) -> PasskeyToken {
        PasskeyToken {
            version: PASSKEY_VERSION,
            kind,
            control_url: "https://ara.example.com:8443".to_owned(),
            authority_peer_id: PeerId([0xab; 32]),
            secret: [0xcd; PASSKEY_SECRET_LEN],
            key_id: [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0],
            label: "team-invite".to_owned(),
            expires_at_unix_secs: exp,
            max_uses,
        }
    }

    #[test]
    fn passkey_token_and_arakey_file_roundtrip_and_redaction() {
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

            let commented = format!("# Ara passkey export\n\n  {encoded}  \n# end\n");
            assert_eq!(parse_passkey_input(&commented), Ok(tok.clone()));

            let doc = tok.encode_file_document().unwrap();
            assert_eq!(parse_passkey_input(&doc), Ok(tok.clone()));
            assert_eq!(
                parse_passkey_input(&format!("\u{feff}{doc}")),
                Ok(tok.clone())
            );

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
        assert!(parse_passkey_input("{\"format\":\"wrong\",\"token\":\"x\"}").is_err());
    }
}
