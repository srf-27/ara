//! Bounded HTTP/1.1 client over rustls (ring + webpki-roots) for GitHub Releases downloads.

use std::{
    fs::{self, File},
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;

use crate::manifest::UpdateError;

const MAX_REDIRECTS: usize = 5;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const READ_BUF_LEN: usize = 16 * 1024;

#[derive(Debug, Clone)]
struct ParsedUrl {
    scheme: Scheme,
    host: String,
    port: u16,
    path_and_query: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

fn parse_url(raw: &str, allow_loopback_http: bool) -> Result<ParsedUrl, UpdateError> {
    let trimmed = raw.trim();
    if trimmed.contains(['\r', '\n', ' ', '\t']) {
        return Err(UpdateError::Http(
            "URL contains whitespace/control chars".to_owned(),
        ));
    }
    let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
        (Scheme::Https, r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        if !allow_loopback_http {
            return Err(UpdateError::Http(
                "plaintext HTTP update URLs are forbidden".to_owned(),
            ));
        }
        (Scheme::Http, r, 80u16)
    } else {
        return Err(UpdateError::Http(format!(
            "unsupported URL scheme: {trimmed}"
        )));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(UpdateError::Http("invalid URL authority".to_owned()));
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ip_part, tail)) = bracketed.split_once(']') else {
            return Err(UpdateError::Http("unclosed IPv6 host literal".to_owned()));
        };
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| UpdateError::Http("invalid port".to_owned()))?
        } else {
            return Err(UpdateError::Http("invalid IPv6 host suffix".to_owned()));
        };
        (ip_part.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| UpdateError::Http("invalid port".to_owned()))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() || port == 0 {
        return Err(UpdateError::Http("empty host or port 0".to_owned()));
    }
    if scheme == Scheme::Http {
        let Ok(ip) = host.parse::<IpAddr>() else {
            return Err(UpdateError::Http(
                "plaintext HTTP allowed only for loopback IP literals".to_owned(),
            ));
        };
        if !ip.is_loopback() {
            return Err(UpdateError::Http(
                "plaintext HTTP allowed only for loopback IP literals".to_owned(),
            ));
        }
    }
    Ok(ParsedUrl {
        scheme,
        host,
        port,
        path_and_query: path_and_query.to_owned(),
    })
}

fn is_allowed_redirect_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "github-releases.githubusercontent.com"
    ) || lower.ends_with(".githubusercontent.com")
}

fn resolve_redirect(
    base: &ParsedUrl,
    location: &str,
    allow_loopback_http: bool,
) -> Result<ParsedUrl, UpdateError> {
    let loc = location.trim();
    let next = if loc.starts_with("https://") || loc.starts_with("http://") {
        parse_url(loc, allow_loopback_http)?
    } else if loc.starts_with('/') {
        let scheme = match base.scheme {
            Scheme::Https => "https",
            Scheme::Http => "http",
        };
        let host_fmt = if base.host.contains(':') {
            format!("[{}]", base.host)
        } else {
            base.host.clone()
        };
        parse_url(
            &format!("{scheme}://{host_fmt}:{}{loc}", base.port),
            allow_loopback_http,
        )?
    } else {
        return Err(UpdateError::Http(format!(
            "unsupported redirect location: {loc}"
        )));
    };
    if base.scheme == Scheme::Https && next.scheme == Scheme::Http {
        return Err(UpdateError::Http(
            "refused HTTPS to HTTP redirect downgrade".to_owned(),
        ));
    }
    if !allow_loopback_http && !is_allowed_redirect_host(&next.host) {
        return Err(UpdateError::Http(format!(
            "refused redirect to untrusted host: {}",
            next.host
        )));
    }
    Ok(next)
}

fn tls_connector() -> Result<TlsConnector, UpdateError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| UpdateError::Http(format!("TLS protocol init failed: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

enum AnyStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AnyStream {
    async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(data).await,
            Self::Tls(s) => s.write_all(data).await,
        }
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush().await,
            Self::Tls(s) => s.flush().await,
        }
    }

    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }
}

async fn connect_tcp_any(
    raw_addrs: impl IntoIterator<Item = SocketAddr>,
    total_budget: Duration,
) -> Result<(TcpStream, SocketAddr), UpdateError> {
    const MAX_CONNECT_ADDRS: usize = 16;
    let mut addrs = Vec::new();
    for a in raw_addrs {
        if !addrs.contains(&a) {
            addrs.push(a);
            if addrs.len() >= MAX_CONNECT_ADDRS {
                break;
            }
        }
    }
    if addrs.is_empty() {
        return Err(UpdateError::Http("no IP resolved".to_owned()));
    }
    let deadline = tokio::time::Instant::now() + total_budget;
    let min_slice = Duration::from_secs(1);
    let mut last_err = None;
    for (idx, addr) in addrs.iter().copied().enumerate() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            last_err = Some(format!("connect timed out before trying {addr}"));
            break;
        }
        let rem_addrs = addrs.len() - idx;
        let slice = if rem_addrs > 1 {
            remaining
                .checked_div(rem_addrs as u32)
                .unwrap_or(remaining)
                .max(min_slice)
                .min(remaining)
        } else {
            remaining
        };
        match tokio::time::timeout(slice, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => return Ok((tcp, addr)),
            Ok(Err(e)) => last_err = Some(format!("connect failed to {addr}: {e}")),
            Err(_) => last_err = Some(format!("connect timed out to {addr}")),
        }
    }
    Err(UpdateError::Http(
        last_err.unwrap_or_else(|| "connect failed".to_owned()),
    ))
}

async fn connect_url(url: &ParsedUrl) -> Result<AnyStream, UpdateError> {
    let addr_str = if url.host.contains(':') {
        format!("[{}]:{}", url.host, url.port)
    } else {
        format!("{}:{}", url.host, url.port)
    };
    let (tcp, _sock_addr) = match addr_str.parse::<SocketAddr>() {
        Ok(a) => connect_tcp_any([a], Duration::from_secs(10)).await?,
        Err(_) => {
            let resolved = tokio::net::lookup_host(&addr_str)
                .await
                .map_err(|e| UpdateError::Http(format!("DNS lookup failed for {}: {e}", url.host)))?;
            connect_tcp_any(resolved, Duration::from_secs(10)).await?
        }
    };
    match url.scheme {
        Scheme::Http => Ok(AnyStream::Plain(tcp)),
        Scheme::Https => {
            let connector = tls_connector()?;
            let server_name = ServerName::try_from(url.host.clone())
                .map_err(|_| UpdateError::Http(format!("invalid TLS server name: {}", url.host)))?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| UpdateError::Http(format!("TLS handshake failed: {e}")))?;
            Ok(AnyStream::Tls(Box::new(tls)))
        }
    }
}

struct ResponseHead {
    status: u16,
    location: Option<String>,
    content_length: Option<u64>,
    chunked: bool,
    body_prefix: Vec<u8>,
}

async fn send_get_and_read_head(url: &ParsedUrl) -> Result<(AnyStream, ResponseHead), UpdateError> {
    let mut stream = connect_url(url).await?;
    let host_hdr = if url.host.contains(':') {
        if url.port == 443 || url.port == 80 {
            format!("[{}]", url.host)
        } else {
            format!("[{}]:{}", url.host, url.port)
        }
    } else if (url.scheme == Scheme::Https && url.port == 443)
        || (url.scheme == Scheme::Http && url.port == 80)
    {
        url.host.clone()
    } else {
        format!("{}:{}", url.host, url.port)
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: ara-updater/1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        url.path_and_query
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut raw = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= MAX_HEADER_BYTES {
            return Err(UpdateError::Http(
                "HTTP response header too large".to_owned(),
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(UpdateError::Http(
                "unexpected EOF reading HTTP header".to_owned(),
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
    };
    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| UpdateError::Http("non-UTF8 HTTP header".to_owned()))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| UpdateError::Http("missing HTTP status line".to_owned()))?;
    let mut parts = status_line.split_whitespace();
    let ver = parts
        .next()
        .ok_or_else(|| UpdateError::Http("missing HTTP version".to_owned()))?;
    if !matches!(ver, "HTTP/1.1" | "HTTP/1.0") {
        return Err(UpdateError::Http(format!(
            "unsupported HTTP version: {ver}"
        )));
    }
    let status: u16 = parts
        .next()
        .ok_or_else(|| UpdateError::Http("missing HTTP status code".to_owned()))?
        .parse()
        .map_err(|_| UpdateError::Http("invalid HTTP status code".to_owned()))?;

    let mut location = None;
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let lname = name.trim().to_ascii_lowercase();
            let v = val.trim();
            match lname.as_str() {
                "location" => location = Some(v.to_owned()),
                "content-length" => {
                    let parsed = v
                        .parse::<u64>()
                        .map_err(|_| UpdateError::Http("invalid Content-Length".to_owned()))?;
                    if content_length.is_some() && content_length != Some(parsed) {
                        return Err(UpdateError::Http(
                            "conflicting Content-Length headers".to_owned(),
                        ));
                    }
                    content_length = Some(parsed);
                }
                "transfer-encoding" if v.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                _ => {}
            }
        }
    }
    let body_prefix = raw[header_end + 4..].to_vec();
    Ok((
        stream,
        ResponseHead {
            status,
            location,
            content_length,
            chunked,
            body_prefix,
        },
    ))
}

async fn read_chunked_into<S: FnMut(&[u8]) -> Result<(), UpdateError>>(
    stream: &mut AnyStream,
    prefix: Vec<u8>,
    max_bytes: u64,
    sink: &mut S,
) -> Result<u64, UpdateError> {
    let mut buf = prefix;
    let mut total = 0u64;
    let mut tmp = [0u8; READ_BUF_LEN];
    loop {
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 1024 {
                return Err(UpdateError::Http("chunk header too large".to_owned()));
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(UpdateError::Http(
                    "unexpected EOF in chunk header".to_owned(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let line = std::str::from_utf8(&buf[..line_end])
            .map_err(|_| UpdateError::Http("invalid chunk size encoding".to_owned()))?;
        let hex_size = line.split(';').next().unwrap_or("").trim();
        let chunk_len = u64::from_str_radix(hex_size, 16)
            .map_err(|_| UpdateError::Http("invalid chunk size hex".to_owned()))?;
        buf.drain(..line_end + 2);
        if chunk_len == 0 {
            return Ok(total);
        }
        if total.saturating_add(chunk_len) > max_bytes {
            return Err(UpdateError::SizeMismatch {
                expected: max_bytes,
                actual: total.saturating_add(chunk_len),
            });
        }
        let mut remaining = chunk_len;
        while remaining > 0 {
            if buf.is_empty() {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(UpdateError::Http("unexpected EOF in chunk data".to_owned()));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let take = (buf.len() as u64).min(remaining) as usize;
            sink(&buf[..take])?;
            buf.drain(..take);
            remaining -= take as u64;
            total += take as u64;
        }
        while buf.len() < 2 {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(UpdateError::Http(
                    "unexpected EOF in chunk terminator".to_owned(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[..2] != b"\r\n" {
            return Err(UpdateError::Http("missing CRLF after chunk".to_owned()));
        }
        buf.drain(..2);
    }
}

async fn stream_body<S: FnMut(&[u8]) -> Result<(), UpdateError>>(
    mut stream: AnyStream,
    head: ResponseHead,
    max_bytes: u64,
    mut sink: S,
) -> Result<u64, UpdateError> {
    if head.chunked {
        return read_chunked_into(&mut stream, head.body_prefix, max_bytes, &mut sink).await;
    }
    if let Some(expected) = head.content_length
        && expected > max_bytes
    {
        return Err(UpdateError::SizeMismatch {
            expected: max_bytes,
            actual: expected,
        });
    }
    let mut total = 0u64;
    if !head.body_prefix.is_empty() {
        total = head.body_prefix.len() as u64;
        if total > max_bytes {
            return Err(UpdateError::SizeMismatch {
                expected: max_bytes,
                actual: total,
            });
        }
        sink(&head.body_prefix)?;
    }
    let mut tmp = [0u8; READ_BUF_LEN];
    loop {
        if let Some(expected) = head.content_length
            && total >= expected
        {
            break;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        let next_total = total.saturating_add(n as u64);
        if next_total > max_bytes {
            return Err(UpdateError::SizeMismatch {
                expected: max_bytes,
                actual: next_total,
            });
        }
        sink(&tmp[..n])?;
        total = next_total;
    }
    if let Some(expected) = head.content_length
        && total != expected
    {
        return Err(UpdateError::SizeMismatch {
            expected,
            actual: total,
        });
    }
    Ok(total)
}

async fn open_following_redirects(
    raw_url: &str,
    allow_loopback_http: bool,
) -> Result<(AnyStream, ResponseHead), UpdateError> {
    let mut current = parse_url(raw_url, allow_loopback_http)?;
    for _ in 0..=MAX_REDIRECTS {
        let (stream, head) = send_get_and_read_head(&current).await?;
        if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
            let loc = head.location.ok_or_else(|| {
                UpdateError::Http("redirect response missing Location".to_owned())
            })?;
            current = resolve_redirect(&current, &loc, allow_loopback_http)?;
            continue;
        }
        if head.status != 200 {
            return Err(UpdateError::Http(format!(
                "unexpected HTTP status {}",
                head.status
            )));
        }
        return Ok((stream, head));
    }
    Err(UpdateError::Http("too many HTTP redirects".to_owned()))
}

pub async fn fetch_bytes(
    url: &str,
    max_bytes: usize,
    req_timeout: Duration,
    allow_loopback_http: bool,
) -> Result<Vec<u8>, UpdateError> {
    timeout(req_timeout, async {
        let (stream, head) = open_following_redirects(url, allow_loopback_http).await?;
        let mut out = Vec::new();
        let _ = stream_body(stream, head, max_bytes as u64, |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        })
        .await?;
        Ok(out)
    })
    .await
    .map_err(|_| UpdateError::Http("update request timed out".to_owned()))?
}

fn create_new_private_file(path: &Path) -> std::io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(not(target_os = "linux"))]
        const O_NOFOLLOW: i32 = 0x0100;
        opts.mode(0o700).custom_flags(O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "staging path is not a regular file",
        ));
    }
    Ok(file)
}

pub(crate) fn verify_file_sha256(
    path: &Path,
    expected_sha256_hex: &str,
) -> Result<(), UpdateError> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(not(target_os = "linux"))]
        const O_NOFOLLOW: i32 = 0x0100;
        opts.custom_flags(O_NOFOLLOW);
    }
    let mut file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(UpdateError::InvalidTarget(
            "staged update must be a regular non-symlink file".to_owned(),
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; READ_BUF_LEN];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual_hex = hex::encode(hasher.finalize());
    if !actual_hex.eq_ignore_ascii_case(expected_sha256_hex.trim()) {
        return Err(UpdateError::ChecksumMismatch {
            expected: expected_sha256_hex.trim().to_ascii_lowercase(),
            actual: actual_hex,
        });
    }
    Ok(())
}

pub async fn download_to_file_verified(
    url: &str,
    dest: &Path,
    expected_size: u64,
    expected_sha256_hex: &str,
    req_timeout: Duration,
    allow_loopback_http: bool,
) -> Result<(), UpdateError> {
    download_to_file_verified_with_progress(
        url,
        dest,
        expected_size,
        expected_sha256_hex,
        req_timeout,
        allow_loopback_http,
        |_, _| {},
    )
    .await
}

pub async fn download_to_file_verified_with_progress<F>(
    url: &str,
    dest: &Path,
    expected_size: u64,
    expected_sha256_hex: &str,
    req_timeout: Duration,
    allow_loopback_http: bool,
    mut on_progress: F,
) -> Result<(), UpdateError>
where
    F: FnMut(u64, u64),
{
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let result = timeout(req_timeout, async {
        let (stream, head) = open_following_redirects(url, allow_loopback_http).await?;
        let mut file = create_new_private_file(dest)?;
        let mut hasher = Sha256::new();
        let mut downloaded = 0u64;
        let written = stream_body(stream, head, expected_size, |chunk| {
            file.write_all(chunk)?;
            hasher.update(chunk);
            downloaded = downloaded.saturating_add(chunk.len() as u64);
            on_progress(downloaded, expected_size);
            Ok(())
        })
        .await?;
        file.sync_all()?;
        if written != expected_size {
            return Err(UpdateError::SizeMismatch {
                expected: expected_size,
                actual: written,
            });
        }
        let actual_hex = hex::encode(hasher.finalize());
        if !actual_hex.eq_ignore_ascii_case(expected_sha256_hex.trim()) {
            return Err(UpdateError::ChecksumMismatch {
                expected: expected_sha256_hex.trim().to_ascii_lowercase(),
                actual: actual_hex,
            });
        }
        Ok(())
    })
    .await
    .map_err(|_| UpdateError::Http("binary download timed out".to_owned()))
    .and_then(|r| r);

    if result.is_err() {
        let _ = fs::remove_file(dest);
    }
    result
}

// Keep unused import check satisfied on all targets.
#[allow(dead_code)]
fn _assert_async_read<T: AsyncRead>() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imp10_resolve_redirect_rejects_https_to_http_downgrade_and_untrusted_hosts() {
        let base = parse_url(
            "https://github.com/srf-27/ara/releases/download/v0.2.7/manifest.json",
            false,
        )
        .unwrap();
        assert!(
            resolve_redirect(&base, "http://objects.githubusercontent.com/a", false).is_err(),
            "HTTPS -> HTTP downgrade must be refused"
        );
        assert!(
            resolve_redirect(&base, "https://evil.example/a", false).is_err(),
            "untrusted redirect host must be refused"
        );
        let ok = resolve_redirect(
            &base,
            "https://objects.githubusercontent.com/github-production-release-asset/bin",
            false,
        )
        .unwrap();
        assert_eq!(ok.scheme, Scheme::Https);
    }

    #[tokio::test]
    async fn c16_connect_tcp_any_fails_over_to_reachable_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = listener.local_addr().unwrap();
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let (_stream, connected) =
            connect_tcp_any([closed_addr, live_addr], Duration::from_secs(3))
                .await
                .unwrap();
        assert_eq!(connected, live_addr);
        assert!(connect_tcp_any([closed_addr], Duration::from_secs(1))
            .await
            .is_err());
    }
}
