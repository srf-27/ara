<p align="right">
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <img src="docs/assets/ara-emblem.svg" width="76" height="76" alt="Ara">
</p>

<h1 align="center">Ara</h1>

<p align="center">
  Pure-Rust overlay networking and multi-stream peer-to-peer file transfer built for weak networks.
</p>

<p align="center">
  <a href="https://github.com/srf-27/ara/actions/workflows/ci.yml"><img src="https://github.com/srf-27/ara/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/srf-27/ara/releases/latest"><img src="https://img.shields.io/github/v/release/srf-27/ara" alt="Release"></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-006e61" alt="License"></a>
  <a href="https://srf-27.github.io/ara/"><img src="https://img.shields.io/badge/Live%20Demo-WebAssembly-38bdf8" alt="Live Demo"></a>
</p>

---

## Architecture & Live Demo

Explore the interactive `eframe + egui` workbench, demo terminal, deployment guide, and release changelog directly in your browser: **[https://srf-27.github.io/ara/](https://srf-27.github.io/ara/)**

```text
  +-------------+      +------------+
  | ara-desktop |      | ara-client |
  | (egui GUI)  |      |   (CLI)    |
  +------+------+      +-----+------+
         |    local IPC      |
         +--------+----------+
                  v
         +-----------------+          +------------------+
         |   ara-client    +--------->|   ara-control    |
         |  shared daemon  |  HTTPS   | snapshots & keys |
         +--------+--------+          +------------------+
                  |
                  +--> 1. Direct mTLS 1.3 QUIC
                  +--> 2. Encrypted UDP Relay (ara-relayd)
                  +--> 3. Cross-Region Dual Relay (R1 -> R2)
                  +--> 4. TCP 443 Transparent Bridge (ara-tcp-bridge)
```

---

## 30-Second Quick Start

### 1. Download

Grab the latest binaries from [GitHub Releases](https://github.com/srf-27/ara/releases/latest):

| Platform | Package | Contents |
| --- | --- | --- |
| Windows x86_64 | `ara-vX.Y.Z-windows-x86_64-setup.exe` | Per-user installer (no UAC by default, optional `PATH` setup, bundled signed Wintun `0.14.1`) |
| Linux x86_64 | `ara-vX.Y.Z-linux-x86_64.tar.gz` | Client archive (`ara-desktop` + `ara-client`, `glibc >= 2.35`) |
| Linux x86_64 | `ara-vX.Y.Z-server-linux-x86_64.tar.gz` | Server GNU archive (`ara-control` + `ara-relayd` + `ara-tcp-bridge`, `glibc >= 2.35`) |
| Linux x86_64 musl | `ara-vX.Y.Z-server-linux-x86_64-musl.tar.gz` | Static server archive (no glibc dependency) |
| Linux ARM64 musl | `ara-vX.Y.Z-server-linux-aarch64-musl.tar.gz` | Static ARM64 server archive (no glibc dependency) |

### 2. Connect with a Single-Line Passkey (`arakey1_...`)

Ask your server operator for a single-line `arakey1_...` enrollment passkey. Neither the desktop app nor the CLI writes passkey files to disk.

Operators can also issue a credential without server details using `ara-control passkey create --credential-only`, producing a compact 44-character 128-bit `arakey-auth-...` token. For `arakey-auth-...`, obtain the HTTPS server URL and trusted authority ID separately. Enter both in desktop settings or pass `--control-url` and `--authority-peer-id` alongside `--auth-key-stdin`.

**Desktop**

Launch `ara-desktop`, paste the single-line `arakey1_...` token into the launcher box, and click **Connect**.

**CLI (headless or alongside the desktop app)**

```bash
# Enroll via stdin so secrets stay out of argv and disk
printf '%s\n' "$ARA_PASSKEY" | ara-client up --auth-key-stdin

# Inspect the shared daemon (auto-discovered, no PID flag needed)
ara-client status
ara-client ping "$PEER_ID_OR_VIP"
ara-client send "$PEER_ID_OR_VIP" ./file.bin --wait
# Multiple concrete files are supported (folders are rejected):
ara-client send "$PEER_ID_OR_VIP" ./a.bin ./b.bin --wait
```

---

## Components & Capabilities

| Binary | Role | Highlights |
| --- | --- | --- |
| `ara-desktop` | Native desktop UI | Zero-WebView `eframe + egui`, live ZH/EN switch, light/dark themes, click-to-copy, zero-cert Windows per-app routing (`LanOnly` / `PreferExit` / `StrictExit`) & opt-in Exit NAT, multi-NIC direct UDP & safe Wintun-disable fallback, UI-bound shared daemon lifecycle, Ed25519-signed self-updates, 1,024+ peer virtualized table |
| `ara-client` | Shared daemon & CLI | Auto-discovered local IPC kernel for desktop + CLI, `status`, `ping`, `netcheck`, `transfers`, `file-grant`, `lan-discovery`, `app-routes` (Windows `LanOnly`/`PreferExit`/`StrictExit` + Linux `cgroup v2 + nftables` `LanOnly`/`StrictExit` with `postrouting` SNAT; `PreferExit` is Windows-only), `update`, headless `--allow-exit` VPS exit node, automatic recovery across transient UDP errors & exit reconnect, resumable concrete single/multi-file SHA-256 transfers (folders rejected) |
| `ara-control` | Control plane | Embedded SQLite WAL persistence (no external database), device enrollment, 6-digit room codes, Ed25519-signed snapshots, file ACLs, single-line `arakey1_...` / `arakey-auth-...` passkey issuance, `device list/revoke` |
| `ara-relayd` | UDP relay | Dynamic encrypted UDP forwarding with optional cross-region dual-hop (`R1 -> R2`) |
| `ara-tcp-bridge` | TCP 443 bridge | Paired transparent byte bridge for networks that block UDP/QUIC (does not terminate business TLS) |

---

## Self-Hosting (Brief Entry)

Start an HTTPS control plane and mint a single-line bootstrap passkey into an owner-only file:

```bash
export ARA_CONTROL_DB_PATH="/var/lib/ara/control.db"
export ARA_CONTROL_AUTHORITY_SEED_HEX="<64-hex>"
export ARA_CONTROL_HMAC_SECRET_HEX="<different-64-hex>"
export ARA_CONTROL_ADMIN_TOKEN="<random-admin-token>"
export ARA_CONTROL_METRICS_TOKEN="<different-random-token>"
./ara-control \
  --tls-self-signed \
  --bind 0.0.0.0:8443 \
  --tls-san ctrl.example.com \
  --public-url https://ctrl.example.com:8443 \
  --bootstrap-passkey-file /etc/ara/bootstrap.arakey
```

Issue additional single-line `arakey1_...` tokens on demand over loopback or an SSH tunnel, and start a dynamic UDP relay:

Replace the placeholders and persist the seeds, HMAC secret and two independent random tokens. In the operator shell use the same ARA_CONTROL_ADMIN_TOKEN and set ARA_AUTHORITY_PEER_ID from authority_peer_id in the trusted startup log. For revocation set KEY_ID from the list.

```bash
./ara-control passkey create \
  --control-url https://127.0.0.1:8443 \
  --authority-peer-id "$ARA_AUTHORITY_PEER_ID" \
  --once
./ara-control passkey list --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID"
# ./ara-control passkey revoke --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID" --key-id "$KEY_ID"
./ara-control device list --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID"
# ./ara-control device revoke --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID" --peer-id "$PEER_ID"

./ara-relayd --dynamic \
  --bind 0.0.0.0:51820 \
  --control-bind 127.0.0.1:19001 \
  --admin-key-file /etc/ara/relay-admin.key
```

For single-node Linux Docker deployment, embedded SQLite backup/restore, headless VPS exit nodes (`ara-client daemon --allow-exit`), cross-region dual-hop relays, TCP 443 bridging, Windows and Linux (`cgroup v2 + nftables`) per-app exit routing, controlled per-room LAN discovery, Ed25519-signed self-updates, and building from source (`Rust 1.95.0`), see **[docs/guide.md](docs/guide.md)**.

---

## Acknowledgements

Built with and inspired by [egui / eframe](https://github.com/emilk/egui), [Quinn](https://github.com/quinn-rs/quinn), [Rustls](https://github.com/rustls/rustls), [Tokio](https://tokio.rs/), [smoltcp](https://github.com/smoltcp-rs/smoltcp), [tun-rs](https://github.com/tun-rs/tun-rs), [tray-icon](https://github.com/tauri-apps/tray-icon), and [Tailscale](https://github.com/tailscale/tailscale).

## License

Dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE).
