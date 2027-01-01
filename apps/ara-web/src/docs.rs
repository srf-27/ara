//! Deployment & access guide and desktop-parity About page for `ara-web`.

use egui::{
    Align, Align2, Color32, CursorIcon, Layout, Rect, RichText, Sense, Stroke, Ui, pos2, vec2,
};

use crate::i18n::Lang;
use crate::logo::paint_emblem;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DocChapter {
    QuickStart,
    Cli,
    Server,
    Relay,
    Build,
}

impl DocChapter {
    pub(crate) const ALL: [Self; 5] = [
        Self::QuickStart,
        Self::Cli,
        Self::Server,
        Self::Relay,
        Self::Build,
    ];

    pub(crate) const fn title(self, lang: Lang) -> &'static str {
        match (lang, self) {
            (Lang::Zh, Self::QuickStart) => "1. 客户端快速上手",
            (Lang::Zh, Self::Cli) => "2. 共享 CLI 与多流传输",
            (Lang::Zh, Self::Server) => "3. 服务端与通行密钥",
            (Lang::Zh, Self::Relay) => "4. 中继、443 桥接与 systemd",
            (Lang::Zh, Self::Build) => "5. 源码编译与排障",
            (Lang::En, Self::QuickStart) => "1. Client Quick Start",
            (Lang::En, Self::Cli) => "2. Shared CLI & Transfers",
            (Lang::En, Self::Server) => "3. Server & Passkeys",
            (Lang::En, Self::Relay) => "4. Relay, 443 Bridge & systemd",
            (Lang::En, Self::Build) => "5. Source Build & Diagnostics",
        }
    }

    pub(crate) const fn index(self) -> usize {
        match self {
            Self::QuickStart => 0,
            Self::Cli => 1,
            Self::Server => 2,
            Self::Relay => 3,
            Self::Build => 4,
        }
    }
}

/// Renders `visible_text` and pops `popup_text` directly above it on hover (or tap on touch screens).
pub(crate) fn hover_easter_label(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    visible_text: &str,
    popup_text: &str,
    color: Color32,
) {
    let id = ui.scope_id().with(id_salt);
    let mut tapped = ui.ctx().data(|d| d.get_temp::<bool>(id).unwrap_or(false));
    let resp = ui
        .add(
            egui::Label::new(RichText::new(visible_text).strong().color(color))
                .sense(Sense::click()),
        )
        .on_hover_cursor(CursorIcon::Help);
    if resp.clicked() {
        tapped = !tapped;
        ui.ctx().data_mut(|d| d.insert_temp(id, tapped));
    } else if !resp.hovered() && ui.input(|i| i.pointer.any_pressed()) {
        // Dismiss tap-opened tooltip on next outside press.
        tapped = false;
        ui.ctx().data_mut(|d| d.insert_temp(id, false));
    }

    if ui.is_rect_visible(resp.rect) {
        let p = ui.painter();
        let y = resp.rect.bottom() - 1.0;
        let line_color = ui.visuals().weak_text_color().linear_multiply(0.7);
        let mut x = resp.rect.left();
        while x < resp.rect.right() {
            let x2 = (x + 2.5).min(resp.rect.right());
            p.line_segment([pos2(x, y), pos2(x2, y)], Stroke::new(1.0, line_color));
            x += 5.0;
        }
    }

    if resp.hovered() || tapped {
        let bounds = ui.input(|i| i.viewport_rect());
        let x = resp.rect.center().x.clamp(
            bounds.left() + 34.0,
            (bounds.right() - 34.0).max(bounds.left() + 34.0),
        );
        let y = (resp.rect.top() - 5.0).max(bounds.top() + 26.0);
        egui::Area::new(id.with("pop"))
            .order(egui::Order::Tooltip)
            .pivot(Align2::CENTER_BOTTOM)
            .fixed_pos(pos2(x, y))
            .interactable(false)
            .show(ui.ctx(), |ui| {
                egui::Frame::popup(ui.style())
                    .corner_radius(5.0)
                    .inner_margin(egui::Margin::symmetric(8, 3))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(popup_text)
                                .strong()
                                .color(Color32::from_rgb(56, 189, 248)),
                        );
                    });
            });
    }
}

pub(crate) fn docs_page(
    ui: &mut Ui,
    chapter: &mut DocChapter,
    drawer_open: &mut bool,
    pull_progress: f32,
    drawer_bounds: Option<Rect>,
    lang: Lang,
    content_w: f32,
) -> bool {
    let mut chapter_changed = false;
    let avail = ui.available_width().floor().min(content_w).max(120.0);
    if avail >= 720.0 {
        *drawer_open = false;
        let nav_w = 216.0;
        let gap = 12.0;
        let nav_frame = egui::Frame::group(ui.style()).inner_margin(egui::Margin::same(10));
        let body_frame = egui::Frame::group(ui.style()).inner_margin(egui::Margin::same(14));
        let nav_inner = (nav_w - nav_frame.total_margin().sum().x)
            .floor()
            .max(100.0);
        let body_inner = (avail - nav_w - gap - body_frame.total_margin().sum().x)
            .floor()
            .max(140.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            nav_frame.show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.set_width(nav_inner);
                    ui.set_max_width(nav_inner);
                    ui.strong(lang.tr("教程目录", "Guide Chapters"));
                    ui.add_space(6.0);
                    for ch in DocChapter::ALL {
                        let selected = *chapter == ch;
                        let btn = egui::Button::selectable(selected, ch.title(lang))
                            .wrap()
                            .min_size(vec2(nav_inner, 28.0));
                        if ui.add(btn).clicked() && !selected {
                            *chapter = ch;
                            chapter_changed = true;
                        }
                    }
                });
            });
            body_frame.show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.set_width(body_inner);
                    ui.set_max_width(body_inner);
                    if render_chapter(ui, chapter, lang, body_inner, 0.0, false) {
                        chapter_changed = true;
                    }
                });
            });
        });
    } else {
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                let w = ui.available_width().floor().max(80.0);
                ui.set_width(w);
                ui.set_max_width(w);
                ui.horizontal(|ui| {
                    let toggle_lbl = format!("☰ {}", lang.tr("教程目录", "Chapters"));
                    if ui
                        .add(egui::Button::selectable(*drawer_open, toggle_lbl))
                        .clicked()
                    {
                        *drawer_open = !*drawer_open;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} / {}",
                                chapter.index() + 1,
                                DocChapter::ALL.len()
                            ))
                            .weak(),
                        );
                    });
                });
                if *drawer_open && drawer_bounds.is_none() {
                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(4.0);
                    for ch in DocChapter::ALL {
                        let selected = *chapter == ch;
                        if ui
                            .add(
                                egui::Button::selectable(selected, ch.title(lang))
                                    .wrap()
                                    .min_size(vec2(w, 28.0)),
                            )
                            .clicked()
                        {
                            if !selected {
                                *chapter = ch;
                                chapter_changed = true;
                            }
                            *drawer_open = false;
                        }
                    }
                }
            });

        if *drawer_open && let Some(bounds) = drawer_bounds {
            let dark = ui.visuals().dark_mode;
            let scrim = Color32::from_black_alpha(if dark { 120 } else { 70 });
            let panel_fill = ui.visuals().panel_fill;
            let border = ui.visuals().widgets.noninteractive.bg_stroke;
            let drawer_w = (bounds.width() * 0.78)
                .clamp(210.0, 280.0)
                .min((bounds.width() - 24.0).max(160.0));
            let drawer_rect =
                Rect::from_min_size(bounds.left_top(), vec2(drawer_w, bounds.height()));
            let mut close_drawer = false;
            egui::Area::new(egui::Id::unique("ara_web_doc_drawer"))
                .order(egui::Order::Foreground)
                .fixed_pos(bounds.left_top())
                .show(ui.ctx(), |ui| {
                    let (bg_rect, _) = ui.allocate_exact_size(bounds.size(), Sense::click());
                    let p = ui.painter();
                    p.rect_filled(bg_rect, 0.0, scrim);
                    p.rect_filled(drawer_rect, 0.0, panel_fill);
                    p.line_segment(
                        [drawer_rect.right_top(), drawer_rect.right_bottom()],
                        border,
                    );

                    ui.scope_builder(egui::UiBuilder::new().max_rect(drawer_rect), |ui| {
                        egui::Frame::new()
                            .inner_margin(egui::Margin::same(12))
                            .show(ui, |ui| {
                                let inner_w = (drawer_w - 24.0).floor().max(120.0);
                                ui.set_width(inner_w);
                                ui.set_max_width(inner_w);
                                ui.horizontal(|ui| {
                                    ui.strong(
                                        RichText::new(lang.tr("教程目录", "Guide Chapters"))
                                            .size(15.0),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.button("✕").clicked() {
                                            close_drawer = true;
                                        }
                                    });
                                });
                                ui.add_space(6.0);
                                ui.separator();
                                ui.add_space(6.0);
                                ui.spacing_mut().item_spacing.y = 4.0;
                                for ch in DocChapter::ALL {
                                    let selected = *chapter == ch;
                                    if ui
                                        .add(
                                            egui::Button::selectable(selected, ch.title(lang))
                                                .wrap()
                                                .min_size(vec2(inner_w, 32.0)),
                                        )
                                        .clicked()
                                    {
                                        if !selected {
                                            *chapter = ch;
                                            chapter_changed = true;
                                        }
                                        close_drawer = true;
                                    }
                                }
                            });
                    });

                    let backdrop_click = ui.input(|i| {
                        i.pointer.primary_clicked()
                            && i.pointer.interact_pos().is_some_and(|pos| {
                                bounds.contains(pos) && !drawer_rect.contains(pos)
                            })
                    });
                    if backdrop_click {
                        close_drawer = true;
                    }
                });
            if close_drawer {
                *drawer_open = false;
            }
        }

        ui.add_space(8.0);
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                let w = ui.available_width().floor().max(80.0);
                ui.set_width(w);
                ui.set_max_width(w);
                if render_chapter(ui, chapter, lang, w, pull_progress, drawer_bounds.is_some()) {
                    chapter_changed = true;
                }
            });
    }
    chapter_changed
}

fn render_chapter(
    ui: &mut Ui,
    chapter: &mut DocChapter,
    lang: Lang,
    inner_w: f32,
    pull_progress: f32,
    show_pull_hint: bool,
) -> bool {
    let mut chapter_changed = false;
    let cur = *chapter;
    ui.heading(cur.title(lang));
    ui.add_space(4.0);

    match cur {
        DocChapter::QuickStart => {
            doc_p(
                ui,
                lang.tr(
                    "面向 Windows x86_64（当前用户安装器默认免 UAC，内置官方签名 Wintun 0.14.1）与 Linux x86_64（官方客户端包要求 glibc >= 2.35）：安装客户端、粘贴单行 arakey1_... 通行密钥并启动桌面端或无头守护进程。",
                    "For Windows x86_64 (per-user installer, no UAC by default, bundled signed Wintun 0.14.1) and Linux x86_64 (official client archive requires glibc >= 2.35): install binaries, enroll with a single-line arakey1_... token, and launch desktop or headless daemon.",
                ),
            );
            doc_h2(ui, lang.tr("1. 下载与安装客户端", "1. Download & Install"));
            doc_p(
                ui,
                lang.tr(
                    "Windows 用户下载并运行 ara-vX.Y.Z-windows-x86_64-setup.exe（默认当前用户免 UAC，可选加入 PATH）；Linux 用户安装如下：",
                    "Windows users run ara-vX.Y.Z-windows-x86_64-setup.exe (per-user, no UAC by default, optional PATH setup); on Linux:",
                ),
            );
            code_block_copy(
                ui,
                "doc_qs_install",
                &format!(
                    "sudo apt update && sudo apt install -y ca-certificates curl\n\
tar -xzf ara-v{VERSION}-linux-x86_64.tar.gz\n\
cd ara-v{VERSION}-linux-x86_64\n\
sudo install -m 0755 ara-client ara-desktop /usr/local/bin/\n\
ara-client --version"
                ),
                lang,
                inner_w,
            );
            doc_h2(
                ui,
                lang.tr(
                    "2. 粘贴单行 arakey1_... 并接入",
                    "2. Enroll with arakey1_...",
                ),
            );
            doc_p(
                ui,
                lang.tr(
                    "桌面用户启动 ara-desktop 后直接粘贴单行 arakey1_... 即可；无桌面 Linux 服务器通过标准输入管道接入，零密钥文件落盘。",
                    "Desktop users launch ara-desktop and paste the single-line arakey1_... token; headless Linux hosts pipe it via stdin with zero key files written to disk.",
                ),
            );
            code_block_copy(
                ui,
                "doc_qs_up",
                "# 桌面端（自动挂载当前用户的共享 ara-client daemon）\n\
ara-desktop\n\
\n\
# 无桌面 CLI 接入（推荐 --auth-key-stdin）\n\
printf '%s\\n' \"$ARA_PASSKEY\" | ara-client up --auth-key-stdin",
                lang,
                inner_w,
            );
            doc_h2(
                ui,
                lang.tr("3. 共享内核 IPC 路径与交互", "3. IPC Socket & UX"),
            );
            doc_p(
                ui,
                lang.tr(
                    "Linux 下优先使用 /run/ara/<uid>/control.sock（权限 0700），回退到 $XDG_STATE_HOME/ara/control.sock（~/.local/state/ara/control.sock）。",
                    "On Linux, Ara prefers /run/ara/<uid>/control.sock (mode 0700), falling back to $XDG_STATE_HOME/ara/control.sock (~/.local/state/ara/control.sock).",
                ),
            );
            doc_p(
                ui,
                lang.tr(
                    "文件名、房间码、节点 ID、虚拟 IP 与地址均支持点击即复制；彻底退出桌面端即自动停止本机共享内核（隐藏到托盘或迷你条时继续运行）。",
                    "Click file names, IDs, room codes, and IPs to copy. Exiting the desktop app stops the local daemon (hiding to tray/mini-bar keeps it running).",
                ),
            );
            doc_p(
                ui,
                lang.tr(
                    "若使用 ara-control passkey create --credential-only 签发的 44 字符 128 位 arakey-auth-... 凭证，请另行填入控制面 HTTPS 地址与签发方公钥标识。",
                    "For compact 44-char 128-bit arakey-auth-... tokens minted with --credential-only, supply the HTTPS control URL and authority ID separately.",
                ),
            );
        }
        DocChapter::Cli => {
            doc_p(
                ui,
                lang.tr(
                    "ara-client CLI 与桌面端共享同一个本地守护进程，无需手填 --daemon-pid 即可实时查看房间状态、探测延迟并发起多流文件传输。",
                    "ara-client CLI shares the local daemon kernel with ara-desktop without passing --daemon-pid.",
                ),
            );
            doc_h2(
                ui,
                lang.tr("状态、RTT 与网络检测", "Status, Ping & Netcheck"),
            );
            code_block_copy(
                ui,
                "doc_cli_probe",
                "# 查看房间与成员状态（默认脱敏房间码）\n\
ara-client status\n\
ara-client status --reveal\n\
ara-client status --redacted\n\
\n\
# 探测指定节点端到端 RTT\n\
ara-client ping \"$PEER_ID_OR_VIP\" --count 3\n\
\n\
# 检测本机网卡、控制面 HTTPS 与中继反射地址\n\
ara-client netcheck --control-url https://ctrl.example.com:8443 --authority-peer-id \"$ARA_AUTHORITY_PEER_ID\"",
                lang,
                inner_w,
            );
            doc_h2(
                ui,
                lang.tr(
                    "多流传输、授权、分流与自更新",
                    "Transfers, Grants, Split Routing & Updates",
                ),
            );
            doc_p(
                ui,
                lang.tr(
                    "支持 4–8 条 QUIC 并发流、断点续传、SHA-256 校验与默认拒绝授权；仅接受具体单/多文件（拒绝文件夹传输与符号链接）。按程序出口分流支持 Windows（LanOnly / PreferExit / StrictExit）与 Linux（cgroup v2 + nftables，仅 LanOnly 与 StrictExit，含 postrouting SNAT）。",
                    "Uses 4–8 parallel QUIC lanes, resume, SHA-256 verification, and fail-closed grants; concrete single/multi-file only (folders & symlinks rejected). Per-app exit routing works on Windows (LanOnly / PreferExit / StrictExit) and Linux (cgroup v2 + nftables, LanOnly & StrictExit only, with postrouting SNAT).",
                ),
            );
            code_block_copy(
                ui,
                "doc_cli_send",
                "# 发送具体单/多文件（拒绝文件夹）\n\
ara-client send \"$PEER_ID_OR_VIP\" ./a.bin ./b.bin --wait --timeout-secs 300\n\
ara-client transfers\n\
\n\
# 房主管理文件接收授权（默认拒绝）\n\
ara-client file-grant --all-current-members --allow --ttl-secs 3600\n\
\n\
# 受控每房间 IPv4 UDP 局域网发现（默认关闭，退房自动关闭）\n\
ara-client lan-discovery --enable\n\
\n\
# 按程序出口分流（Windows / Linux，出口端须以 --allow-exit 启动）\n\
ara-client app-routes --mode strict-exit --exit-peer 10.100.0.2 /absolute/path/to/app\n\
\n\
# Ed25519 签名自更新检查与应用\n\
ara-client update check\n\
ara-client update apply",
                lang,
                inner_w,
            );
            doc_h2(ui, lang.tr("多实例隔离", "Multi-Instance Isolation"));
            doc_p(
                ui,
                lang.tr(
                    "同机隔离测试多个客户端实例时，可显式传入 --daemon-pid、--socket-path 或 --state-dir。",
                    "For isolated multi-instance runs on Linux, pass --daemon-pid, --socket-path, or --state-dir.",
                ),
            );
        }
        DocChapter::Server => {
            doc_p(
                ui,
                lang.tr(
                    "在 Linux 服务器上部署 ara-control 控制面。通行密钥仅由 ara-control 签发，客户端不提供创建/管理通行密钥界面。",
                    "Deploy ara-control on a Linux server. Passkeys are minted solely by ara-control for server enrollment.",
                ),
            );
            doc_h2(
                ui,
                lang.tr("1. 安装服务端包与防火墙", "1. Install Server & UFW Rules"),
            );
            doc_p(
                ui,
                lang.tr(
                    "除了下方 GNU 包（glibc >= 2.35），发行页还提供无 glibc 依赖的静态包：server-linux-x86_64-musl.tar.gz 与 server-linux-aarch64-musl.tar.gz。单机容器部署可用 deploy/control/init-single-node.sh 与 sqlite3 .backup 在线热备。",
                    "Alongside the GNU archive below (glibc >= 2.35), Releases also ship static server-linux-x86_64-musl.tar.gz and server-linux-aarch64-musl.tar.gz. Single-node Docker Compose lives in deploy/control/init-single-node.sh with sqlite3 .backup online snapshots.",
                ),
            );
            code_block_copy(
                ui,
                "doc_srv_ufw",
                &format!(
                    "tar -xzf ara-v{VERSION}-server-linux-x86_64.tar.gz\n\
cd ara-v{VERSION}-server-linux-x86_64\n\
sudo install -m 0755 ara-control ara-relayd ara-tcp-bridge /usr/local/bin/\n\
sudo mkdir -p /etc/ara\n\
sudo ufw allow 8443/tcp && sudo ufw allow 51820/udp && sudo ufw allow 443/tcp"
                ),
                lang,
                inner_w,
            );
            doc_p(
                ui,
                lang.tr(
                    "如需在 Linux VPS 上兼作房间出口节点，可额外以无头模式运行 ara-client daemon --allow-exit（默认关闭，仅放行公网地址，始终拦截内网/环回/云元数据）。",
                    "To act as a headless room exit node on a Linux VPS, run ara-client daemon --allow-exit (off by default, public destinations only, blocks RFC1918/loopback/metadata).",
                ),
            );
            doc_h2(
                ui,
                lang.tr("2. 启动 HTTPS 控制面", "2. Start HTTPS Control Plane"),
            );
            code_block_copy(
                ui,
                "doc_srv_run",
                "export ARA_CONTROL_DB_PATH=\"/var/lib/ara/control.db\"\n\
export ARA_CONTROL_AUTHORITY_SEED_HEX=\"<64-hex>\"\n\
export ARA_CONTROL_HMAC_SECRET_HEX=\"<64-hex>\"\n\
\n\
export ARA_CONTROL_ADMIN_TOKEN=\"<random-admin-token>\"\n\
export ARA_CONTROL_METRICS_TOKEN=\"<different-random-token>\"\n\
ara-control \\\n\
  --tls-self-signed \\\n\
  --bind 0.0.0.0:8443 \\\n\
  --tls-san ctrl.example.com \\\n\
  --public-url https://ctrl.example.com:8443 \\\n\
  --bootstrap-passkey-file /etc/ara/bootstrap.arakey \\\n\
  --relay-udp-endpoint \"$PUBLIC_IP\":51820 \\\n\
  --relay-control-addr 127.0.0.1:19001 \\\n\
  --relay-admin-key-file /etc/ara/relay-admin.key",
                lang,
                inner_w,
            );
            doc_p(
                ui,
                lang.tr(
                    "先替换占位值并设置 PUBLIC_IP，持久保存 SQLite 数据库和密钥配置。管理终端使用相同的 ARA_CONTROL_ADMIN_TOKEN，ARA_AUTHORITY_PEER_ID 取自可信启动日志。内置 SQLite WAL 无需外部数据库或独立迁移命令。引导密钥默认 24 小时有效、单次使用，仅向属主只读文件写入纯单行 arakey1_... 字符串，且不写入日志。",
                    "Replace placeholders, set PUBLIC_IP, and persist the SQLite database and secrets. Use the same ARA_CONTROL_ADMIN_TOKEN in the operator shell and set ARA_AUTHORITY_PEER_ID from trusted startup logs. Embedded SQLite WAL needs no external database or separate migrate command. Bootstrap keys default to 24h single-use, write a pure single-line arakey1_... token to an owner-only file, and are never logged.",
                ),
            );
            doc_h2(
                ui,
                lang.tr("3. 按需签发新通行密钥", "3. Mint On-Demand Passkeys"),
            );
            code_block_copy(
                ui,
                "doc_srv_pk",
                "ara-control passkey create \\\n\
  --control-url https://127.0.0.1:8443 \\\n\
  --authority-peer-id \"$ARA_AUTHORITY_PEER_ID\" \\\n\
  --label node-peer \\\n\
  --ttl-secs 86400 \\\n\
  --once\n\
# 如需分离服务器信息，可追加 --credential-only 生成 arakey-auth-...\n\
ara-control passkey list --control-url https://127.0.0.1:8443 --authority-peer-id \"$ARA_AUTHORITY_PEER_ID\"\n\
# ara-control passkey revoke --control-url https://127.0.0.1:8443 --authority-peer-id \"$ARA_AUTHORITY_PEER_ID\" --key-id \"$KEY_ID\"\n\
ara-control device list --control-url https://127.0.0.1:8443 --authority-peer-id \"$ARA_AUTHORITY_PEER_ID\"\n\
# ara-control device revoke --control-url https://127.0.0.1:8443 --authority-peer-id \"$ARA_AUTHORITY_PEER_ID\" --peer-id \"$PEER_ID\"",
                lang,
                inner_w,
            );
        }
        DocChapter::Relay => {
            doc_p(
                ui,
                lang.tr(
                    "数据面四级降级：mTLS 1.3 QUIC 直连 → ara-relayd UDP 中继 → 跨区双跳 R1 → R2 → ara-tcp-bridge TCP 443 透明桥接。",
                    "4-tier fallback: Direct mTLS 1.3 QUIC → ara-relayd UDP → R1 → R2 Dual-Hop → ara-tcp-bridge TCP 443.",
                ),
            );
            doc_h2(
                ui,
                lang.tr("1. UDP 动态中继与跨区双跳", "1. Dynamic & Dual-Hop Relay"),
            );
            code_block_copy(
                ui,
                "doc_rel_udp",
                "# 单节点动态 UDP 中继\n\
ara-relayd --dynamic \\\n\
  --bind 0.0.0.0:51820 \\\n\
  --control-bind 127.0.0.1:19001 \\\n\
  --admin-key-file /etc/ara/relay-admin.key\n\
\n\
# 跨区双跳入口节点（R1 -> R2）\n\
ara-relayd --dynamic \\\n\
  --bind 0.0.0.0:51820 \\\n\
  --control-bind 127.0.0.1:19001 \\\n\
  --admin-key-file /etc/ara/relay-admin.key \\\n\
  --region r1 \\\n\
  --peer-region r2=\"$R2_PUBLIC_IP\":51820",
                lang,
                inner_w,
            );
            doc_h2(
                ui,
                lang.tr(
                    "2. TCP 443 透明桥接与非 root 授权",
                    "2. TCP 443 Bridge (cap_net_bind_service)",
                ),
            );
            code_block_copy(
                ui,
                "doc_rel_tcp",
                "# 允许非 root 进程绑定 443 端口\n\
sudo setcap cap_net_bind_service=+ep /usr/local/bin/ara-tcp-bridge\n\
\n\
ara-tcp-bridge --paired \\\n\
  --bind 0.0.0.0:443 \\\n\
  --ticket-key-file /etc/ara/ticket.key \\\n\
  --write-timeout-secs 3",
                lang,
                inner_w,
            );
            doc_h2(
                ui,
                lang.tr("3. systemd 服务查看", "3. systemd Service Checks"),
            );
            code_block_copy(
                ui,
                "doc_rel_sysd",
                "systemctl --user status ara-client\n\
journalctl --user -u ara-client -f",
                lang,
                inner_w,
            );
            doc_p(
                ui,
                lang.tr(
                    "客户端如需在 UDP 被封锁的环境下强制走桥接，可传 --tcp-bridge-addr 与 --force-tcp-relay。",
                    "Clients can pass --tcp-bridge-addr and --force-tcp-relay when UDP is blocked.",
                ),
            );
        }
        DocChapter::Build => {
            doc_p(
                ui,
                lang.tr(
                    "在 Linux 上使用 Rust 1.95.0（Edition 2024）从源码编译工作区与 .deb 包。",
                    "Build the workspace and .deb archive from source on Linux using Rust 1.95.0.",
                ),
            );
            doc_h2(
                ui,
                lang.tr(
                    "1. 安装系统依赖与工具链",
                    "1. Apt Dependencies & Rust 1.95.0",
                ),
            );
            code_block_copy(
                ui,
                "doc_bld_apt",
                "sudo apt update && sudo apt install -y build-essential pkg-config libssl-dev\n\
rustup toolchain install 1.95.0\n\
cargo +1.95.0 build --workspace --release --locked\n\
cargo +1.95.0 test --workspace --locked",
                lang,
                inner_w,
            );
            doc_h2(
                ui,
                lang.tr("2. 构建并安装 .deb 包", "2. Build & Install .deb"),
            );
            code_block_copy(
                ui,
                "doc_bld_deb",
                "bash deploy/desktop/build_deb.sh target/release dist/ara-suite.deb\n\
sudo apt install -y ./dist/ara-suite.deb",
                lang,
                inner_w,
            );
            doc_h2(ui, lang.tr("3. 常用排障命令", "3. Diagnostics"));
            code_block_copy(
                ui,
                "doc_bld_diag",
                "ip -brief addr show ara0\n\
ss -tunap | grep ara\n\
ara-client netcheck\n\
ara-client status --redacted",
                lang,
                inner_w,
            );
        }
    }

    ui.add_space(12.0);
    ui.separator();
    let idx = cur.index();
    let prev = (idx > 0).then(|| DocChapter::ALL[idx - 1]);
    let next = (idx + 1 < DocChapter::ALL.len()).then(|| DocChapter::ALL[idx + 1]);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
        if let Some(p) = prev
            && ui.button(format!("← {}", p.title(lang))).clicked()
        {
            *chapter = p;
            chapter_changed = true;
        }
        if let Some(n) = next
            && ui.button(format!("{} →", n.title(lang))).clicked()
        {
            *chapter = n;
            chapter_changed = true;
        }
    });
    if show_pull_hint {
        ui.add_space(8.0);
        if let Some(n) = next {
            let progress = pull_progress.clamp(0.0, 1.0);
            let msg = if progress > 0.02 {
                if lang.is_en() {
                    format!("Keep scrolling for next: {}", n.title(lang))
                } else {
                    format!("继续下滑进入下一章：{}", n.title(lang))
                }
            } else if lang.is_en() {
                format!("↓ Scroll down at bottom for next: {}", n.title(lang))
            } else {
                format!("↓ 到底继续下滑进入下一章：{}", n.title(lang))
            };
            ui.add(
                egui::Label::new(
                    RichText::new(msg)
                        .font(egui::FontId::proportional(11.5))
                        .weak(),
                )
                .wrap(),
            );
            if progress > 0.02 {
                let bar_w = inner_w.max(60.0);
                let (rect, _) = ui.allocate_exact_size(vec2(bar_w, 3.0), Sense::hover());
                let p = ui.painter();
                p.rect_filled(rect, 1.5, ui.visuals().faint_bg_color);
                let fill = Rect::from_min_size(rect.min, vec2(bar_w * progress, 3.0));
                p.rect_filled(fill, 1.5, ui.visuals().selection.stroke.color);
            }
        } else {
            ui.label(
                RichText::new(lang.tr("已到最后一章", "End of guide"))
                    .font(egui::FontId::proportional(11.5))
                    .weak(),
            );
        }
    }
    chapter_changed
}

fn doc_h2(ui: &mut Ui, text: &str) {
    ui.add_space(8.0);
    ui.strong(RichText::new(text).size(15.0));
    ui.add_space(2.0);
}

fn doc_p(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).color(ui.visuals().weak_text_color())).wrap());
    ui.add_space(4.0);
}

fn code_block_copy(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    code: &str,
    lang: Lang,
    _avail_w: f32,
) {
    let now = ui.input(|i| i.time);
    let id = ui.scope_id().with(id_salt);
    let until = ui.ctx().data(|d| d.get_temp::<f64>(id).unwrap_or(-10.0));
    let copied = now < until;
    let dark = ui.visuals().dark_mode;
    let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
    let header_fill = if dark {
        Color32::from_rgb(26, 31, 40)
    } else {
        Color32::from_rgb(233, 237, 244)
    };

    egui::Frame::new()
        .fill(ui.visuals().extreme_bg_color)
        .stroke(stroke)
        .corner_radius(6.0)
        .inner_margin(egui::Margin::ZERO)
        .show(ui, |ui| {
            let w = ui.available_width().floor().max(80.0);
            ui.set_width(w);
            ui.set_max_width(w);
            ui.spacing_mut().item_spacing.y = 0.0;

            egui::Frame::new()
                .fill(header_fill)
                .corner_radius(egui::CornerRadius {
                    nw: 6,
                    ne: 6,
                    sw: 0,
                    se: 0,
                })
                .inner_margin(egui::Margin::symmetric(10, 5))
                .show(ui, |ui| {
                    let hdr_w = (w - 20.0).max(60.0);
                    ui.set_width(hdr_w);
                    ui.set_max_width(hdr_w);
                    ui.horizontal(|ui| {
                        let (dots_rect, _) =
                            ui.allocate_exact_size(vec2(42.0, 12.0), Sense::hover());
                        let cy = dots_rect.center().y;
                        let p = ui.painter();
                        for (idx, col) in [
                            Color32::from_rgb(255, 95, 86),
                            Color32::from_rgb(255, 189, 46),
                            Color32::from_rgb(39, 201, 63),
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            p.circle_filled(
                                pos2(dots_rect.left() + 5.5 + idx as f32 * 14.0, cy),
                                4.5,
                                col,
                            );
                        }
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("bash")
                                .font(egui::FontId::monospace(11.5))
                                .weak(),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let lbl = if copied {
                                format!("✓ {}", lang.tr("已复制", "Copied"))
                            } else {
                                lang.tr("复制", "Copy").to_owned()
                            };
                            let fg = if copied {
                                Color32::from_rgb(52, 211, 153)
                            } else {
                                ui.visuals().text_color()
                            };
                            if ui
                                .small_button(RichText::new(lbl).color(fg))
                                .on_hover_text(lang.tr("点击复制命令", "Copy commands"))
                                .clicked()
                            {
                                ui.ctx().copy_text(code.to_owned());
                                ui.ctx().data_mut(|d| d.insert_temp(id, now + 1.2));
                            }
                        });
                    });
                });

            let (sep_rect, _) = ui.allocate_exact_size(vec2(w, 1.0), Sense::hover());
            ui.painter()
                .hline(sep_rect.x_range(), sep_rect.center().y, stroke);

            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    let body_w = (w - 20.0).max(60.0);
                    ui.set_width(body_w);
                    ui.set_max_width(body_w);
                    ui.add(
                        egui::Label::new(RichText::new(code).monospace())
                            .wrap()
                            .selectable(true),
                    );
                });
        });
    ui.add_space(4.0);
}

struct ReleaseEntry {
    version: &'static str,
    date: &'static str,
    default_open: bool,
    items_zh: &'static [&'static str],
    items_en: &'static [&'static str],
}

const RELEASES: &[ReleaseEntry] = &[
    ReleaseEntry {
        version: "0.2.12",
        date: "2026-12-31",
        default_open: true,
        items_zh: &[
            "桌面端更新提示改为原生极简弹窗，支持展示更新细则、实时下载/校验/安装进度条、后台更新与失败重试，并可在启动页、关于页与常规配置页随时检查更新。",
            "Windows 发行版精简为仅发布 setup.exe 安装包，移除冗余 SHA256SUMS.txt，保留 Ed25519 签名 manifest.json 并写入逐条更新细则，支持软件内验签后静默升级与自动重启。",
        ],
        items_en: &[
            "Replaced inline desktop update prompts with a minimalist native egui modal featuring per-version release notes, live download/verify/install progress bar, background hide, retry, and manual check buttons in Launcher, About, and General settings.",
            "Streamlined Windows Releases to setup.exe only, dropped redundant SHA256SUMS.txt while keeping Ed25519-signed manifest.json with real changelog notes, and added signed silent setup.exe self-upgrade with automatic relaunch.",
        ],
    },
    ReleaseEntry {
        version: "0.2.11",
        date: "2026-12-31",
        default_open: true,
        items_zh: &[
            "修复 Linux 按程序出口转发：补齐 PreferExit / StrictExit TCP/UDP 转发与 ara0 postrouting SNAT（需 nft_nat）。",
            "修复瞬时 OS UDP 发送/接收错误导致 Quinn 会话永久卡死的问题，仅将 WouldBlock 抛回发送队列。",
            "ExitUdpNat 在重连或路径切换时自动刷新会话槽位，避免回包写入旧/排水会话。",
        ],
        items_en: &[
            "Fixed Linux per-app exit routing: enabled PreferExit / StrictExit TCP/UDP forwarding and ara0 postrouting SNAT (requires nft_nat).",
            "Prevented transient OS UDP send/recv errors from killing Quinn drivers permanently; only WouldBlock propagates on send.",
            "Refreshed active session slots in ExitUdpNat across reconnect/failover so replies never stall on draining sessions.",
        ],
    },
    ReleaseEntry {
        version: "0.2.10",
        date: "2026-12-31",
        default_open: false,
        items_zh: &[
            "Windows 多网卡开启出口分流后，仍可通过其他网卡的直连 IPv4 网段向对端发送 UDP 与打洞包。",
            "恢复上次房间并重新加入后，手动禁用 Wintun 会撤销分流路由与虚拟网卡 DNS 并保持用户态连接，需恢复时点“修复网络”或重新入房。",
        ],
        items_en: &[
            "Windows multi-NIC exit split-tunneling keeps direct IPv4 peer UDP and hole-punch packets on matched on-link interfaces.",
            "Disabling Wintun after rejoining a room revokes split routes and virtual DNS and stays in userspace until repair or rejoin.",
        ],
    },
    ReleaseEntry {
        version: "0.2.9",
        date: "2026-12-30",
        default_open: false,
        items_zh: &[
            "控制面切换为内置 SQLite WAL 持久化（无需外部数据库；旧 PostgreSQL 数据不自动导入），新增单机 Docker Compose 与 sqlite3 .backup 在线热备。",
            "新增免证书 Windows 按应用分流（LanOnly / PreferExit / StrictExit）与可选出口节点 NAT（--allow-exit、0x58/0x59/0x5A 帧）。",
            "文件传输收紧为仅支持具体单/多文件（拒绝文件夹与符号链接），并加固 Wintun 中断后的路由/DNS 回滚。",
        ],
        items_en: &[
            "Switched ara-control to embedded SQLite WAL (no external DB; PostgreSQL data is not auto-imported) with single-node Docker Compose and sqlite3 .backup online backups.",
            "Added zero-cert Windows per-app routing (LanOnly / PreferExit / StrictExit) and opt-in Exit NAT (--allow-exit, 0x58/0x59/0x5A frames).",
            "Restricted transfers to concrete single/multiple files (rejecting folders and symlinks) and hardened Wintun interrupt rollback.",
        ],
    },
    ReleaseEntry {
        version: "0.2.8",
        date: "2026-12-29",
        default_open: false,
        items_zh: &[
            "新增受控每房间 IPv4 UDP 局域网发现（lan-discovery，默认关闭，退房自动关闭，含速率限制）。",
            "新增 Linux x86_64 与 ARM64 静态 musl 服务端发布包（无 glibc 依赖）。",
            "支持多文件传输并发队列（注：v0.2.9 起已收紧为仅接受具体文件，不再支持文件夹传输）。",
        ],
        items_en: &[
            "Added opt-in per-room IPv4 UDP LAN discovery (lan-discovery, off by default, rate-limited, auto-disabled on room leave).",
            "Added static Linux x86_64-musl and aarch64-musl server release archives (no glibc dependency).",
            "Added multi-file transfer queueing (note: v0.2.9+ restricts transfers to concrete files and rejects folders).",
        ],
    },
    ReleaseEntry {
        version: "0.2.7",
        date: "2026-12-28",
        default_open: false,
        items_zh: &[
            "桌面端改为 UI 绑定共享内核生命周期，退出即停守护进程；新增 44 字符 128 位 arakey-auth-... 分离凭证与设备级联撤销。",
            "Windows 安装包内嵌已验证官方签名的 Wintun 0.14.1（wintun.dll），支持按需提权与失败回退。",
            "修复 nftables <= 1.0.8 兼容问题并上线新版 WebAssembly 工作台演示页。",
        ],
        items_en: &[
            "Bound shared daemon lifecycle to desktop exit; added compact 44-char 128-bit arakey-auth-... tokens and cascading device revocation.",
            "Bundled verified signed Wintun 0.14.1 (wintun.dll) in the Windows Inno Setup installer with opt-in elevation.",
            "Fixed nftables <= 1.0.8 compatibility and refreshed the interactive WebAssembly workbench.",
        ],
    },
    ReleaseEntry {
        version: "0.2.6",
        date: "2026-12-26",
        default_open: false,
        items_zh: &[
            "首个统一版本发行（桌面端、共享 CLI、服务端），引入共享本机 IPC 内核、单行 arakey1_... 通行密钥与点击即复制。",
            "新增统一 Ed25519 签名自更新清单 manifest.json、Windows Inno Setup 安装器与 GitHub Pages 在线演示页。",
        ],
        items_en: &[
            "First unified release across desktop, CLI, and server with shared local IPC kernel, single-line arakey1_... passkeys, and click-to-copy UX.",
            "Added unified Ed25519-signed manifest.json self-updates, Windows Inno Setup installer, and GitHub Pages showcase.",
        ],
    },
];

pub(crate) fn changelog_page(ui: &mut Ui, lang: Lang, _content_w: f32) {
    let accent = ui.visuals().selection.stroke.color;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(8.0, 4.0);
        ui.heading(lang.tr("更新日志", "Release Changelog"));
        ui.label(
            RichText::new(format!("v{VERSION}"))
                .monospace()
                .strong()
                .color(accent),
        );
        ui.hyperlink_to(
            lang.tr("GitHub 发行版 ↗", "GitHub Releases ↗"),
            "https://github.com/srf-27/ara/releases",
        );
    });
    ui.add_space(2.0);
    ui.add(
        egui::Label::new(
            RichText::new(lang.tr(
                "按时间倒序展示各正式版本的重点改动，点击版本标题可展开或折叠。",
                "Key changes across official releases in reverse chronological order. Click a version header to expand or collapse.",
            ))
            .color(ui.visuals().weak_text_color()),
        )
        .wrap(),
    );
    ui.add_space(8.0);

    for (idx, rel) in RELEASES.iter().enumerate() {
        let is_latest = idx == 0;
        let tag = format!("v{}", rel.version);
        let tag_url = format!("https://github.com/srf-27/ara/releases/tag/{tag}");
        let header_text = if is_latest {
            format!("{tag}  ·  {}  ({})", rel.date, lang.tr("最新", "Latest"))
        } else {
            format!("{tag}  ·  {}", rel.date)
        };
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(10))
            .show(ui, |ui| {
                let w = ui.available_width().floor().max(100.0);
                ui.set_width(w);
                ui.set_max_width(w);
                egui::CollapsingHeader::new(RichText::new(header_text).strong().color(
                    if is_latest {
                        accent
                    } else {
                        ui.visuals().text_color()
                    },
                ))
                .id_salt(("ara_web_changelog", rel.version))
                .default_open(rel.default_open)
                .show(ui, |ui| {
                    ui.add_space(2.0);
                    let items = if lang.is_en() {
                        rel.items_en
                    } else {
                        rel.items_zh
                    };
                    for item in items {
                        ui.add(egui::Label::new(format!("• {item}")).wrap());
                        ui.add_space(2.0);
                    }
                    ui.add_space(2.0);
                    ui.hyperlink_to(lang.tr("查看发行说明 ↗", "Release ↗"), tag_url);
                });
            });
        ui.add_space(6.0);
    }
}

pub(crate) fn about_page(ui: &mut Ui, lang: Lang, _content_w: f32, releases_url: &str) {
    // Header matching ara-desktop About window
    ui.horizontal(|ui| {
        paint_emblem(ui, 42.0);
        ui.add_space(8.0);
        ui.vertical(|ui| {
            ui.set_max_width(ui.available_width().floor().max(100.0));
            ui.heading("Ara");
            ui.add(
                egui::Label::new(
                    RichText::new(lang.tr(
                        "面向弱网环境的纯 Rust 覆盖网络与点对点多流文件传输套件",
                        "Pure-Rust overlay networking & multi-stream P2P file transfer for weak links",
                    ))
                    .weak(),
                )
                .wrap(),
            );
        });
    });
    ui.add_space(8.0);

    // Metadata grid (stacks vertically on narrow viewports so 320px never overflows)
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            let w = ui.available_width().floor().max(100.0);
            ui.set_width(w);
            ui.set_max_width(w);
            if w >= 340.0 {
                let lbl_w: f32 = 72.0;
                let val_w = (w - lbl_w - 14.0 - 4.0).floor().max(100.0);
                egui::Grid::new("ara_web_about_meta")
                    .num_columns(2)
                    .spacing([14.0, 6.0])
                    .show(ui, |ui| {
                        ui.allocate_ui_with_layout(
                            vec2(lbl_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                ui.set_width(lbl_w);
                                ui.weak(lang.tr("版本", "Version"));
                            },
                        );
                        ui.allocate_ui_with_layout(
                            vec2(val_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                ui.set_width(val_w);
                                ui.set_max_width(val_w);
                                ui.horizontal_wrapped(|ui| {
                                    ui.monospace(format!("v{VERSION}"));
                                    ui.hyperlink_to(
                                        lang.tr("查看发行版 ↗", "Releases ↗"),
                                        releases_url,
                                    );
                                });
                            },
                        );
                        ui.end_row();

                        ui.allocate_ui_with_layout(
                            vec2(lbl_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                ui.set_width(lbl_w);
                                ui.weak(lang.tr("工具链", "Toolchain"));
                            },
                        );
                        ui.allocate_ui_with_layout(
                            vec2(val_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                ui.set_width(val_w);
                                ui.set_max_width(val_w);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new("Rust 1.95.0 (Edition 2024) · egui 0.38.1")
                                            .monospace(),
                                    )
                                    .wrap(),
                                );
                            },
                        );
                        ui.end_row();

                        ui.allocate_ui_with_layout(
                            vec2(lbl_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                ui.set_width(lbl_w);
                                ui.weak(lang.tr("许可证", "License"));
                            },
                        );
                        ui.allocate_ui_with_layout(
                            vec2(val_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                ui.set_width(val_w);
                                ui.set_max_width(val_w);
                                ui.monospace("MIT OR Apache-2.0");
                            },
                        );
                        ui.end_row();
                    });
            } else {
                ui.weak(lang.tr("版本", "Version"));
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(format!("v{VERSION}"));
                    ui.hyperlink_to(lang.tr("查看发行版 ↗", "Releases ↗"), releases_url);
                });
                ui.add_space(4.0);
                ui.weak(lang.tr("工具链", "Toolchain"));
                ui.add(
                    egui::Label::new(
                        RichText::new("Rust 1.95.0 (Edition 2024) · egui 0.38.1").monospace(),
                    )
                    .wrap(),
                );
                ui.add_space(4.0);
                ui.weak(lang.tr("许可证", "License"));
                ui.monospace("MIT OR Apache-2.0");
            }
        });

    ui.add_space(10.0);

    // Special Thanks (matching ara-desktop/src/workbench.rs SPECIAL_THANKS verbatim)
    const SPECIAL_THANKS: &[(&str, &str, &str, &str, &str)] = &[
        (
            "egui",
            "egui / eframe",
            "提供原生即时模式 GUI 框架与官方演示界面设计参考",
            "Native immediate-mode GUI framework and workbench reference",
            "https://github.com/emilk/egui",
        ),
        (
            "tauri",
            "tray-icon & muda",
            "提供 Windows 原生系统托盘图标与右键分段菜单能力",
            "Native Windows system tray icon and context menus",
            "https://github.com/tauri-apps/tray-icon",
        ),
        (
            "tailscale",
            "Tailscale",
            "启发了 Windows 系统托盘状态图标与分段菜单交互",
            "Inspired the tray status icon and segmented menu UX",
            "https://github.com/tailscale/tailscale/blob/main/LICENSE",
        ),
        (
            "quinn",
            "Quinn & Rustls",
            "提供纯 Rust QUIC 多路复用传输与 TLS 1.3 加密底座",
            "Pure-Rust QUIC multiplexing and TLS 1.3 foundation",
            "https://github.com/quinn-rs/quinn",
        ),
        (
            "smoltcp",
            "smoltcp & tun-rs",
            "提供用户态 TCP/IP 协议栈与跨平台虚拟网卡支持",
            "Userspace TCP/IP stack and cross-platform TUN support",
            "https://github.com/smoltcp-rs/smoltcp",
        ),
    ];

    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            let w = ui.available_width().floor().max(100.0);
            ui.set_width(w);
            ui.set_max_width(w);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                let color = ui.visuals().selection.stroke.color;
                if lang.is_en() {
                    ui.label(RichText::new("Repos we ").strong().color(color));
                    hover_easter_label(ui, "about_hover_chao", "learned from", "stole(", color);
                } else {
                    hover_easter_label(ui, "about_hover_chao", "借鉴", "抄(", color);
                    ui.label(RichText::new("的仓库").strong().color(color));
                }
            });
            ui.add_space(6.0);

            for (idx, (icon_kind, name, desc_zh, desc_en, url)) in SPECIAL_THANKS.iter().enumerate()
            {
                if idx > 0 {
                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(4.0);
                }
                let icon_size = if w >= 460.0 { 32.0 } else { 28.0 };
                let text_w = (w - icon_size - 12.0).floor().max(80.0);
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    paint_repo_icon(ui, icon_kind, icon_size);
                    ui.vertical(|ui| {
                        ui.set_width(text_w);
                        ui.set_max_width(text_w);
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.strong(*name);
                        ui.add(
                            egui::Label::new(
                                RichText::new(lang.tr(desc_zh, desc_en))
                                    .color(ui.visuals().weak_text_color()),
                            )
                            .wrap(),
                        );
                        ui.hyperlink_to(lang.tr("GitHub 页面 ↗", "GitHub ↗"), *url);
                    });
                });
            }
        });

    ui.add_space(10.0);

    // Collapsible Licenses & Attributions (all 15 entries matching ara-desktop)
    const LICENSES: &[(&str, &str, &str, &str, &str)] = &[
        (
            "egui / eframe / egui_extras",
            "Copyright © Emil Ernerfeldt",
            "Licensed under the MIT License or Apache License, Version 2.0.",
            "https://github.com/emilk/egui",
            "https://github.com/emilk/egui/blob/main/LICENSE-MIT",
        ),
        (
            "tray-icon & muda",
            "Copyright © Tauri Programme within The Commons Conservancy",
            "Licensed under the MIT License or Apache License, Version 2.0.",
            "https://github.com/tauri-apps/tray-icon",
            "https://github.com/tauri-apps/tray-icon/blob/dev/LICENSE-MIT",
        ),
        (
            "rfd",
            "Copyright © PolyMeilex",
            "Licensed under the MIT License.",
            "https://github.com/PolyMeilex/rfd",
            "https://github.com/PolyMeilex/rfd/blob/master/Cargo.toml",
        ),
        (
            "Quinn",
            "Copyright © Benjamin Saunders, Dirkjan Ochtman, and contributors",
            "Licensed under the MIT License or Apache License, Version 2.0.",
            "https://github.com/quinn-rs/quinn",
            "https://github.com/quinn-rs/quinn/blob/main/README.md",
        ),
        (
            "Rustls",
            "Copyright © Joseph Birr-Pixton and contributors",
            "Licensed under the Apache License, Version 2.0, ISC License, or MIT License.",
            "https://github.com/rustls/rustls",
            "https://github.com/rustls/rustls/blob/main/LICENSE-MIT",
        ),
        (
            "Tokio",
            "Copyright © Tokio Contributors",
            "Licensed under the MIT License.",
            "https://tokio.rs/",
            "https://github.com/tokio-rs/tokio/blob/master/LICENSE",
        ),
        (
            "smoltcp",
            "Copyright © whitequark and contributors",
            "Licensed under the 0-Clause BSD License (0BSD).",
            "https://github.com/smoltcp-rs/smoltcp",
            "https://github.com/smoltcp-rs/smoltcp/blob/main/LICENSE-0BSD.txt",
        ),
        (
            "tun-rs",
            "Copyright © tun-rs Contributors",
            "Licensed under the Apache License, Version 2.0.",
            "https://github.com/tun-rs/tun-rs",
            "https://github.com/tun-rs/tun-rs/blob/main/README.md",
        ),
        (
            "yamux",
            "Copyright © Parity Technologies (UK) Ltd.",
            "Licensed under the MIT License or Apache License, Version 2.0.",
            "https://github.com/libp2p/rust-yamux",
            "https://github.com/libp2p/rust-yamux/blob/master/README.md",
        ),
        (
            "ed25519-dalek",
            "Copyright © Isis Agora Lovecruft & Henry de Valence",
            "Licensed under the BSD-3-Clause License.",
            "https://github.com/dalek-cryptography/curve25519-dalek",
            "https://github.com/dalek-cryptography/curve25519-dalek",
        ),
        (
            "BLAKE3",
            "Copyright © Jack O'Connor and Samuel Neves",
            "Licensed under the CC0 1.0 Universal or Apache License, Version 2.0.",
            "https://github.com/BLAKE3-team/BLAKE3",
            "https://github.com/BLAKE3-team/BLAKE3/blob/master/LICENSE_A2",
        ),
        (
            "Axum",
            "Copyright © Tokio Contributors",
            "Licensed under the MIT License.",
            "https://github.com/tokio-rs/axum",
            "https://github.com/tokio-rs/axum/blob/main/LICENSE",
        ),
        (
            "SQLx",
            "Copyright © LaunchBadge LLC",
            "Licensed under the MIT License or Apache License, Version 2.0.",
            "https://github.com/launchbadge/sqlx",
            "https://github.com/launchbadge/sqlx/blob/main/sqlx-cli/Cargo.toml",
        ),
        (
            "Prost",
            "Copyright © Dan Burkert and Tokio Contributors",
            "Licensed under the Apache License, Version 2.0.",
            "https://github.com/tokio-rs/prost",
            "https://github.com/tokio-rs/prost/blob/master/Cargo.toml",
        ),
        (
            "Tailscale (Tray UX Reference)",
            "Copyright © Tailscale Inc.",
            "Licensed under the BSD-3-Clause License.",
            "https://tailscale.com/docs/reference/tailscale-cli",
            "https://github.com/tailscale/tailscale/blob/main/LICENSE",
        ),
    ];

    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            let w = ui.available_width().floor().max(100.0);
            ui.set_width(w);
            ui.set_max_width(w);
            egui::CollapsingHeader::new(
                RichText::new(lang.tr("许可与版权声明", "Licenses & Attributions"))
                    .strong()
                    .color(ui.visuals().selection.stroke.color),
            )
            .id_salt("ara_web_about_licenses")
            .default_open(false)
            .show(ui, |ui| {
                ui.add_space(4.0);
                let inner_w = ui.available_width().floor().max(100.0);
                let link_slot_w: f32 = if lang.is_en() { 96.0 } else { 118.0 };
                for (idx, (name, copyright, license, site_url, license_url)) in
                    LICENSES.iter().enumerate()
                {
                    if idx > 0 {
                        ui.add_space(6.0);
                        ui.separator();
                        ui.add_space(6.0);
                    }
                    if inner_w >= 480.0 {
                        let col_gap = 16.0;
                        let name_w = (inner_w * 0.30).clamp(145.0, 200.0).floor();
                        let right_w = (inner_w - name_w - col_gap).floor().max(160.0);
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = col_gap;
                            ui.allocate_ui_with_layout(
                                vec2(name_w, 0.0),
                                Layout::top_down(Align::LEFT),
                                |ui| {
                                    ui.set_width(name_w);
                                    ui.set_max_width(name_w);
                                    ui.add(egui::Label::new(RichText::new(*name).strong()).wrap());
                                },
                            );
                            ui.allocate_ui_with_layout(
                                vec2(right_w, 0.0),
                                Layout::top_down(Align::LEFT),
                                |ui| {
                                    ui.set_width(right_w);
                                    ui.set_max_width(right_w);
                                    ui.spacing_mut().item_spacing.y = 3.0;
                                    ui.add(egui::Label::new(*copyright).wrap());
                                    ui.add(egui::Label::new(RichText::new(*license).weak()).wrap());
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing = vec2(8.0, 2.0);
                                        ui.allocate_ui_with_layout(
                                            vec2(link_slot_w.min(right_w), 0.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.hyperlink_to(
                                                    lang.tr("查看来源网站 ↗", "Homepage ↗"),
                                                    *site_url,
                                                );
                                            },
                                        );
                                        ui.hyperlink_to(
                                            lang.tr("查看许可文档 ↗", "License ↗"),
                                            *license_url,
                                        );
                                    });
                                },
                            );
                        });
                    } else {
                        ui.vertical(|ui| {
                            ui.set_width(inner_w);
                            ui.set_max_width(inner_w);
                            ui.spacing_mut().item_spacing.y = 3.0;
                            ui.add(egui::Label::new(RichText::new(*name).strong()).wrap());
                            ui.add(egui::Label::new(*copyright).wrap());
                            ui.add(egui::Label::new(RichText::new(*license).weak()).wrap());
                            if inner_w >= 240.0 {
                                let slot_w = link_slot_w.min((inner_w * 0.48).floor());
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = vec2(8.0, 2.0);
                                    ui.allocate_ui_with_layout(
                                        vec2(slot_w, 0.0),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            ui.hyperlink_to(
                                                lang.tr("查看来源网站 ↗", "Homepage ↗"),
                                                *site_url,
                                            );
                                        },
                                    );
                                    ui.hyperlink_to(
                                        lang.tr("查看许可文档 ↗", "License ↗"),
                                        *license_url,
                                    );
                                });
                            } else {
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = vec2(10.0, 2.0);
                                    ui.hyperlink_to(
                                        lang.tr("查看来源网站 ↗", "Homepage ↗"),
                                        *site_url,
                                    );
                                    ui.hyperlink_to(
                                        lang.tr("查看许可文档 ↗", "License ↗"),
                                        *license_url,
                                    );
                                });
                            }
                        });
                    }
                }
            });
        });
}

fn paint_repo_icon(ui: &mut Ui, kind: &str, size: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let c = rect.center();
    let r = size * 0.46;
    let p = ui.painter();

    match kind {
        "egui" => {
            let mut pts = Vec::with_capacity(6);
            for i in 0..6 {
                let ang = std::f32::consts::FRAC_PI_3 * i as f32 - std::f32::consts::FRAC_PI_6;
                pts.push(pos2(c.x + r * ang.cos(), c.y + r * ang.sin()));
            }
            p.add(egui::Shape::convex_polygon(
                pts,
                Color32::from_rgb(24, 28, 36),
                Stroke::new(1.0, Color32::from_rgb(80, 175, 250)),
            ));
            let st = Stroke::new(1.7, Color32::WHITE);
            let arm = r * 0.48;
            p.line_segment([pos2(c.x - arm, c.y), pos2(c.x + arm, c.y)], st);
            p.line_segment([pos2(c.x, c.y - arm), pos2(c.x, c.y + arm)], st);
            p.circle_filled(c, 2.2, Color32::from_rgb(80, 175, 250));
        }
        "tauri" => {
            p.circle_filled(c, r, Color32::from_rgb(24, 32, 46));
            let cyan = Color32::from_rgb(36, 200, 219);
            let gold = Color32::from_rgb(255, 193, 49);
            p.circle_filled(pos2(c.x - r * 0.24, c.y - r * 0.24), r * 0.22, cyan);
            p.circle_filled(pos2(c.x + r * 0.24, c.y + r * 0.24), r * 0.22, gold);
            p.circle_stroke(
                pos2(c.x - r * 0.16, c.y - r * 0.16),
                r * 0.46,
                Stroke::new(1.8, cyan),
            );
            p.circle_stroke(
                pos2(c.x + r * 0.16, c.y + r * 0.16),
                r * 0.46,
                Stroke::new(1.8, gold),
            );
        }
        "tailscale" => {
            p.rect_filled(rect.shrink(1.0), 6.0, Color32::from_rgb(30, 32, 38));
            let step = r * 0.56;
            let dot_r = r * 0.16;
            for row in -1..=1 {
                for col in -1..=1 {
                    let lit = row == 0 || (row == 1 && col == 0);
                    let col_fill = if lit {
                        Color32::WHITE
                    } else {
                        Color32::from_rgb(105, 112, 126)
                    };
                    p.circle_filled(
                        pos2(c.x + col as f32 * step, c.y + row as f32 * step),
                        dot_r,
                        col_fill,
                    );
                }
            }
        }
        "quinn" => {
            let emerald = Color32::from_rgb(46, 184, 138);
            p.circle_filled(c, r, Color32::from_rgb(20, 42, 38));
            p.circle_stroke(c, r * 0.54, Stroke::new(2.4, emerald));
            p.line_segment(
                [
                    pos2(c.x + r * 0.18, c.y + r * 0.18),
                    pos2(c.x + r * 0.62, c.y + r * 0.62),
                ],
                Stroke::new(2.4, emerald),
            );
        }
        _ => {
            p.rect_filled(rect.shrink(1.0), 6.0, Color32::from_rgb(34, 28, 56));
            let violet = Color32::from_rgb(168, 120, 255);
            let sky = Color32::from_rgb(96, 196, 255);
            p.line_segment(
                [
                    pos2(c.x - r * 0.55, c.y - r * 0.25),
                    pos2(c.x, c.y - r * 0.55),
                ],
                Stroke::new(2.0, violet),
            );
            p.line_segment(
                [
                    pos2(c.x, c.y - r * 0.55),
                    pos2(c.x + r * 0.55, c.y - r * 0.25),
                ],
                Stroke::new(2.0, violet),
            );
            p.line_segment(
                [
                    pos2(c.x - r * 0.55, c.y + r * 0.25),
                    pos2(c.x, c.y + r * 0.55),
                ],
                Stroke::new(2.0, sky),
            );
            p.line_segment(
                [
                    pos2(c.x, c.y + r * 0.55),
                    pos2(c.x + r * 0.55, c.y + r * 0.25),
                ],
                Stroke::new(2.0, sky),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn about_page_licenses_open_no_overflow() {
        for w in [320.0_f32, 430.0, 540.0, 620.0, 900.0] {
            for lang in [Lang::Zh, Lang::En] {
                for dark in [true, false] {
                    let ctx = egui::Context::default();
                    ctx.set_theme(if dark {
                        egui::Theme::Dark
                    } else {
                        egui::Theme::Light
                    });
                    let header_id = egui::Id::unique("ara_web_about_licenses");
                    let mut state =
                        egui::collapsing_header::CollapsingState::load_with_default_open(
                            &ctx, header_id, true,
                        );
                    state.set_open(true);
                    state.store(&ctx);
                    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, vec2(w, 1200.0));
                    let mut out = ctx.run_ui(
                        egui::RawInput {
                            screen_rect: Some(screen),
                            time: Some(0.1),
                            ..Default::default()
                        },
                        |ui| {
                            egui::CentralPanel::default().show(ui, |ui| {
                                let avail = ui.available_width().floor().max(120.0);
                                about_page(
                                    ui,
                                    lang,
                                    avail,
                                    "https://github.com/srf-27/ara/releases",
                                );
                            });
                        },
                    );
                    out.textures_delta.clear();
                    let used = ctx.globally_used_rect();
                    assert!(
                        used.right() <= screen.right() + 2.0,
                        "about_page overflow at w={w} lang={lang:?} dark={dark}: used={} screen={}",
                        used.right(),
                        screen.right()
                    );
                }
            }
        }
    }

    #[test]
    fn changelog_page_all_open_no_overflow() {
        for w in [320.0_f32, 430.0, 540.0, 620.0, 900.0] {
            for lang in [Lang::Zh, Lang::En] {
                for dark in [true, false] {
                    let ctx = egui::Context::default();
                    ctx.set_theme(if dark {
                        egui::Theme::Dark
                    } else {
                        egui::Theme::Light
                    });
                    for rel in RELEASES {
                        let header_id = egui::Id::unique(("ara_web_changelog", rel.version));
                        let mut state =
                            egui::collapsing_header::CollapsingState::load_with_default_open(
                                &ctx, header_id, true,
                            );
                        state.set_open(true);
                        state.store(&ctx);
                    }
                    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, vec2(w, 1800.0));
                    let mut out = ctx.run_ui(
                        egui::RawInput {
                            screen_rect: Some(screen),
                            time: Some(0.1),
                            ..Default::default()
                        },
                        |ui| {
                            egui::CentralPanel::default().show(ui, |ui| {
                                let avail = ui.available_width().floor().max(120.0);
                                changelog_page(ui, lang, avail);
                            });
                        },
                    );
                    out.textures_delta.clear();
                    let used = ctx.globally_used_rect();
                    assert!(
                        used.right() <= screen.right() + 2.0,
                        "changelog_page overflow at w={w} lang={lang:?} dark={dark}: used={} screen={}",
                        used.right(),
                        screen.right()
                    );
                }
            }
        }
    }
}
