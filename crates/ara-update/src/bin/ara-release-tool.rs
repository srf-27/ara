//! Release signing and verification CLI for GitHub Actions and local release testing.

use std::{
    fs::{self, File},
    io::Read,
    path::PathBuf,
};

use ara_proto::version::{Component, ProtocolSet, SemVer, UNIFIED_TAG_PREFIX};
use ara_update::{
    ComponentEntry, MANIFEST_SCHEMA_VERSION, ManifestProtocols, ReleaseAsset, ReleaseManifest,
    asset_download_url, parse_hex_fixed, sign_manifest, verify_signed_manifest,
};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

#[derive(Parser)]
#[command(
    name = "ara-release-tool",
    about = "Sign and verify Ara release manifests"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a fresh Ed25519 release signing keypair (printed as JSON).
    Keygen,
    /// Derive the 64-hex Ed25519 public key from a private seed environment variable.
    Pubkey {
        #[arg(long)]
        signing_key_env: String,
    },
    /// Build and sign a unified multi-component `vX.Y.Z` release manifest.
    /// Each `--asset` descriptor is `<component>:<target>=<filename>=<archive_path>[=<member>:<raw_bin_path>]`.
    SignSuite {
        #[arg(long)]
        version: String,
        #[arg(long)]
        tag: String,
        #[arg(long = "asset", required = true)]
        assets: Vec<String>,
        #[arg(long, default_value = "")]
        notes: String,
        #[arg(long)]
        signing_key_env: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Build and sign a component release manifest.
    Sign {
        #[arg(long)]
        component: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        tag: String,
        /// Asset descriptor formatted as `<target>=<filename>=<local_path>`.
        #[arg(long = "asset", required = true)]
        assets: Vec<String>,
        #[arg(long, default_value = "")]
        notes: String,
        #[arg(long)]
        signing_key_env: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a signed manifest JSON against a pinned 64-hex Ed25519 public key.
    Verify {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        component: String,
        #[arg(long)]
        public_key_hex: String,
    },
}

fn sha256_and_size(path: &PathBuf) -> Result<(String, u64), Box<dyn std::error::Error>> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn parse_asset(spec: &str, tag: &str) -> Result<ReleaseAsset, Box<dyn std::error::Error>> {
    let mut parts = spec.splitn(4, '=');
    let (Some(target), Some(filename), Some(path_str)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(format!("invalid --asset spec (expected target=filename=path): {spec}").into());
    };
    let path = PathBuf::from(path_str);
    let (sha256, size) = sha256_and_size(&path)?;
    let (archive_member, binary_sha256) = if let Some(member_spec) = parts.next() {
        let Some((member, raw_bin_path)) = member_spec.split_once(':') else {
            return Err(format!(
                "invalid archive member spec (expected member:raw_bin_path): {member_spec}"
            )
            .into());
        };
        let (bin_sha, _) = sha256_and_size(&PathBuf::from(raw_bin_path))?;
        (Some(member.to_owned()), Some(bin_sha))
    } else {
        (None, None)
    };
    Ok(ReleaseAsset {
        target: target.to_owned(),
        filename: filename.to_owned(),
        url: asset_download_url(tag, filename),
        sha256,
        size,
        archive_member,
        binary_sha256,
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().command {
        Command::Keygen => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).map_err(|e| format!("OS RNG failed: {e}"))?;
            let signing_key = SigningKey::from_bytes(&seed);
            let out = serde_json::json!({
                "private_seed_hex": hex::encode(seed),
                "public_key_hex": hex::encode(signing_key.verifying_key().to_bytes()),
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Command::Pubkey { signing_key_env } => {
            let seed_hex = std::env::var(&signing_key_env)
                .map_err(|_| format!("environment variable {signing_key_env} is unset"))?;
            let seed = parse_hex_fixed::<32>(&seed_hex)?;
            let signing_key = SigningKey::from_bytes(&seed);
            println!("{}", hex::encode(signing_key.verifying_key().to_bytes()));
        }
        Command::SignSuite {
            version,
            tag,
            assets,
            notes,
            signing_key_env,
            out,
        } => {
            let semver = SemVer::parse(&version)?;
            let expected_tag = format!("{UNIFIED_TAG_PREFIX}{semver}");
            if tag != expected_tag {
                return Err(format!("tag mismatch: expected {expected_tag}, got {tag}").into());
            }
            let seed_hex = std::env::var(&signing_key_env)
                .map_err(|_| format!("environment variable {signing_key_env} is unset"))?;
            let seed = parse_hex_fixed::<32>(&seed_hex)?;
            let mut by_comp: std::collections::BTreeMap<&'static str, Vec<ReleaseAsset>> =
                std::collections::BTreeMap::new();
            for spec in &assets {
                let Some((comp_name, asset_spec)) = spec.split_once(':') else {
                    return Err(format!(
                        "invalid SignSuite --asset (expected component:target=filename=path[=member:bin]): {spec}"
                    )
                    .into());
                };
                let comp = Component::parse(comp_name)
                    .ok_or_else(|| format!("unknown component: {comp_name}"))?;
                by_comp
                    .entry(comp.as_str())
                    .or_default()
                    .push(parse_asset(asset_spec, &tag)?);
            }
            let mut entries = Vec::new();
            for comp in Component::ALL {
                if let Some(comp_assets) = by_comp.remove(comp.as_str()) {
                    entries.push(ComponentEntry {
                        component: comp.as_str().to_owned(),
                        protocols: ManifestProtocols::from_protocol_set(
                            ProtocolSet::for_component(comp),
                        ),
                        assets: comp_assets,
                    });
                }
            }
            let manifest = ReleaseManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                component: "suite".to_owned(),
                version: semver.to_string(),
                tag,
                notes,
                expires_at_unix_secs: None,
                protocols: ManifestProtocols::from_protocol_set(ProtocolSet::for_component(
                    Component::Client,
                )),
                assets: Vec::new(),
                components: entries,
            };
            let signed = sign_manifest(&manifest, &seed)?;
            let serialized = serde_json::to_vec_pretty(&signed)?;
            let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            for c in &manifest.components {
                let comp = Component::parse(&c.component).expect("validated component");
                let _ = verify_signed_manifest(&serialized, comp, &pubkey, false)?;
            }
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out, &serialized)?;
            println!(
                "{}",
                serde_json::json!({
                    "status": "OK",
                    "version": semver.to_string(),
                    "components": manifest.components.len(),
                    "out": out.display().to_string(),
                })
            );
        }
        Command::Sign {
            component,
            version,
            tag,
            assets,
            notes,
            signing_key_env,
            out,
        } => {
            let comp = Component::parse(&component)
                .ok_or_else(|| format!("unknown component: {component}"))?;
            let semver = SemVer::parse(&version)?;
            let expected_tag = format!("{UNIFIED_TAG_PREFIX}{semver}");
            if tag != expected_tag {
                return Err(format!("tag mismatch: expected {expected_tag}, got {tag}").into());
            }
            let seed_hex = std::env::var(&signing_key_env)
                .map_err(|_| format!("environment variable {signing_key_env} is unset"))?;
            let seed = parse_hex_fixed::<32>(&seed_hex)?;
            let mut parsed_assets = Vec::with_capacity(assets.len());
            for spec in &assets {
                parsed_assets.push(parse_asset(spec, &tag)?);
            }
            let manifest = ReleaseManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                component: comp.as_str().to_owned(),
                version: semver.to_string(),
                tag,
                notes,
                expires_at_unix_secs: None,
                protocols: ManifestProtocols::from_protocol_set(ProtocolSet::for_component(comp)),
                assets: parsed_assets,
                components: Vec::new(),
            };
            let signed = sign_manifest(&manifest, &seed)?;
            let serialized = serde_json::to_vec_pretty(&signed)?;
            let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            let _ = verify_signed_manifest(&serialized, comp, &pubkey, false)?;
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out, &serialized)?;
            println!(
                "{}",
                serde_json::json!({
                    "status": "OK",
                    "component": comp.as_str(),
                    "version": semver.to_string(),
                    "out": out.display().to_string(),
                })
            );
        }
        Command::Verify {
            manifest,
            component,
            public_key_hex,
        } => {
            let comp = Component::parse(&component)
                .ok_or_else(|| format!("unknown component: {component}"))?;
            let pubkey = parse_hex_fixed::<32>(&public_key_hex)?;
            let raw = fs::read(&manifest)?;
            let verified = verify_signed_manifest(&raw, comp, &pubkey, false)?;
            println!(
                "{}",
                serde_json::json!({
                    "status": "OK",
                    "component": verified.component,
                    "version": verified.version,
                    "tag": verified.tag,
                    "assets": verified.assets.len(),
                })
            );
        }
    }
    Ok(())
}
