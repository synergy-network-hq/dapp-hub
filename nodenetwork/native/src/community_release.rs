//! Select the authenticated universal package embedded by the Portal publisher.
//! The native role independently verifies the archived bytes and APQE release
//! before installation. An existing receipt always selects its own release.
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use tauri::Manager;

const UNAVAILABLE: &str = "The authenticated installer for this computer is unavailable.";
const DIFFERENT: &str = "The installed release differs from its authenticated origin.";

#[derive(PartialEq, Eq)]
pub(crate) struct Selected {
    pub registration_enabled: bool,
    pub archive: Option<PathBuf>,
    pub archive_sha256: String,
    pub apqe_sha256: String,
    pub nic_hex: String,
    pub genesis_digest: String,
    pub profile_set: String,
    pub release_id: String,
    pub manifest_sha256: String,
    pub apqe_report_sha256: String,
    pub publisher_manifest_sha256: String,
    pub source_pins: BTreeMap<String, String>,
    pub verification: Vec<u8>,
    pub root_policy_sha3_384: String,
    pub previous_manifest_sha256: String,
    pub previous_sequence: u64,
    pub minimum_release_sequence: u64,
    pub verified_at_utc: Option<u64>,
    pub source_archive: PathBuf,
    pub source_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    chain_id: u64,
    nic_hex: String,
    genesis_digest: String,
    profile_set: String,
    releases: Vec<Release>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    platform: String,
    arch: String,
    current: bool,
    registration_enabled: bool,
    package_sha256: String,
    publisher_manifest_sha256: String,
    apqe_sha256: String,
    apqe_report_sha256: String,
    archive_sha256: String,
    source_sha256: String,
    verification_sha256: String,
    source_pins: BTreeMap<String, String>,
    previous_sequence: u64,
    verified_at_utc: Option<u64>,
}

fn lower(text: &str, width: usize) -> bool {
    text.len() == width
        && text
            .bytes()
            .all(|n| n.is_ascii_digit() || matches!(n, b'a'..=b'f'))
}
fn regular(root: &Path, name: &str) -> Result<PathBuf, String> {
    let path = root.join(name);
    let m = fs::symlink_metadata(&path).map_err(|_| UNAVAILABLE)?;
    if !m.is_file() || m.len() == 0 || path.canonicalize().map_err(|_| UNAVAILABLE)? != path {
        return Err(UNAVAILABLE.into());
    }
    Ok(path)
}
fn pinned(root: &Path, name: &str, pin: &str) -> Result<Vec<u8>, String> {
    let path = regular(root, name)?;
    let bytes = fs::read(path).map_err(|_| UNAVAILABLE)?;
    if format!("{:x}", Sha256::digest(&bytes)) != pin {
        return Err(UNAVAILABLE.into());
    }
    Ok(bytes)
}

fn select(
    root: &Path,
    pin: &str,
    platform: &str,
    arch: &str,
    installed: Option<&Value>,
) -> Result<Selected, String> {
    let catalog: Catalog =
        serde_json::from_slice(&pinned(root, "catalog.json", pin)?).map_err(|_| UNAVAILABLE)?;
    if catalog.chain_id != 9969
        || !lower(&catalog.nic_hex, 128)
        || !lower(&catalog.genesis_digest, 96)
        || !lower(&catalog.profile_set, 128)
    {
        return Err(UNAVAILABLE.into());
    }
    let mut matches = catalog.releases.into_iter().filter(|release| {
        release.platform == platform
            && release.arch == arch
            && match installed {
                Some(receipt) => {
                    receipt["package_sha256"] == release.package_sha256
                        && receipt["publisher_manifest_sha256"] == release.publisher_manifest_sha256
                }
                None => release.current,
            }
    });
    let release = matches.next().ok_or(if installed.is_some() {
        DIFFERENT
    } else {
        UNAVAILABLE
    })?;
    if matches.next().is_some()
        || ![
            &release.package_sha256,
            &release.publisher_manifest_sha256,
            &release.apqe_sha256,
            &release.apqe_report_sha256,
            &release.source_sha256,
            &release.archive_sha256,
            &release.verification_sha256,
        ]
        .iter()
        .all(|s| lower(s, 64))
    {
        return Err(UNAVAILABLE.into());
    }
    let folder = root.join(&release.publisher_manifest_sha256);
    let verification = pinned(&folder, "verified.json", &release.verification_sha256)?;
    let verified: Value = serde_json::from_slice(&verification).map_err(|_| UNAVAILABLE)?;
    let target = match (platform, arch) {
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        _ => return Err(UNAVAILABLE.into()),
    };
    let id = verified["release_id"].as_str().ok_or(UNAVAILABLE)?;
    let policy = verified["root_policy_sha3_384"]
        .as_str()
        .ok_or(UNAVAILABLE)?;
    let predecessor = verified["previous_manifest"].as_str().ok_or(UNAVAILABLE)?;
    let sequence = verified["sequence"].as_u64().ok_or(UNAVAILABLE)?;
    let minimum = verified["minimum_release_sequence"]
        .as_u64()
        .ok_or(UNAVAILABLE)?;
    if verified["schema"] != "synergy-release-manifest-v1-verification"
        || verified["target"] != target
        || verified["chain_id"] != 9969
        || verified["release_authenticated"] != true
        || verified["package_sha256"] != release.package_sha256
        || verified["manifest_sha256"] != release.publisher_manifest_sha256
        || id.is_empty()
        || !lower(policy, 96)
        || !lower(predecessor, 64)
        || minimum > sequence
        || release.previous_sequence >= sequence
    {
        return Err(UNAVAILABLE.into());
    }
    if installed.is_some_and(|value| {
        value["role"] != "validator"
            || value["chain_id"] != 9969
            || value["release_id"] != id
            || value["apqe_sha256"] != release.apqe_sha256
            || value["apqe_report_sha256"] != release.apqe_report_sha256
    }) {
        return Err(DIFFERENT.into());
    }
    const REQUIRED: [&str; 6] = [
        "tools/bootstrap.py",
        "config/genesis/genesis.cbor",
        "config/genesis/genesis-auth.cbor",
        "network/r1/pinned-bootstrap.json",
        "network/r1/genesis-construction-input.json",
        "lib/apqe/r1-profile-catalog.cbor",
    ];
    if REQUIRED
        .iter()
        .any(|name| !release.source_pins.contains_key(*name))
        || release.source_pins.iter().any(|(path, digest)| {
            !lower(digest, 64)
                || (!REQUIRED.contains(&path.as_str())
                    && (!path.starts_with("network/r1/registration-source/")
                        || path
                            .split('/')
                            .any(|s| matches!(s, "" | "." | "..") || s.contains('\\'))))
        })
    {
        return Err(UNAVAILABLE.into());
    }
    Ok(Selected {
        registration_enabled: release.registration_enabled,
        archive: if installed.is_none() {
            Some(regular(&folder, "package.tar.gz")?)
        } else {
            None
        },
        source_archive: regular(&folder, "source.tar.gz")?,
        source_sha256: release.source_sha256,
        source_pins: release.source_pins,
        archive_sha256: release.archive_sha256,
        nic_hex: catalog.nic_hex,
        genesis_digest: catalog.genesis_digest,
        profile_set: catalog.profile_set,
        manifest_sha256: release.package_sha256,
        apqe_sha256: release.apqe_sha256,
        apqe_report_sha256: release.apqe_report_sha256,
        publisher_manifest_sha256: release.publisher_manifest_sha256,
        release_id: id.into(),
        root_policy_sha3_384: policy.into(),
        previous_manifest_sha256: predecessor.into(),
        previous_sequence: release.previous_sequence,
        minimum_release_sequence: minimum,
        verified_at_utc: release.verified_at_utc,
        verification,
    })
}

pub(crate) async fn resolve(
    app: &tauri::AppHandle,
    platform: &str,
    arch: &str,
    installed: Option<&Value>,
) -> Result<Selected, String> {
    // This is a build-time pin covered by the authenticated Portal build ID.
    // No runtime environment setting, renderer or target supplies a trust root.
    let pin = option_env!("PORTAL_COMMUNITY_CATALOG_SHA256").ok_or(UNAVAILABLE)?;
    let root = app
        .path()
        .resource_dir()
        .map_err(|_| UNAVAILABLE)?
        .join("community-validators");
    let (platform, arch, installed) = (platform.to_owned(), arch.to_owned(), installed.cloned());
    tauri::async_runtime::spawn_blocking(move || {
        let root = root.canonicalize().map_err(|_| UNAVAILABLE)?;
        select(&root, pin, &platform, &arch, installed.as_ref())
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}
