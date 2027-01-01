//! Transport for a single authorized role. The renderer does not choose an
//! executable, a release, a filesystem path, or a shell command.
use super::{
    wire::{self, Owner, Progress, CONTROL_LIMIT, MISMATCH},
    ControllerTarget, Selected,
};
use crate::node_controller::{self, Target};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
};
use tauri::Manager;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};
use zeroize::Zeroizing;

pub(super) const SSH: &str = "SSH_ROLE_UNAVAILABLE";
pub(super) const ACCESS: &str = "ROLE_ACCESS_UNAVAILABLE";
pub(super) const DIFFERENT: &str = "INSTALLED_MISMATCH";
pub(super) const UNAVAILABLE: &str = "RELEASE_UNAVAILABLE";
pub(super) const NEEDS_NATIVE: &str = "NATIVE_INSTALLER_UNAVAILABLE";
const INSTALL: &str = "INSTALLATION_INCOMPLETE";
const ROLE: &str = include_str!("role.py");
const GENESIS: [&str; 5] = [
    "config/genesis/genesis.cbor",
    "config/genesis/genesis-auth.cbor",
    "network/r1/pinned-bootstrap.json",
    "network/r1/genesis-construction-input.json",
    "lib/apqe/r1-profile-catalog.cbor",
];

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Probe {
    pub platform: String,
    pub arch: String,
    pub installed: Option<Value>,
    pub ready: bool,
    pub genesis_pins: BTreeMap<String, String>,
    pub history: bool,
    pub scope: String,
    pub role_root: String,
}
impl Probe {
    fn valid(&self) -> bool {
        wire::raw_hex(&self.scope, 64)
            && self.role_root.chars().all(|c| !c.is_control())
            && (Path::new(&self.role_root).is_absolute() || self.role_root.starts_with('/'))
            && [&self.platform, &self.arch]
                .into_iter()
                .all(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
            && (!self.ready || self.installed.is_some())
    }
    pub fn apply_history(&mut self, release: &Selected) {
        if release
            .source_pins
            .keys()
            .any(|n| n.starts_with("network/r1/registration-source/"))
        {
            self.ready &= self.history;
        }
    }
    pub fn matches(&self, release: &Selected) -> bool {
        if self
            .installed
            .as_ref()
            .is_some_and(|actual| *actual != descriptor(release))
        {
            return false;
        }
        // A package is reusable across multiple chain incarnations. Match
        // its actual role commissioning separately from the software receipt.
        // Partial installs may resume only under the same selected pins.
        !release.registration_enabled
            || ((!self.ready || self.genesis_pins.len() == GENESIS.len())
                && self.genesis_pins.iter().all(|(path, pin)| {
                    GENESIS.contains(&path.as_str()) && release.source_pins.get(path) == Some(pin)
                }))
    }
}

pub(super) struct Host {
    target: Target,
    account: Option<String>,
    home: PathBuf,
    control: PathBuf,
}
fn descriptor(s: &Selected) -> Value {
    json!({"chain_id":9969,"role":"validator","release_id":s.release_id,"package_sha256":s.manifest_sha256,
      "apqe_sha256":s.apqe_sha256,"apqe_report_sha256":s.apqe_report_sha256,"publisher_manifest_sha256":s.publisher_manifest_sha256})
}
// Preserve the existing native controller's internal Gateway exclusion for
// community status, install and Wallet approval delivery alike.
fn excluded_community_host(host: Option<&str>) -> bool {
    host.is_some_and(|host| {
        host == "167.86.83.83" || host.eq_ignore_ascii_case("synergy-devrpc")
    })
}

fn credentials(account: &str) -> bool {
    !account.is_empty()
        && !account.starts_with('-')
        && account
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn local_root(home: &Path) -> Result<PathBuf, String> {
    let user = home.join("synergy");
    let system = PathBuf::from(
        node_controller::local_master_root(std::env::consts::OS).ok_or(NEEDS_NATIVE)?,
    );
    let candidates = [&user, &system]
        .into_iter()
        .filter(|root| root.join("installation.json").is_file())
        .collect::<Vec<_>>();
    match candidates.as_slice() {
        [] => Ok(user),
        [only] => Ok((*only).clone()),
        _ => Err(DIFFERENT.into()),
    }
}
fn read_origin(root: &Path, name: &str) -> Result<Vec<u8>, String> {
    let path = root.join(name);
    let metadata = path.symlink_metadata().map_err(|_| DIFFERENT)?;
    if !metadata.is_file()
        || metadata.len() > 16 * 1024 * 1024
        || path.canonicalize().map_err(|_| DIFFERENT)?
            != root.canonicalize().map_err(|_| DIFFERENT)?.join(name)
    {
        return Err(DIFFERENT.into());
    }
    std::fs::read(path).map_err(|_| DIFFERENT.into())
}
fn desktop(home: &Path) -> Result<Probe, String> {
    let root = local_root(home)?;
    let role_root = root.to_str().ok_or(ACCESS)?.to_owned();
    let scope = format!("{:x}", Sha256::digest(role_root.as_bytes()));
    let installed = if root
        .join("installation.json")
        .try_exists()
        .map_err(|_| ACCESS)?
    {
        let receipt: Value = serde_json::from_slice(&read_origin(&root, "installation.json")?)
            .map_err(|_| DIFFERENT)?;
        let raw = read_origin(&root, "package.json")?;
        let manifest: Value = serde_json::from_slice(&raw).map_err(|_| DIFFERENT)?;
        if receipt["root"] != role_root
            || receipt["chain_id"] != 9969
            || receipt["role"] != "validator"
            || receipt["network_id"] != "synergy-testnet"
            || receipt["release_id"] != manifest["release_id"]
            || receipt["package_sha256"] != format!("{:x}", Sha256::digest(raw))
        {
            return Err(DIFFERENT.into());
        }
        Some(
            json!({"chain_id":9969,"role":"validator","release_id":receipt["release_id"],
            "package_sha256":receipt["package_sha256"],"apqe_sha256":manifest["files"][native_exe()],
            "apqe_report_sha256":manifest["files"]["lib/apqe/build-report.json"],
            "publisher_manifest_sha256":receipt["canonical_release_manifest_sha256"]}),
        )
    } else {
        None
    };
    let mut genesis_pins = BTreeMap::new();
    if installed.is_some() {
        for path in GENESIS {
            if !root.join(path).try_exists().map_err(|_| DIFFERENT)? {
                continue;
            }
            let raw = read_origin(&root, path)?;
            genesis_pins.insert(path.to_owned(), format!("{:x}", Sha256::digest(raw)));
        }
    }
    Ok(Probe {
        genesis_pins,
        platform: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        ready: installed.is_some(),
        history: root
            .join("network/r1/registration-source/package.json")
            .is_file(),
        installed,
        scope,
        role_root,
    })
}
fn native_exe() -> &'static str {
    if cfg!(windows) {
        "bin/apqe.exe"
    } else {
        "bin/apqe"
    }
}

impl Host {
    pub fn open(app: &tauri::AppHandle, input: ControllerTarget) -> Result<Self, String> {
        if excluded_community_host(input.host.as_deref()) {
            return Err("Internal Synergy Gateway is outside user NodeNetwork".into());
        }
        if !input.root.is_empty() || input.guest.is_some() {
            return Err(
                "Choose the authorized role account on this machine or a dedicated host.".into(),
            );
        }
        let home = app.path().home_dir().map_err(|_| ACCESS)?;
        let remote = input.kind == "remote";
        let account = if remote {
            Some(input.role_account.unwrap_or_else(|| "synergy".into()))
        } else {
            input.role_account
        };
        if account
            .as_deref()
            .is_some_and(|a| !remote || !credentials(a))
        {
            return Err("Choose the authorized role login for the remote host.".into());
        }
        // Match existing endpoint trust and public key records. This public
        // transport profile is never used as the role installation location.
        let target = Target {
            kind: input.kind,
            host: input.host,
            port: input.port,
            root: if remote {
                node_controller::ROOT.into()
            } else {
                node_controller::local_master_root(std::env::consts::OS)
                    .ok_or(NEEDS_NATIVE)?
                    .into()
            },
            guest: None,
        };
        target.validate()?;
        let control = if remote {
            node_controller::control_directory(&home)?
        } else {
            PathBuf::new()
        };
        Ok(Self {
            target,
            account,
            home,
            control,
        })
    }

    fn desktop(&self) -> bool {
        self.account.is_none() && !cfg!(target_os = "linux")
    }
    pub fn install_target_label(&self) -> String {
        format!("{} · role login {}", self.target.label(), self.account.as_deref().unwrap_or("local user"))
    }
    pub fn key(&self, probe: &Probe) -> String {
        let public = json!([self.target.journal_identity(), self.account, probe.scope]);
        format!("{:x}", Sha256::digest(public.to_string().as_bytes()))
    }
    fn command(&self) -> Result<Command, String> {
        if let Some(user) = &self.account {
            let code = STANDARD.encode(ROLE.as_bytes());
            let remote=format!("exec /usr/bin/python3 -I -B -c 'import base64;exec(compile(base64.b64decode(\"{code}\"),\"NodeNetwork\",\"exec\"))'");
            // Reuse the real endpoint's selected key and pinned host or the
            // operator's established OpenSSH trust. Never enroll by observation.
            node_controller::remote_command(&self.target, &self.control, user, &remote, None)
                .map_err(|_| SSH.into())
        } else {
            let mut command = Command::new("/usr/bin/python3");
            command.args(["-I", "-B", "-c", ROLE]);
            Ok(command)
        }
    }

    async fn call(
        &self,
        mut command: Command,
        control: Option<Value>,
        mut files: Vec<tokio::fs::File>,
        body: &[u8],
    ) -> Result<Vec<u8>, String> {
        let error = if self.account.is_some() { SSH } else { ACCESS };
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| error)?;
        let mut input = child.stdin.take().ok_or(error)?;
        let output = child.stdout.take().ok_or(error)?;
        let send = async move {
            if let Some(mut control) = control {
                control["account"] = json!(self.account);
                let frame = serde_json::to_vec(&control).map_err(|_| UNAVAILABLE)?;
                if frame.len() > CONTROL_LIMIT {
                    return Err(UNAVAILABLE);
                }
                input
                    .write_all(&(frame.len() as u32).to_be_bytes())
                    .await
                    .map_err(|_| error)?;
                input.write_all(&frame).await.map_err(|_| error)?;
            }
            for mut file in files.drain(..) {
                tokio::io::copy(&mut file, &mut input)
                    .await
                    .map_err(|_| error)?;
            }
            input.write_all(body).await.map_err(|_| error)?;
            input.shutdown().await.map_err(|_| error)?;
            Ok::<(), &str>(())
        };
        let receive = async move {
            let mut bytes = Vec::new();
            output
                .take((CONTROL_LIMIT + 1) as u64)
                .read_to_end(&mut bytes)
                .await
                .map_err(|_| error)?;
            if bytes.len() > CONTROL_LIMIT {
                return Err(MISMATCH);
            }
            Ok::<Vec<u8>, &str>(bytes)
        };
        let (_, bytes) = tokio::try_join!(send, receive)?;
        let status = child.wait().await.map_err(|_| error)?;
        if !status.success() {
            return Err(if status.code() == Some(255) {
                SSH
            } else {
                ACCESS
            }
            .into());
        }
        Ok(bytes)
    }

    pub async fn probe(&self) -> Result<Probe, String> {
        if self.desktop() {
            return desktop(&self.home);
        }
        let bytes = self
            .call(
                self.command()?,
                Some(json!({"action":"probe"})),
                vec![],
                &[],
            )
            .await?;
        let probe: Probe = serde_json::from_slice(&bytes).map_err(|_| DIFFERENT)?;
        if !probe.valid() {
            return Err(DIFFERENT.into());
        }
        Ok(probe)
    }

    pub fn can_install(&self, probe: &Probe) -> bool {
        !self.desktop() && probe.platform == "linux" && probe.arch == "x86_64"
    }
    pub async fn install(&self, probe: &Probe, s: &Selected) -> Result<(), String> {
        if !self.can_install(probe) {
            return Err(NEEDS_NATIVE.into());
        }
        let mut files = Vec::new();
        let source = tokio::fs::File::open(&s.source_archive)
            .await
            .map_err(|_| UNAVAILABLE)?;
        let source_length = source.metadata().await.map_err(|_| UNAVAILABLE)?.len();
        files.push(source);
        let mut archive_length = 0u64;
        if probe.installed.is_none() {
            let archive = tokio::fs::File::open(s.archive.as_ref().ok_or(UNAVAILABLE)?)
                .await
                .map_err(|_| UNAVAILABLE)?;
            archive_length = archive.metadata().await.map_err(|_| UNAVAILABLE)?.len();
            if archive_length == 0 {
                return Err(UNAVAILABLE.into());
            }
            files.push(archive);
        }
        let mut pins = json!({});
        for relative in GENESIS {
            pins[relative] = json!(s.source_pins.get(relative).ok_or(UNAVAILABLE)?);
        }
        let mut registration_pins = json!({});
        for (name, digest) in &s.source_pins {
            if let Some(item) = name.strip_prefix("network/r1/registration-source/") {
                registration_pins[item] = json!(digest);
            }
        }
        let tool = s.source_pins.get("tools/bootstrap.py").ok_or(UNAVAILABLE)?;
        let control = json!({"action":"install","scope":probe.scope,"release":descriptor(s),"source_length":source_length,
            "source_sha256":s.source_sha256,"archive_length":archive_length,"archive_sha256":s.archive_sha256,
            "root_policy_sha3_384":s.root_policy_sha3_384,"previous_manifest_sha256":s.previous_manifest_sha256,
            "previous_sequence":s.previous_sequence,"minimum_release_sequence":s.minimum_release_sequence,
            "verified_at_utc":s.verified_at_utc,"verification":STANDARD.encode(&s.verification),
            "bootstrap_sha256":tool,"genesis_pins":pins,"registration_pins":registration_pins});
        let bytes = self
            .call(self.command()?, Some(control), files, &[])
            .await
            .map_err(|_| INSTALL)?;
        let result: Value = serde_json::from_slice(&bytes).map_err(|_| INSTALL)?;
        if result != json!({"installed":descriptor(s),"ready":true}) {
            return Err(INSTALL.into());
        }
        Ok(())
    }

    pub async fn exchange(
        &self,
        probe: &Probe,
        s: &Selected,
        operation: &str,
        parameters: Value,
        id: Option<&str>,
        owner: Option<&Owner>,
    ) -> Result<Option<Box<Progress>>, String> {
        let body = Zeroizing::new(
            serde_json::to_vec(&json!({"version":1,"operation":operation,"parameters":parameters}))
                .map_err(|_| MISMATCH)?,
        );
        if body.len() > CONTROL_LIMIT {
            return Err(MISMATCH.into());
        }
        let (command, control) = if self.desktop() {
            let check = desktop(&self.home)?;
            if check.scope != probe.scope || !check.ready || !check.matches(s) {
                return Err(DIFFERENT.into());
            }
            let root = Path::new(&check.role_root);
            for (entry, expected) in [
                (native_exe(), &s.apqe_sha256),
                ("lib/apqe/build-report.json", &s.apqe_report_sha256),
            ] {
                let path = root.join(entry);
                if !path.symlink_metadata().is_ok_and(|m| m.is_file())
                    || path.canonicalize().map_err(|_| DIFFERENT)?
                        != root.canonicalize().map_err(|_| DIFFERENT)?.join(entry)
                {
                    return Err(DIFFERENT.into());
                }
                let mut file = tokio::fs::File::open(&path).await.map_err(|_| DIFFERENT)?;
                let mut hash = Sha256::new();
                let mut buffer = [0; 16384];
                loop {
                    let n = file.read(&mut buffer).await.map_err(|_| DIFFERENT)?;
                    if n == 0 {
                        break;
                    }
                    hash.update(&buffer[..n]);
                }
                if &format!("{:x}", hash.finalize()) != expected {
                    return Err(DIFFERENT.into());
                }
            }
            let mut c = Command::new(root.join(native_exe()));
            c.arg(operation).arg(root).current_dir(root);
            (c, None)
        } else {
            (
                self.command()?,
                Some(
                    json!({"action":operation,"scope":probe.scope,"release":descriptor(s),
                "genesis_pins":probe.genesis_pins}),
                ),
            )
        };
        let answer = self.call(command, control, vec![], &body).await?;
        Progress::open(&answer, s, id, owner)
    }
}

#[cfg(test)]
mod host_scope_tests {
    use super::excluded_community_host;

    #[test]
    fn community_route_preserves_internal_gateway_exclusion_before_host_access() {
        for host in ["167.86.83.83", "synergy-devrpc", "SYNERGY-DEVRPC"] {
            assert!(excluded_community_host(Some(host)));
        }
        assert!(!excluded_community_host(None));
        assert!(!excluded_community_host(Some("validator.example.invalid")));
        assert!(!excluded_community_host(Some("127.0.0.1")));
    }
}
