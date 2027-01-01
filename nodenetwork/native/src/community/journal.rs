//! A local, per-role intent pointer. The role's APQE owns the actual
//! registration operation. No signing material or success cache belongs here.
use super::wire::{hex, raw_hex, Owner, Progress, MISMATCH};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tauri::Manager;
const STORE: &str =
    "The native operation record could not be reconciled. The existing registration is preserved.";
const BUSY: &str = "This installation already has an operation in progress.";

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub request_id: String,
    pub review_sha256: String,
    pub owner_wallet: Option<Owner>,
    pub nic_hex: String,
    pub genesis_digest: String,
}

pub(super) struct Journal(PathBuf);
impl Journal {
    pub fn locate(app: &tauri::AppHandle, key: &str) -> Result<Self, String> {
        let base = app.path().app_local_data_dir().map_err(|_| STORE)?;
        if !base.is_absolute() || !raw_hex(key, 64) {
            return Err(STORE.into());
        }
        let directory = base.join("nodenetwork-registration-v1").join(key);
        for folder in directory.ancestors().take(3) {
            match fs::symlink_metadata(folder) {
                Ok(info) if info.is_dir() => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(STORE.into()),
            }
        }
        Ok(Self(directory))
    }
    fn establish(&self) -> Result<(), String> {
        let mut make = fs::DirBuilder::new();
        make.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            make.mode(0o700);
        }
        make.create(&self.0).map_err(|_| STORE)?;
        for dir in self.0.ancestors().take(2) {
            let meta = fs::symlink_metadata(dir).map_err(|_| STORE)?;
            if !meta.is_dir() {
                return Err(STORE.into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
                    return Err(STORE.into());
                }
            }
        }
        Ok(())
    }
    pub fn writer(&self) -> Result<File, String> {
        self.establish()?;
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let lock = opts.open(self.0.join("active.lock")).map_err(|_| STORE)?;
        lock.try_lock().map_err(|_| BUSY)?;
        Ok(lock)
    }
    // Observe the existing lifecycle lock only. A status query must never
    // create a role directory, start a writer or persist a new authority.
    pub fn writer_active(&self) -> Result<bool, String> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = match opts.open(self.0.join("active.lock")) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(STORE.into()),
        };
        if !file.metadata().map_err(|_| STORE)?.is_file() {
            return Err(STORE.into());
        }
        match file.try_lock_shared() {
            Ok(()) => Ok(false),
            Err(std::fs::TryLockError::WouldBlock) => Ok(true),
            Err(std::fs::TryLockError::Error(_)) => Err(STORE.into()),
        }
    }
    fn load(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        let path = self.0.join(name);
        let meta = match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Ok(meta) if meta.is_file() && meta.len() <= 4096 => meta,
            _ => return Err(STORE.into()),
        };
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(path).map_err(|_| STORE)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let seen = file.metadata().map_err(|_| STORE)?;
            if meta.uid() != unsafe { libc::geteuid() }
                || meta.mode() & 0o077 != 0
                || seen.ino() != meta.ino()
                || seen.dev() != meta.dev()
            {
                return Err(STORE.into());
            }
        }
        let mut bytes = Vec::new();
        file.take(4097).read_to_end(&mut bytes).map_err(|_| STORE)?;
        if bytes.len() as u64 != meta.len() {
            return Err(STORE.into());
        }
        Ok(Some(bytes))
    }
    fn remember(&self, name: &str, expected: &[u8]) -> Result<(), String> {
        self.establish()?;
        if let Some(raw) = self.load(name)? {
            return if raw == expected {
                Ok(())
            } else {
                Err(MISMATCH.into())
            };
        }
        let tmp = self.0.join(format!(".{}.tmp", random_id()?));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp).map_err(|_| STORE)?;
        let written = file.write_all(expected).and_then(|_| file.sync_all());
        drop(file);
        let linked = written.and_then(|_| fs::hard_link(&tmp, self.0.join(name)));
        let _ = fs::remove_file(&tmp);
        match linked {
            Ok(()) => sync_dir(&self.0)?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(STORE.into()),
        }
        if self.load(name)?.as_deref() != Some(expected) {
            return Err(MISMATCH.into());
        }
        Ok(())
    }
    pub fn current(&self) -> Result<Option<Plan>, String> {
        let Some(bytes) = self.load("request.json")? else {
            return Ok(None);
        };
        let mut plan: Plan = serde_json::from_slice(&bytes).map_err(|_| STORE)?;
        if let Some(bound) = self.load("owner.json")? {
            let chosen: Plan = serde_json::from_slice(&bound).map_err(|_| STORE)?;
            if plan.owner_wallet.is_some()
                || chosen.owner_wallet.is_none()
                || chosen.request_id != plan.request_id
                || chosen.nic_hex != plan.nic_hex
                || chosen.genesis_digest != plan.genesis_digest
            {
                return Err(STORE.into());
            }
            plan = chosen;
        }
        if !raw_hex(&plan.request_id, 32)
            || !raw_hex(&plan.review_sha256, 64)
            || plan.owner_wallet.as_ref().is_some_and(|o| !o.valid())
            || !raw_hex(&plan.nic_hex, 128)
            || !raw_hex(&plan.genesis_digest, 96)
        {
            return Err(STORE.into());
        }
        Ok(Some(plan))
    }
    pub fn ensure(&self, plan: &Plan) -> Result<(), String> {
        let name = if let Some(earlier) = self.current()? {
            if plan.request_id != earlier.request_id
                || plan.nic_hex != earlier.nic_hex
                || plan.genesis_digest != earlier.genesis_digest
            {
                return Err(MISMATCH.into());
            }
            if earlier.owner_wallet == plan.owner_wallet {
                return if earlier.review_sha256 == plan.review_sha256 {
                    Ok(())
                } else {
                    Err(MISMATCH.into())
                };
            }
            if earlier.owner_wallet.is_some() || plan.owner_wallet.is_none() {
                return Err(MISMATCH.into());
            }
            "owner.json"
        } else {
            "request.json"
        };
        self.remember(name, &serde_json::to_vec(plan).map_err(|_| STORE)?)
    }
    pub fn bind_signed(&self, operation: &str, digest: &str) -> Result<(), String> {
        if !raw_hex(operation, 64) || !digest.strip_prefix("0x").is_some_and(|s| raw_hex(s, 96)) {
            return Err(MISMATCH.into());
        }
        self.remember(&format!("{operation}.transaction"), digest.as_bytes())
    }
    pub fn reconcile(&self, result: &Progress) -> Result<(), String> {
        // The installed APQE owner may replace a stale, never-submitted
        // offer. Confirm the prior bytes, retain the transition once and
        // keep any superseded signatures tied to their original operation.
        if let (Some(old), Some(pin)) = (&result.prior_operation_id, &result.prior_request_sha256) {
            if self.load(&format!("{old}.submitted"))?.is_some() {
                return Err(MISMATCH.into());
            }
            self.remember(&format!("{old}.offer"), pin.as_bytes())?;
            self.remember(&format!("{old}.withdrawn"), result.request_id.as_bytes())?;
            if let Some(next) = result.operation_id.as_deref() {
                self.remember(&format!("{old}.replacement"), next.as_bytes())?;
            }
        }
        if let Some(op) = result.operation_id.as_deref() {
            if self.load(&format!("{op}.withdrawn"))?.is_some() {
                return Err(MISMATCH.into());
            }
            if let Some(offer) = result.wallet_request_json.as_deref() {
                self.remember(
                    &format!("{op}.offer"),
                    hex(&Sha256::digest(offer.as_bytes())).as_bytes(),
                )?;
            }
            let pin = format!("{op}.submitted");
            if result.submission_started {
                self.remember(&pin, result.request_id.as_bytes())?;
            } else if self.load(&pin)?.is_some() {
                return Err(MISMATCH.into());
            }
            // A Wallet-approved operation is identified by its exact signed
            // envelope. A different transaction at the same owner is not it.
            if let Some(registration) = &result.registration {
                if self
                    .load(&format!("{op}.transaction"))?
                    .is_some_and(|d| d != registration.transaction_digest.as_bytes())
                {
                    return Err(MISMATCH.into());
                }
            }
        }
        Ok(())
    }
}
pub(super) fn random_id() -> Result<String, String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| STORE)?;
    Ok(hex(&bytes))
}
fn sync_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|_| STORE)?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn durable_intent_survives_interruption_and_binds_only_one_owner() {
        let dir = std::env::temp_dir()
            .join(format!("nodenetwork-{}", random_id().unwrap()))
            .join("test");
        let j = Journal(dir.clone());
        let mut p = Plan {
            request_id: random_id().unwrap(),
            owner_wallet: None,
            review_sha256: "00".repeat(32),
            nic_hex: "01".repeat(64),
            genesis_digest: "04".repeat(48),
        };
        assert!(!j.writer_active().unwrap());
        assert!(!dir.exists());
        let worker = j.writer().unwrap();
        j.ensure(&p).unwrap();
        let observer = Journal(dir.clone());
        assert!(observer.writer_active().unwrap());
        assert!(j.writer().is_err());
        drop(worker);
        assert!(!observer.writer_active().unwrap());
        let recovered = Journal(dir.clone());
        let worker = recovered.writer().unwrap();
        assert_eq!(
            recovered.current().unwrap().unwrap().request_id,
            p.request_id
        );
        p.owner_wallet = Some(Owner {
            kind: "0".into(),
            text: format!("synw{}", "1".repeat(40)),
        });
        p.review_sha256 = "02".repeat(32);
        recovered.ensure(&p).unwrap();
        recovered.ensure(&p).unwrap();
        let mut other = p.clone();
        other.owner_wallet.as_mut().unwrap().text = format!("synw{}", "2".repeat(40));
        assert!(recovered.ensure(&other).is_err());
        assert!(recovered.current().unwrap().unwrap().owner_wallet == p.owner_wallet);
        let digest = format!("0x{}", "03".repeat(48));
        recovered.bind_signed(&"05".repeat(32), &digest).unwrap();
        assert!(recovered
            .bind_signed(&"05".repeat(32), &format!("0x{}", "04".repeat(48)))
            .is_err());
        drop(worker);
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn detached_dispatch_is_progress_until_writer_exits() {
        use super::super::local_progress;
        let dir = std::env::temp_dir()
            .join(format!("nodenetwork-{}", random_id().unwrap()))
            .join("role");
        let journal = Journal(dir.clone());
        let plan = Plan {
            request_id: random_id().unwrap(),
            owner_wallet: None,
            review_sha256: "11".repeat(32),
            nic_hex: "22".repeat(64),
            genesis_digest: "33".repeat(48),
        };
        let worker = journal.writer().unwrap();
        journal.ensure(&plan).unwrap();
        let observed = Journal(dir.clone());
        let observe = |ready| {
            let current = observed.current().unwrap().unwrap();
            local_progress(&current, ready, observed.writer_active().unwrap())["result"].clone()
        };
        for (ready, stage) in [(false, "installation"), (true, "identity")] {
            let progress = observe(ready);
            assert_eq!(progress["status"], "RUNNING");
            assert_eq!(progress["condition_code"], "PROVISIONING");
            assert_eq!(progress["stage"], stage);
            assert_eq!(progress["request_id"], plan.request_id);
            for missing in ["review_sha256", "observed_generation", "validator_id", "registration"] {
                assert!(progress.get(missing).is_none());
            }
        }
        drop(worker);
        let interrupted = observe(false);
        assert_eq!(interrupted["condition_code"], "RECONCILE_REQUEST");
        assert_eq!(interrupted["request_id"], plan.request_id);
        assert_eq!(interrupted["review_sha256"], plan.review_sha256);
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn an_offer_cannot_replace_an_already_submitted_operation_or_branch() {
        let path = std::env::temp_dir()
            .join(format!("nodenetwork-{}", random_id().unwrap()))
            .join("role");
        let journal = Journal(path.clone());
        let original = "first authenticated review";
        let mut v = serde_json::json!({"active":true,"status":"PENDING_EVIDENCE","request_id":"03".repeat(16),
          "observed_generation":"1","evidence_refs":[],"stage":"registration","chain_id":"9969",
          "condition_code":"WALLET_APPROVAL_REQUIRED","submission_started":false,
          "operation_id":"11".repeat(32),"wallet_request_json":original});
        let record = |value: &serde_json::Value| {
            journal.reconcile(&serde_json::from_value(value.clone()).unwrap())
        };
        record(&v).unwrap();
        let old = v.clone();
        v["prior_operation_id"] = old["operation_id"].clone();
        v["prior_request_sha256"] = serde_json::json!("00".repeat(32));
        v["operation_id"] = serde_json::json!("22".repeat(32));
        v["wallet_request_json"] = serde_json::json!("exact updated review");
        assert!(record(&v).is_err());
        v["prior_request_sha256"] = serde_json::json!(hex(&Sha256::digest(original.as_bytes())));
        record(&v).unwrap();
        record(&v).unwrap();
        assert!(record(&old).is_err());
        let mut fork = v.clone();
        fork["operation_id"] = serde_json::json!("33".repeat(32));
        assert!(record(&fork).is_err());
        let mut committed = v.clone();
        committed["submission_started"] = serde_json::json!(true);
        committed
            .as_object_mut()
            .unwrap()
            .remove("wallet_request_json");
        record(&committed).unwrap();
        assert!(record(&v).is_err());
        fork["prior_operation_id"] = v["operation_id"].clone();
        fork["prior_request_sha256"] =
            serde_json::json!(hex(&Sha256::digest(b"exact updated review")));
        assert!(record(&fork).is_err());
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
