//! Local dispatch evidence only: never a target job, approval or replay queue.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, io::{Read, Write}, path::{Component, Path, PathBuf}, sync::Mutex, time::{SystemTime, UNIX_EPOCH}};

const MAX_RECORDS: usize = 256;
const MAX_BYTES: u64 = 4096;
static SERIAL: Mutex<()> = Mutex::new(());

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    version: u8,
    id: String,
    target_digest: String,
    request_digest: String,
    operation: String,
    recorded_at_ms: u64,
    observed_at_ms: Option<u64>,
    state: String,
    response_ok: Option<bool>,
}

impl Record {
    pub(super) fn request_digest(&self) -> &str { &self.request_digest }
}

fn digest(value: &Value) -> String { format!("{:x}", Sha256::digest(value.to_string().as_bytes())) }
fn pin(value: &str) -> bool { value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }
fn journaled_operation(operation: &str) -> bool { matches!(operation, "authorization_stage" | "update_stage" | "bare_bootstrap_rollback" | "gateway_management_access_cleanup" | "control_restore" | "gateway_metadata_restore" | "controller_ssh_repair" | "bootstrap" | "install" | "r1_identity_prove" | "r1_identity_rebind" | "r1_identity_generate" | "identity_generate" | "network_formation_prepare" | "network_formation_sign" | "network_transport_prepare" | "network_transport_sign" | "treasury_prepare" | "treasury_send_prepare" | "treasury_send_submit" | "validator_admission_prepare"|"validator_admission_import_chain"|"validator_admission_import_shadow"|"membership_retirement_approve" | "membership_retirement_fee_prepare" | "membership_retirement_submit" | "ethereum_activation_approve" | "ethereum_activation_fee_prepare" | "ethereum_activation_submit" | "wallet_release_authoring_prepare" | "wallet_release_authoring_sign" | "wallet_release_delegate_issuer" | "guest_create" | "guest_resume" | "guest_stop" | "guest_remove" | "formation_prepare" | "genesis_stage" | "genesis_bind" | "commission" | "register" | "vpn_reauthorize" | "vpn_enroll" | "vpn_stop" | "vpn_resume" | "boot_policy" | "gateway_admission_prepare" | "gateway_admission_sign" | "gateway_install" | "gateway_target_generate" | "gateway_target_commission" | "sentry_install" | "sentry_commission" | "gateway_route_update" | "validator_ingress_update" | "validator_ingress_start" | "validator_ingress_stop" | "start" | "stop" | "restart" | "upgrade" | "uninstall") }

fn reconcilable_operation(operation: &str) -> bool {
    matches!(operation, "guest_remove" | "vpn_reauthorize" | "upgrade" | "gateway_management_access_cleanup" | "control_restore" | "gateway_metadata_restore"|"controller_ssh_repair"|"vpn_stop"|"vpn_resume"|"boot_policy"|"gateway_admission_prepare"|"gateway_admission_sign"|"gateway_install"|"gateway_target_generate"|"gateway_target_commission"|"sentry_install"|"sentry_commission"|"gateway_route_update"|"validator_ingress_update"|"authorization_stage"|"update_stage"|"r1_identity_generate"|"r1_identity_prove"|"r1_identity_rebind"|"identity_generate"|"network_formation_prepare" | "network_formation_sign" | "network_transport_prepare" | "network_transport_sign" | "treasury_prepare" | "treasury_send_prepare" | "treasury_send_submit" | "validator_admission_prepare"|"validator_admission_import_chain"|"validator_admission_import_shadow"|"membership_retirement_approve" | "membership_retirement_fee_prepare" | "membership_retirement_submit" | "ethereum_activation_approve" | "ethereum_activation_fee_prepare" | "ethereum_activation_submit" | "wallet_release_authoring_prepare" | "wallet_release_authoring_sign" | "wallet_release_delegate_issuer" | "guest_create" | "guest_resume" | "guest_stop" | "formation_prepare"|"genesis_stage"|"genesis_bind")
}

fn now() -> Result<u64, String> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d| u64::try_from(d.as_millis()).ok())
        .ok_or_else(|| "Request journal clock is unavailable; no mutation was dispatched.".into())
}
fn failure() -> String { "Local NodeNetwork request journal is unavailable or unsupported. Existing records are retained; no new mutation is authorized by this journal.".into() }

struct WriterLock(PathBuf);
impl WriterLock {
    fn acquire(directory: &Path) -> Result<Self, String> {
        let path = directory.with_file_name("nodenetwork-requests-v1.lock");
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
        options.open(&path).and_then(|file| file.sync_all()).map_err(|_| "Local request journal writer is busy or interrupted. The lock is retained after an interruption; no automatic clearing or mutation replay is allowed.".to_string())?;
        Ok(Self(path))
    }
}
impl Drop for WriterLock { fn drop(&mut self) { let _ = fs::remove_file(&self.0); } }

// An application-owned path only. Renderer input never selects this directory.
fn directory(base: &Path, create: bool) -> Result<Option<PathBuf>, String> {
    if !cfg!(unix) || !base.is_absolute() || base.components().any(|p| matches!(p, Component::ParentDir | Component::CurDir)) { return Err(failure()); }
    let path = base.join("nodenetwork-requests-v1");
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.is_dir() => {},
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
            _ => return Err(failure()),
        }
    }
    if !path.try_exists().map_err(|_| failure())? {
        if !create { return Ok(None); }
        #[cfg(unix)] {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().recursive(true).mode(0o700).create(&path).map_err(|_| failure())?;
        }
    }
    for ancestor in path.ancestors() {
        if !fs::symlink_metadata(ancestor).is_ok_and(|m| m.is_dir()) { return Err(failure()); }
    }
    #[cfg(unix)] {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = fs::symlink_metadata(&path).map_err(|_| failure())?;
        let parent = fs::metadata(base).map_err(|_| failure())?;
        if meta.uid() != parent.uid() || meta.permissions().mode() & 0o077 != 0 { return Err(failure()); }
    }
    Ok(Some(path))
}

fn load(path: &Path) -> Result<Vec<Record>, String> {
    let mut records = Vec::new();
    for entry in fs::read_dir(path).map_err(|_| failure())? {
        if records.len() >= MAX_RECORDS { return Err(failure()); }
        let entry = entry.map_err(|_| failure())?;
        let name = entry.file_name().into_string().map_err(|_| failure())?;
        if !name.ends_with(".json") || !pin(name.trim_end_matches(".json")) { return Err(failure()); }
        let before = fs::symlink_metadata(entry.path()).map_err(|_| failure())?;
        if !before.is_file() || before.len() > MAX_BYTES { return Err(failure()); }
        let file = fs::File::open(entry.path()).map_err(|_| failure())?;
        let after = file.metadata().map_err(|_| failure())?;
        #[cfg(unix)] {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let owner = fs::metadata(path).map_err(|_| failure())?.uid();
            if before.ino() != after.ino() || before.dev() != after.dev() || after.nlink() != 1 || after.uid() != owner || after.permissions().mode() & 0o077 != 0 { return Err(failure()); }
        }
        if !after.is_file() { return Err(failure()); }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes).map_err(|_| failure())?;
        if bytes.len() as u64 > MAX_BYTES { return Err(failure()); }
        let record: Record = serde_json::from_slice(&bytes).map_err(|_| failure())?;
        let operation = journaled_operation(&record.operation);
        let state = match record.state.as_str() {
            "dispatch_intent" => record.observed_at_ms.is_none() && record.response_ok.is_none(),
            "uncertain" => record.observed_at_ms.is_some() && record.response_ok.is_none(),
            "response_received" => record.observed_at_ms.is_some() && record.response_ok.is_some(),
            "verified_guest_resume_stopped" => record.operation=="guest_resume"&&record.observed_at_ms.is_some_and(|at|at>=record.recorded_at_ms)&&record.response_ok==Some(false),
            "verified_transport_not_applied" | "verified_readiness_not_applied" => record.operation=="authorization_stage"&&record.observed_at_ms.is_some_and(|at|at>=record.recorded_at_ms)&&record.response_ok==Some(false),
            "verified_treasury_prepare_not_applied" => record.operation=="treasury_send_prepare"&&record.observed_at_ms.is_some_and(|at|at>=record.recorded_at_ms)&&record.response_ok==Some(false),
            "verified_commission_not_applied" => record.operation=="commission"&&record.observed_at_ms.is_some_and(|at|at>=record.recorded_at_ms)&&record.response_ok==Some(false),
            "verified_upgrade_not_applied" => record.operation=="upgrade"&&record.observed_at_ms.is_some_and(|at|at>=record.recorded_at_ms)&&record.response_ok==Some(false),
            "verified_gateway_start_not_applied" => record.operation=="start"&&record.observed_at_ms.is_some_and(|at|at>=record.recorded_at_ms)&&record.response_ok==Some(false),
            "verified_gateway_metadata_not_applied" => record.operation=="gateway_metadata_restore"&&record.observed_at_ms.is_some_and(|at|at>=record.recorded_at_ms)&&record.response_ok==Some(false),
            "verified_vpn_resume_failed" => record.operation=="vpn_resume"&&record.observed_at_ms.is_some_and(|at|at>=record.recorded_at_ms)&&record.response_ok==Some(false),
            "verified_bootstrap_absence" => record.operation=="bootstrap" && record.observed_at_ms.is_some_and(|at|at>=record.recorded_at_ms) && record.response_ok.is_none(),
            "verified_target_outcome" => record.observed_at_ms.is_some() && record.response_ok==Some(true) && reconcilable_operation(&record.operation),
            _ => false,
        };
        if record.version != 1 || name != format!("{}.json", record.id) || !pin(&record.id) || !pin(&record.target_digest) || !pin(&record.request_digest) || !operation || !state { return Err(failure()); }
        records.push(record);
    }
    records.sort_by(|a,b| b.recorded_at_ms.cmp(&a.recorded_at_ms).then(a.id.cmp(&b.id)));
    Ok(records)
}

fn write(path: &Path, record: &Record, new: bool) -> Result<(), String> {
    let destination = path.join(format!("{}.json", record.id));
    // A pending file is intentionally retained on interrupted writes. An unknown
    // directory entry fails closed on the next read instead of discarding evidence.
    let temporary = path.join(format!("{}.pending", record.id));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
    if new && destination.try_exists().map_err(|_| failure())? { return Err(failure()); }
    let mut file = options.open(&temporary).map_err(|_| failure())?;
    let bytes = serde_json::to_vec(record).map_err(|_| failure())?;
    file.write_all(&bytes).and_then(|_| file.sync_all()).map_err(|_| failure())?;
    fs::rename(&temporary, &destination).map_err(|_| failure())?;
    fs::File::open(path).and_then(|d| d.sync_all()).map_err(|_| failure())
}

pub(super) fn scoped_digest(base:&Path,target:&Value)->Result<String,String>{
    let incarnation=crate::authorization_lifecycle::incarnation(base,target)?;
    Ok(digest(&incarnation.map(|pin|json!({"target":target,"initial_sha256":pin})).unwrap_or_else(||target.clone())))
}
/// A terminal response is used only with a subsequently successful clean bootstrap.
/// Unknown/partial/newer operations never count as removal or bootstrap evidence.
pub(super) fn with_latest_success<T>(base:&Path,target:&Value,operation:&str,apply:impl FnOnce(Value)->Result<T,String>)->Result<T,String>{
    let _serial=SERIAL.lock().map_err(|_|failure())?;
    let path=directory(base,false)?.ok_or_else(failure)?;
    let _writer=WriterLock::acquire(&path)?;
    let scope=scoped_digest(base,target)?;
    let records=load(&path)?;
    let scoped=records.iter().filter(|r|r.target_digest==scope).collect::<Vec<_>>();
    if scoped.iter().any(|r|matches!(r.state.as_str(),"dispatch_intent"|"uncertain")){return Err("An original incarnation operation is uncertain; preserve and reconcile it before replacement".into())}
    let record=scoped.first().ok_or_else(failure)?;
    if record.recorded_at_ms>now()?||scoped.iter().skip(1).any(|r|r.recorded_at_ms==record.recorded_at_ms)||record.operation!=operation||record.state!="response_received"||record.response_ok!=Some(true){return Err("The latest native operation is not unambiguously the required successful terminal outcome; reconcile without resetting history".into())}
    apply(json!({"id":record.id,"request_sha256":record.request_digest}))
}
/// Retain the real installation origin across later successful commissioning
/// and upgrades. An uncertain operation or a later installation incarnation
/// prevents control restoration; an old install is never treated as latest.
pub(super) fn installed_gateway_origin(base:&Path,target:&Value,request:&str)->Result<Value,String>{
 let _serial=SERIAL.lock().map_err(|_|failure())?;
 let path=directory(base,false)?.ok_or_else(failure)?;
 let _writer=WriterLock::acquire(&path)?;
 let scope=scoped_digest(base,target)?;
 let records=load(&path)?;
 let scoped=records.iter().filter(|r|r.target_digest==scope).collect::<Vec<_>>();
 if scoped.iter().any(|r|matches!(r.state.as_str(),"dispatch_intent"|"uncertain")&&!matches!(r.operation.as_str(),"control_restore"|"gateway_metadata_restore")){return Err("Reconcile the original pending operation before restoring management".into())}
 let matches=scoped.iter().filter(|r|r.operation=="gateway_install"&&r.request_digest==request&&r.state=="response_received"&&r.response_ok==Some(true)).collect::<Vec<_>>();
 if matches.len()!=1{return Err("A unique successful original gateway installation is required".into())}
 let installed=matches[0];
 if installed.recorded_at_ms>now()?||scoped.iter().any(|r|r.recorded_at_ms>=installed.recorded_at_ms&&r.id!=installed.id&&matches!(r.operation.as_str(),"bootstrap"|"install"|"gateway_install"|"sentry_install"|"uninstall")){
  return Err("The retained gateway installation was superseded; preserve its history".into())
 }
 serde_json::to_value(installed).map_err(|_|failure())
}

/// A short-lived CAS ticket, never an approval or a replay instruction.
pub(super) struct BootstrapAbsence {
    id:String, scope:String, request:String, reviewed_request:String, recorded:u64, observed:u64,
    snapshot:String, issued:std::time::Instant,
}
fn bootstrap_candidate(records:&[Record],scope:&str)->Result<Option<&'static str>,String>{
    let scoped=records.iter().filter(|r|r.target_digest==scope).collect::<Vec<_>>();
    let pending=scoped.iter().filter(|r|matches!(r.state.as_str(),"dispatch_intent"|"uncertain")).collect::<Vec<_>>();
    if pending.is_empty(){return Ok(None)}
    let latest=scoped.first().ok_or_else(failure)?;let clock=now()?;
    if pending.len()!=1||latest.id!=pending[0].id||latest.state!="uncertain"||latest.operation!="bootstrap"
        ||latest.recorded_at_ms>clock||latest.observed_at_ms.is_none_or(|at|at>clock)
        ||scoped.iter().skip(1).any(|r|r.recorded_at_ms>=latest.recorded_at_ms){
        return Err("Only the exact latest uncertain bootstrap can be reconciled; other operations remain fenced.".into())
    }
    Ok(Some("exact uncertain bootstrap"))
}
fn snapshot(records:&[Record],scope:&str)->Result<String,String>{
    Ok(digest(&serde_json::to_value(records.iter().filter(|r|r.target_digest==scope).collect::<Vec<_>>()).map_err(|_|failure())?))
}
pub(super) fn undispatched_continuation_snapshot(base:&Path,target:&Value,key:&str,stop_issued_ms:Option<u64>)->Result<String,String>{
 let _serial=SERIAL.lock().map_err(|_|failure())?;let path=directory(base,true)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&path)?;
 let scope=scoped_digest(base,target)?;let records=load(&path)?;
 require_undispatched(&records,&scope,key,stop_issued_ms)?;Ok(digest(&json!([scope,key,snapshot(&records,&scope)?])))
}
fn require_undispatched(records:&[Record],scope:&str,key:&str,stop_issued_ms:Option<u64>)->Result<(),String>{
 let clock=now()?;
 let stop_key=digest(&json!({"version":1,"operation":"stop","parameters":{}}));
 if !pin(key)||stop_issued_ms.is_some_and(|at|at==0||at>clock||key!=stop_key){return Err(failure())}
 for r in records.iter().filter(|r|r.target_digest==scope){
  if matches!(r.state.as_str(),"dispatch_intent"|"uncertain"){return Err("Pending continuation has dispatched or uncertain operation evidence; no release is permitted".into())}
  if r.request_digest==key{
   let historical=stop_issued_ms.is_some_and(|at|r.operation=="stop"&&r.state=="response_received"&&r.response_ok==Some(true)
    &&r.recorded_at_ms>0&&r.recorded_at_ms<at&&r.observed_at_ms.is_some_and(|seen|seen>=r.recorded_at_ms&&seen<at));
   if !historical{return Err("Pending continuation has dispatched or uncertain operation evidence; no release is permitted".into())}
  }
 }Ok(())
}
pub(super) fn with_undispatched_continuation<T>(base:&Path,target:&Value,key:&str,stop_issued_ms:Option<u64>,expected:&str,apply:impl FnOnce()->Result<T,String>)->Result<T,String>{
 let _serial=SERIAL.lock().map_err(|_|failure())?;let path=directory(base,true)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&path)?;
 let scope=scoped_digest(base,target)?;let records=load(&path)?;require_undispatched(&records,&scope,key,stop_issued_ms)?;
 if digest(&json!([scope,key,snapshot(&records,&scope)?]))!=expected{return Err("Continuation journal changed during review; no local intent released".into())}apply()
}
pub(super) fn bootstrap_absence_candidate(base:&Path,target:&Value,request:&Value)->Result<Option<BootstrapAbsence>,String>{
    let _serial=SERIAL.lock().map_err(|_|failure())?;
    let Some(path)=directory(base,false)?else{return Ok(None)};
    let _writer=WriterLock::acquire(&path)?;
    let scope=scoped_digest(base,target)?;let records=load(&path)?;let request=digest(request);
    if bootstrap_candidate(&records,&scope)?.is_none(){return Ok(None)}
    let r=records.iter().find(|r|r.target_digest==scope).ok_or_else(failure)?;
    Ok(Some(BootstrapAbsence{id:r.id.clone(),scope:scope.clone(),request:r.request_digest.clone(),reviewed_request:request,recorded:r.recorded_at_ms,observed:r.observed_at_ms.ok_or_else(failure)?,snapshot:snapshot(&records,&scope)?,issued:std::time::Instant::now()}))
}
impl BootstrapAbsence {
    pub(super) fn original_request_sha256(&self)->&str{&self.request}
    pub(super) fn challenge(&self)->String{digest(&json!([self.id,self.scope,self.request,self.reviewed_request,self.recorded,self.observed,now().unwrap_or(0),std::process::id()]))}
}
pub(super) fn verify_bootstrap_absence(base:&Path,target:&Value,request:&Value,ticket:BootstrapAbsence)->Result<(),String>{
    let _serial=SERIAL.lock().map_err(|_|failure())?;
    let path=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&path)?;
    let scope=scoped_digest(base,target)?;let mut records=load(&path)?;let request=digest(request);
    if ticket.issued.elapsed()>std::time::Duration::from_secs(120)||scope!=ticket.scope||request!=ticket.reviewed_request
        ||snapshot(&records,&scope)?!=ticket.snapshot||bootstrap_candidate(&records,&scope)?.is_none(){return Err("Bootstrap absence proof is stale or its journal changed; no outcome was reconciled.".into())}
    let r=records.iter_mut().find(|r|r.id==ticket.id).ok_or_else(failure)?;
    if r.request_digest!=ticket.request||r.recorded_at_ms!=ticket.recorded||r.observed_at_ms!=Some(ticket.observed){return Err(failure())}
    let observed=now()?;if observed<ticket.observed||observed<r.recorded_at_ms{return Err("Bootstrap reconciliation clock moved backwards; journal remains uncertain".into())}
    r.state="verified_bootstrap_absence".into();r.observed_at_ms=Some(observed);
    // Explicit verified absence is neither success nor custody completion.
    write(&path,r,false)
}

pub(super) struct CommissionNotApplied{id:String,scope:String,request:String,readiness_dispatch:String,recorded_at_ms:u64,snapshot:String,issued:std::time::Instant}
fn untouched_commission<'a>(records:&'a [Record],scope:&str)->Result<(&'a Record,&'a Record),String>{
 let current=records.iter().find(|r|r.target_digest==scope).ok_or_else(failure)?;
 let request=digest(&json!({"version":1,"operation":"commission","parameters":{}}));
 if current.operation!="commission"||current.request_digest!=request||!((current.state=="uncertain"&&current.response_ok.is_none())||(current.state=="verified_commission_not_applied"&&current.response_ok==Some(false)))||!current.observed_at_ms.is_some_and(|at|at>=current.recorded_at_ms){return Err(failure())}
 if records.iter().any(|r|r.target_digest==scope&&r.id!=current.id&&(r.recorded_at_ms>=current.recorded_at_ms||matches!(r.state.as_str(),"dispatch_intent"|"uncertain"))){return Err(failure())}
 let prior=records.iter().find(|r|r.target_digest==scope&&r.id!=current.id).ok_or_else(failure)?;
 if prior.operation!="authorization_stage"||!matches!(prior.state.as_str(),"response_received"|"verified_target_outcome")||prior.response_ok!=Some(true)||!prior.observed_at_ms.is_some_and(|at|at>=prior.recorded_at_ms&&at<current.recorded_at_ms)||records.iter().any(|r|r.target_digest==scope&&r.id!=prior.id&&r.id!=current.id&&r.recorded_at_ms>=prior.recorded_at_ms){return Err(failure())}
 Ok((current,prior))
}
pub(super) fn commission_not_applied_ticket(base:&Path,target:&Value)->Result<CommissionNotApplied,String>{
 let _serial=SERIAL.lock().map_err(|_|failure())?;let directory=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&directory)?;let records=load(&directory)?;let scope=scoped_digest(base,target)?;
 let(current,prior)=untouched_commission(&records,&scope)?;
 Ok(CommissionNotApplied{id:current.id.clone(),scope:scope.clone(),request:current.request_digest.clone(),readiness_dispatch:prior.request_digest.clone(),recorded_at_ms:current.recorded_at_ms,snapshot:snapshot(&records,&scope)?,issued:std::time::Instant::now()})
}
impl CommissionNotApplied{
 pub(super) fn original(&self)->Value{json!({"id":self.id,"target_digest":self.scope,"request_sha256":self.request,"recorded_at_ms":self.recorded_at_ms,"readiness_dispatch_sha256":self.readiness_dispatch})}
 pub(super) fn challenge(&self)->String{digest(&json!([self.id,self.scope,self.request,self.snapshot,now().unwrap_or(0)]))}
 pub(super) fn accepts_readiness(&self,pin:&str)->bool{self.readiness_dispatch==digest(&json!({"operation":"commission","request_sha256":self.request,"artifact_sha256":pin}))}
}
pub(super) fn verify_commission_not_applied(base:&Path,target:&Value,ticket:CommissionNotApplied,commit:impl FnOnce()->Result<(),String>)->Result<(),String>{
 let _serial=SERIAL.lock().map_err(|_|failure())?;let directory=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&directory)?;let records=load(&directory)?;let scope=scoped_digest(base,target)?;
 if ticket.issued.elapsed()>std::time::Duration::from_secs(120)||scope!=ticket.scope||snapshot(&records,&scope)?!=ticket.snapshot{return Err(failure())}
 let(current,prior)=untouched_commission(&records,&scope)?;if current.id!=ticket.id||current.request_digest!=ticket.request||prior.request_digest!=ticket.readiness_dispatch{return Err(failure())}
 let observed=now()?;if observed<current.observed_at_ms.unwrap_or(current.recorded_at_ms){return Err(failure())}
 commit()?;let mut record=current.clone();record.state="verified_commission_not_applied".into();record.response_ok=Some(false);record.observed_at_ms=Some(observed);write(&directory,&record,false)
}

pub(super) struct UpgradeNotApplied {id:String,scope:String,request:String,snapshot:String,issued:std::time::Instant}
fn untouched_upgrade<'a>(records:&'a [Record],scope:&str,id:&str,request:&str)->Result<&'a Record,String>{
 let found=records.iter().find(|r|r.id==id&&r.target_digest==scope&&r.operation=="upgrade"&&r.request_digest==request&&r.state=="uncertain"&&r.response_ok.is_none()&&r.observed_at_ms.is_some_and(|v|v>=r.recorded_at_ms)).ok_or_else(failure)?;
 if records.iter().any(|r|r.target_digest==scope&&r.id!=id&&(r.recorded_at_ms>=found.recorded_at_ms||matches!(r.state.as_str(),"dispatch_intent"|"uncertain"))){return Err(failure())}Ok(found)
}
pub(super) fn upgrade_not_applied_ticket(base:&Path,target:&Value,id:&str,request:&Value)->Result<UpgradeNotApplied,String>{
 let _serial=SERIAL.lock().map_err(|_|failure())?;let directory=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&directory)?;
 let records=load(&directory)?;let scope=scoped_digest(base,target)?;let request=digest(request);
 untouched_upgrade(&records,&scope,id,&request)?;
 Ok(UpgradeNotApplied{id:id.into(),scope:scope.clone(),request,snapshot:snapshot(&records,&scope)?,issued:std::time::Instant::now()})
}
impl UpgradeNotApplied {pub(super) fn challenge(&self)->String{digest(&json!([self.id,self.scope,self.request,self.snapshot,now().unwrap_or(0)]))}}
pub(super) fn verify_upgrade_not_applied(base:&Path,target:&Value,request:&Value,ticket:UpgradeNotApplied)->Result<(),String>{
 let _serial=SERIAL.lock().map_err(|_|failure())?;let directory=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&directory)?;
 let mut records=load(&directory)?;let scope=scoped_digest(base,target)?;
 if ticket.issued.elapsed()>std::time::Duration::from_secs(120)||scope!=ticket.scope||digest(request)!=ticket.request||snapshot(&records,&scope)?!=ticket.snapshot{return Err(failure())}
 untouched_upgrade(&records,&scope,&ticket.id,&ticket.request)?;
 let record=records.iter_mut().find(|r|r.id==ticket.id).ok_or_else(failure)?;let observed=now()?;
 if observed<record.observed_at_ms.unwrap_or(record.recorded_at_ms){return Err(failure())}
 record.state="verified_upgrade_not_applied".into();record.response_ok=Some(false);record.observed_at_ms=Some(observed);write(&directory,record,false)
}

pub(super) struct ReadOnlyUpgradeCompletion{original:UpgradeNotApplied,challenge:String}
impl ReadOnlyUpgradeCompletion{pub(super) fn challenge(&self)->&str{&self.challenge}}
pub(super) fn read_only_upgrade_completion_ticket(base:&Path,target:&Value,id:&str,request:&Value)->Result<Option<ReadOnlyUpgradeCompletion>,String>{
 let _serial=SERIAL.lock().map_err(|_|failure())?;let path=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&path)?;
 let records=load(&path)?;let scope=scoped_digest(base,target)?;let request=digest(request);
 let record=records.iter().find(|r|r.id==id&&r.target_digest==scope&&r.operation=="upgrade"&&r.request_digest==request).ok_or_else(failure)?;
 if record.state=="verified_target_outcome"&&record.response_ok==Some(true)&&record.observed_at_ms.is_some_and(|at|at>=record.recorded_at_ms){return Ok(None)}
 untouched_upgrade(&records,&scope,id,&request)?;
 let original=UpgradeNotApplied{id:id.into(),scope:scope.clone(),request,snapshot:snapshot(&records,&scope)?,issued:std::time::Instant::now()};let challenge=original.challenge();
 Ok(Some(ReadOnlyUpgradeCompletion{original,challenge}))
}
pub(super) fn verify_read_only_upgrade_completed(base:&Path,target:&Value,request:&Value,ticket:ReadOnlyUpgradeCompletion,proof:&Value)->Result<(),String>{
 const FIELDS:&[&str]=&["schema","vpn_observation","pending_intent_stage","pending_registered","guard_migration_present","guard_migration_already_complete_verified","guard_observation","guard_observation_error","wallet_release_present","old_guest_package_members","old_guest_feature","challenge","request_sha256","installed_manifest_sha256","intent_present","exact_completion","package_mismatches","conformance_error","undeclared_members","removed_empty_directories","custody_configuration_and_services_preserved","mutation_performed","upgrade_completed_verified"];
 if proof.as_object().is_none_or(|v|v.len()!=FIELDS.len()||!FIELDS.iter().all(|name|v.contains_key(*name)))
  ||proof["schema"]!="nodenetwork-upgrade-observation-v1"||proof["challenge"]!=ticket.challenge
  ||proof["request_sha256"]!=digest(request)||proof["installed_manifest_sha256"]!=request["parameters"]["manifest_sha256"]
  ||proof["intent_present"]!=false||proof["exact_completion"]!=true||proof["upgrade_completed_verified"]!=true
  ||proof["mutation_performed"]!=false||proof["custody_configuration_and_services_preserved"]!=true
  ||!proof["conformance_error"].is_null()||proof["package_mismatches"]!=json!([])||proof["undeclared_members"]!=json!([])||proof["removed_empty_directories"]!=json!([])
  ||!proof["pending_intent_stage"].is_null()||!proof["pending_registered"].is_null()||proof["guard_migration_present"]!=false
  ||proof["guard_migration_already_complete_verified"]!=false||!proof["guard_observation"].is_null()||!proof["guard_observation_error"].is_null()
  ||proof["wallet_release_present"]!=false||proof["old_guest_package_members"]!=json!([])||!proof["old_guest_feature"].is_null()||!proof["vpn_observation"].is_object(){return Err(failure())}
 let ticket=ticket.original;
 let _serial=SERIAL.lock().map_err(|_|failure())?;let path=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&path)?;
 let mut records=load(&path)?;let scope=scoped_digest(base,target)?;
 if ticket.issued.elapsed()>std::time::Duration::from_secs(120)||scope!=ticket.scope||digest(request)!=ticket.request||snapshot(&records,&scope)?!=ticket.snapshot{return Err(failure())}
 untouched_upgrade(&records,&scope,&ticket.id,&ticket.request)?;
 let record=records.iter_mut().find(|r|r.id==ticket.id).ok_or_else(failure)?;let observed=now()?;
 if observed<record.observed_at_ms.unwrap_or(record.recorded_at_ms){return Err(failure())}
 record.state="verified_target_outcome".into();record.response_ok=Some(true);record.observed_at_ms=Some(observed);write(&path,record,false)
}

pub(super) fn verify_upgrade_completed(base:&Path,target:&Value,request:&Value,ticket:UpgradeNotApplied,proof:&Value)->Result<(),String>{
 let expected=vec![json!("lib/guest-tools/bin"),json!("lib/guest-tools/lib"),json!("lib/guest-tools")];
 if proof["schema"]!="nodenetwork-upgrade-observation-v1"||proof["request_sha256"]!=digest(request)
  ||proof["installed_manifest_sha256"]!=request["parameters"]["manifest_sha256"]||proof["intent_present"]!=false
  ||proof["exact_completion"]!=true||proof["upgrade_completed_verified"]!=true||proof["mutation_performed"]!=true
  ||proof["custody_configuration_and_services_preserved"]!=true||!proof["conformance_error"].is_null()
  ||proof["package_mismatches"]!=json!([])||proof["undeclared_members"]!=json!([])
  ||proof["removed_empty_directories"]!=json!(expected){return Err(failure())}
 let _serial=SERIAL.lock().map_err(|_|failure())?;let path=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&path)?;
 let mut records=load(&path)?;let scope=scoped_digest(base,target)?;
 if ticket.issued.elapsed()>std::time::Duration::from_secs(120)||scope!=ticket.scope||digest(request)!=ticket.request||snapshot(&records,&scope)?!=ticket.snapshot{return Err(failure())}
 untouched_upgrade(&records,&scope,&ticket.id,&ticket.request)?;
 let record=records.iter_mut().find(|r|r.id==ticket.id).ok_or_else(failure)?;let observed=now()?;
 if observed<record.observed_at_ms.unwrap_or(record.recorded_at_ms){return Err(failure())}
 record.state="verified_target_outcome".into();record.response_ok=Some(true);record.observed_at_ms=Some(observed);write(&path,record,false)
}

pub(super) struct GatewayStartObservation {
    id: String,
    scope: String,
    snapshot: String,
    issued: std::time::Instant,
}

pub(super) fn gateway_start_digest() -> String {
    digest(&json!({"version":1,"operation":"start","parameters":{}}))
}

fn pending_gateway_start<'a>(records: &'a [Record], scope: &str) -> Result<&'a Record, String> {
    let mut scoped = records.iter().filter(|record| record.target_digest == scope);
    let Some(original) = scoped.next() else { return Err(failure()); };
    if original.operation != "start" || original.request_digest != gateway_start_digest()
        || original.state != "uncertain" || original.response_ok.is_some()
        || original.observed_at_ms.is_none_or(|at| at < original.recorded_at_ms)
        || scoped.any(|record| record.recorded_at_ms >= original.recorded_at_ms
            || matches!(record.state.as_str(), "dispatch_intent" | "uncertain"))
    {
        return Err("Only the latest exact uncertain gateway start is eligible for observation.".into());
    }
    Ok(original)
}

pub(super) fn gateway_start_observation(base: &Path, target: &Value) -> Result<GatewayStartObservation, String> {
    let _serial = SERIAL.lock().map_err(|_| failure())?;
    let path = directory(base, false)?.ok_or_else(failure)?;
    let _writer = WriterLock::acquire(&path)?;
    let scope = scoped_digest(base, target)?;
    let records = load(&path)?;
    Ok(GatewayStartObservation {
        id: pending_gateway_start(&records, &scope)?.id.clone(),
        snapshot: snapshot(&records, &scope)?, scope, issued: std::time::Instant::now(),
    })
}

impl GatewayStartObservation {
    pub(super) fn challenge(&self) -> String {
        digest(&json!([self.id, self.scope, self.snapshot, now().unwrap_or(0)]))
    }
}

pub(super) fn record_gateway_start_absence(base: &Path, target: &Value, observation: GatewayStartObservation) -> Result<(), String> {
    let _serial = SERIAL.lock().map_err(|_| failure())?;
    let path = directory(base, false)?.ok_or_else(failure)?;
    let _writer = WriterLock::acquire(&path)?;
    let scope = scoped_digest(base, target)?;
    let records = load(&path)?;
    let mut original = pending_gateway_start(&records, &scope)?.clone();
    let observed = now()?;
    if scope != observation.scope || original.id != observation.id
        || snapshot(&records, &scope)? != observation.snapshot
        || observation.issued.elapsed() > std::time::Duration::from_secs(120)
        || observed < original.observed_at_ms.unwrap_or(original.recorded_at_ms)
    {
        return Err("The original gateway start or observation changed. The journal remains unresolved.".into());
    }
    original.state = "verified_gateway_start_not_applied".into();
    original.response_ok = Some(false);
    original.observed_at_ms = Some(observed);
    write(&path, &original, false)
}

pub(super) struct TransportNotApplied {id:String,scope:String,request:String,snapshot:String,issued:std::time::Instant,recorded_at_ms:u64,readiness:bool}
fn untouched_transport<'a>(records:&'a [Record],scope:&str,request:&str,readiness:bool)->Result<&'a Record,String>{
 let state=if readiness{"verified_readiness_not_applied"}else{"verified_transport_not_applied"};
 let found=records.iter().find(|r|r.target_digest==scope&&r.operation=="authorization_stage"&&r.request_digest==request&&((r.state=="uncertain"&&r.response_ok.is_none())||(r.state==state&&r.response_ok==Some(false)))&&r.observed_at_ms.is_some_and(|at|at>=r.recorded_at_ms)).ok_or_else(failure)?;
 if records.iter().any(|r|r.target_digest==scope&&r.id!=found.id&&(r.recorded_at_ms>=found.recorded_at_ms||matches!(r.state.as_str(),"dispatch_intent"|"uncertain"))){return Err(failure())}Ok(found)
}
pub(super) fn transport_not_applied_ticket(base:&Path,target:&Value,request:&str)->Result<TransportNotApplied,String>{stage_not_applied_ticket(base,target,request,false)}
pub(super) fn readiness_not_applied_ticket(base:&Path,target:&Value,request:&str)->Result<TransportNotApplied,String>{stage_not_applied_ticket(base,target,request,true)}
fn stage_not_applied_ticket(base:&Path,target:&Value,request:&str,readiness:bool)->Result<TransportNotApplied,String>{
 if !pin(request){return Err(failure())}let _serial=SERIAL.lock().map_err(|_|failure())?;let directory=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&directory)?;
 let records=load(&directory)?;let scope=scoped_digest(base,target)?;let record=untouched_transport(&records,&scope,request,readiness)?;
 Ok(TransportNotApplied{id:record.id.clone(),scope:scope.clone(),request:request.into(),snapshot:snapshot(&records,&scope)?,issued:std::time::Instant::now(),recorded_at_ms:record.recorded_at_ms,readiness})
}
impl TransportNotApplied{pub(super) fn recorded_at_ms(&self)->u64{self.recorded_at_ms} pub(super) fn challenge(&self)->String{digest(&json!([self.id,self.scope,self.request,self.snapshot,now().unwrap_or(0)]))}}
pub(super) fn verify_transport_not_applied(base:&Path,target:&Value,request:&str,ticket:TransportNotApplied,commit:impl FnOnce()->Result<(),String>)->Result<(),String>{
 let _serial=SERIAL.lock().map_err(|_|failure())?;let directory=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&directory)?;let scope=scoped_digest(base,target)?;let mut records=load(&directory)?;
 if ticket.issued.elapsed()>std::time::Duration::from_secs(120)||scope!=ticket.scope||request!=ticket.request||snapshot(&records,&scope)?!=ticket.snapshot{return Err(failure())}
 let record=untouched_transport(&records,&scope,request,ticket.readiness)?;if record.id!=ticket.id{return Err(failure())}
 let observed=now()?;if observed<record.observed_at_ms.unwrap_or(record.recorded_at_ms){return Err(failure())}
 commit()?;let record=records.iter_mut().find(|r|r.id==ticket.id).ok_or_else(failure)?;
 record.state=if ticket.readiness{"verified_readiness_not_applied"}else{"verified_transport_not_applied"}.into();record.response_ok=Some(false);record.observed_at_ms=Some(observed);write(&directory,record,false)
}

/// Replacement is authorized by a fresh remote full proof, not by this local
/// false-state marker. This ticket only binds that independently verified operation
/// to the exact prior journal record and prevents concurrent local dispatch.
pub(super) struct UpdateReplacement {scope:String,old_request:String,old_stage:String,unused:bool,new_request:String,snapshot:String,issued:std::time::Instant}
fn replaceable_upgrade<'a>(records:&'a [Record],scope:&str,request:&str)->Result<&'a Record,String>{
 let record=records.iter().find(|r|r.target_digest==scope&&r.operation=="upgrade"&&r.request_digest==request&&r.state=="verified_upgrade_not_applied"&&r.response_ok==Some(false)&&r.observed_at_ms.is_some_and(|at|at>=r.recorded_at_ms)).ok_or("Different staged update requires its exact verified non-application proof")?;
 let clock=now()?;
 if record.observed_at_ms.is_none_or(|at|at>clock)||records.iter().any(|r|r.target_digest==scope&&r.id!=record.id&&(r.recorded_at_ms>=record.recorded_at_ms||matches!(r.state.as_str(),"dispatch_intent"|"uncertain"))){return Err(failure())}Ok(record)
}
fn unused_staged_upgrade<'a>(records:&'a [Record],scope:&str,stage:&str,upgrade:&str)->Result<&'a Record,String>{
 let record=records.iter().find(|r|r.target_digest==scope&&r.operation=="update_stage"&&r.request_digest==stage&&matches!(r.state.as_str(),"response_received"|"verified_target_outcome")&&r.response_ok==Some(true)&&r.observed_at_ms.is_some_and(|at|at>=r.recorded_at_ms&&at<=now().unwrap_or(0))).ok_or("Unused replacement requires exact completed original staging")?;
 if records.iter().any(|r|r.target_digest==scope&&(r.request_digest==upgrade||matches!(r.state.as_str(),"dispatch_intent"|"uncertain")||r.id!=record.id&&r.recorded_at_ms>=record.recorded_at_ms)){return Err("Original upgrade was dispatched or staging scope changed; unused proof refused".into())}Ok(record)
}
pub(super) fn update_replacement_ticket(base:&Path,target:&Value,old_request:&Value,new_request:&Value)->Result<UpdateReplacement,String>{
 if old_request["operation"]!="upgrade"||new_request["operation"]!="update_stage"||old_request["parameters"]["release_id"]==new_request["parameters"]["release_id"]||old_request["parameters"]["manifest_sha256"]==new_request["parameters"]["manifest_sha256"]{return Err(failure())}
 let _serial=SERIAL.lock().map_err(|_|failure())?;let directory=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&directory)?;
 let records=load(&directory)?;let scope=scoped_digest(base,target)?;let old_stage=digest(&json!({"version":1,"operation":"update_stage","parameters":old_request["parameters"]}));let old_request=digest(old_request);
 let unused=replaceable_upgrade(&records,&scope,&old_request).is_err();if unused{unused_staged_upgrade(&records,&scope,&old_stage,&old_request)?;}
 Ok(UpdateReplacement{scope:scope.clone(),old_request,old_stage,unused,new_request:digest(new_request),snapshot:snapshot(&records,&scope)?,issued:std::time::Instant::now()})
}
impl UpdateReplacement {pub(super) fn unused(&self)->bool{self.unused} pub(super) fn challenge(&self)->String{digest(&json!([self.scope,self.old_request,self.old_stage,self.unused,self.new_request,self.snapshot,now().unwrap_or(0)]))}}

pub(super) struct BootstrapRetry{scope:String,request:String,snapshot:String}
/// Only a contiguous, strictly ordered prefix of exact verified absences may
/// precede the saved successful-uninstall ticket. No other records are skipped.
pub(super) fn bootstrap_retry(base:&Path,target:&Value,request:&Value,removal:&Value)->Result<Option<BootstrapRetry>,String>{
    let _serial=SERIAL.lock().map_err(|_|failure())?;let path=directory(base,false)?.ok_or_else(failure)?;
    let _writer=WriterLock::acquire(&path)?;let records=load(&path)?;let scope=scoped_digest(base,target)?;
    let scoped=records.iter().filter(|r|r.target_digest==scope).collect::<Vec<_>>();
    if scoped.first().is_none_or(|r|r.state!="verified_bootstrap_absence"){return Ok(None)}
    let clock=now()?;let request=digest(request);
    if scoped.len()<2||scoped.iter().any(|r|matches!(r.state.as_str(),"uncertain"|"dispatch_intent"))
        ||removal.as_object().is_none_or(|m|m.len()!=2)||!removal["id"].as_str().is_some_and(pin)||!removal["request_sha256"].as_str().is_some_and(pin){return Err(failure())}
    let count=scoped.iter().take_while(|r|r.state=="verified_bootstrap_absence").count();
    let uninstall=scoped.get(count).ok_or("Saved removal is absent behind the verified absence prefix")?;
    if scoped[..count].iter().any(|r|r.operation!="bootstrap"||r.request_digest!=request||r.recorded_at_ms>clock||r.observed_at_ms.is_none_or(|at|at<r.recorded_at_ms||at>clock))
        ||uninstall.operation!="uninstall"||uninstall.state!="response_received"||uninstall.response_ok!=Some(true)
        ||removal["id"]!=uninstall.id||removal["request_sha256"]!=uninstall.request_digest
        ||scoped[..=count].windows(2).any(|pair|pair[0].recorded_at_ms<=pair[1].observed_at_ms.unwrap_or(u64::MAX))
        ||scoped.iter().skip(count+1).any(|r|r.recorded_at_ms>=uninstall.recorded_at_ms){return Err("Saved reinstall ticket is not directly preceded by only exact, strictly ordered verified bootstrap absences".into())}
    Ok(Some(BootstrapRetry{scope:scope.clone(),request,snapshot:snapshot(&records,&scope)?}))
}

pub(super) fn require_resumable_scope(base:&Path,target:&Value)->Result<(),String>{
 let _serial=SERIAL.lock().map_err(|_|failure())?;
 let Some(path)=directory(base,false)? else{return Ok(())};let _writer=WriterLock::acquire(&path)?;
 let scope=scoped_digest(base,target)?;let records=load(&path)?;
 if records.iter().any(|r|r.target_digest==scope&&matches!(r.state.as_str(),"dispatch_intent"|"uncertain")){return Err("Read and reconcile the original unresolved outcome before another grant or dispatch".into())}
 if records.len()>=MAX_RECORDS{return Err("Local request journal is full; no new service-policy grant was staged".into())}Ok(())
}

pub struct Dispatch { directory: PathBuf, record: Record }
impl Dispatch {
    /// Caller must validate the typed target/request and obtain native consent first.
    pub fn begin(base: &Path, target: &Value, operation: &str, request: &Value) -> Result<Self, String> {Self::begin_checked(base,target,operation,request,None)}
    pub(super) fn begin_bootstrap(base:&Path,target:&Value,request:&Value,retry:Option<BootstrapRetry>)->Result<Self,String>{Self::begin_checked(base,target,"bootstrap",request,retry)}
    #[cfg(test)]
    pub(super) fn begin_digest(base:&Path,target:&Value,operation:&str,request_digest:String)->Result<Self,String>{
        if !pin(&request_digest){return Err(failure());}
        Self::begin_with_digest(base,target,operation,request_digest,None,None,None)
    }
    fn begin_checked(base:&Path,target:&Value,operation:&str,request:&Value,retry:Option<BootstrapRetry>)->Result<Self,String>{
        Self::begin_with_digest(base,target,operation,digest(request),retry,None,None)
    }
    pub(crate) fn begin_guest_stop(base:&Path,target:&Value,request:&Value,resume_request:&Value)->Result<Self,String>{
        if request["operation"]!="guest_stop"||resume_request["operation"]!="guest_resume"||request["parameters"]["guest_id"]!=resume_request["parameters"]["guest_id"]||!resume_request["parameters"]["create_request_sha256"].as_str().is_some_and(pin)||!resume_request["parameters"]["resume_sequence"].as_u64().is_some_and(|v|(1..=128).contains(&v)){return Err(failure())}
        Self::begin_with_digest(base,target,"guest_stop",digest(request),None,Some(&digest(resume_request)),None)
    }
    pub(super) fn begin_update_replacement(base:&Path,target:&Value,request:&Value,ticket:UpdateReplacement)->Result<Self,String>{
        Self::begin_with_digest(base,target,"update_stage",digest(request),None,None,Some(ticket))
    }
    fn begin_with_digest(base:&Path,target:&Value,operation:&str,request_digest:String,retry:Option<BootstrapRetry>,guest_stop:Option<&str>,replacement:Option<UpdateReplacement>)->Result<Self,String>{
        let _serial = SERIAL.lock().map_err(|_| failure())?;
        if !journaled_operation(operation) { return Err(failure()); }
        let directory = directory(base, true)?.ok_or_else(failure)?;
        let _writer = WriterLock::acquire(&directory)?;
        let records = load(&directory)?;
        let target_digest = scoped_digest(base,target)?;
        if let Some(ticket)=replacement{
            if operation!="update_stage"||ticket.issued.elapsed()>std::time::Duration::from_secs(120)||target_digest!=ticket.scope||request_digest!=ticket.new_request||snapshot(&records,&target_digest)?!=ticket.snapshot{return Err("Staged replacement journal changed; no update was sent".into())}
            if ticket.unused{unused_staged_upgrade(&records,&target_digest,&ticket.old_stage,&ticket.old_request)?;}else{replaceable_upgrade(&records,&target_digest,&ticket.old_request)?;}
        }
        if let Some(ticket)=retry{if operation!="bootstrap"||target_digest!=ticket.scope||request_digest!=ticket.request||snapshot(&records,&target_digest)?!=ticket.snapshot{return Err("Reinstallation retry journal changed; no bootstrap was sent".into())}}
        let pending:Vec<_>=records.iter().filter(|r|r.target_digest==target_digest&&matches!(r.state.as_str(),"dispatch_intent"|"uncertain")).collect();
        let permitted=if let Some(resume)=guest_stop {
            if pending.is_empty(){None}else{
                if operation!="guest_stop"||pending.len()!=1||pending[0].operation!="guest_resume"||pending[0].state!="uncertain"||pending[0].request_digest!=resume{return Err(failure())}
                let latest:Vec<_>=records.iter().filter(|r|r.target_digest==target_digest&&r.recorded_at_ms>=pending[0].recorded_at_ms).collect();
                if latest.len()!=1{return Err(failure())}Some(pending[0].id.as_str())
            }
        }else{None};
        if pending.iter().any(|r|Some(r.id.as_str())!=permitted) {
            return Err("An earlier local dispatch for this target has an uncertain outcome. Reconcile the target through a qualified procedure before another mutation; Portal will not replay or clear it automatically.".into());
        }
        if records.len() >= MAX_RECORDS { return Err("Local request journal is full. Records are retained; another mutation requires an approved retention procedure.".into()); }
        let recorded_at_ms = now()?;
        let id = digest(&json!([target_digest, request_digest, recorded_at_ms, std::process::id(), records.len()]));
        let record = Record { version: 1, id, target_digest, request_digest, operation: operation.into(), recorded_at_ms, observed_at_ms: None, state: "dispatch_intent".into(), response_ok: None };
        write(&directory, &record, true)?;
        Ok(Self { directory, record })
    }
    /// A valid response is local transport evidence, never remote job completion.
    pub fn finish(mut self, result: &Result<Value, String>) -> Result<(), String> {
        let _serial = SERIAL.lock().map_err(|_| failure())?;
        let _writer = WriterLock::acquire(&self.directory)?;
        let records = load(&self.directory)?;
        let recorded=records.iter().find(|r| r.id==self.record.id).ok_or_else(failure)?;
        // A read from another Portal process may already have confirmed durable
        // completion while the original transport response was still in flight.
        if recorded.state=="verified_target_outcome" {return Ok(());}
        if recorded.state!="dispatch_intent" {return Err(failure());}
        self.record.observed_at_ms = Some(now()?);
        self.record.response_ok = result.as_ref().ok().filter(|v| v["version"] == 1).and_then(|v| v["ok"].as_bool());
        self.record.state = if self.record.response_ok.is_some() { "response_received" } else { "uncertain" }.into();
        write(&self.directory, &self.record, false)
    }
}

/// No retries, clearing, or inferred failure. A target status can reconcile
/// only the matching original operation with an independently verified receipt.
pub(super) fn reconcile_controller_ssh(base:&Path,target:&Value,request_digest:&str,expected:&Value)->Result<(),String>{
    if !pin(request_digest){return Err(failure())}
    let _serial=SERIAL.lock().map_err(|_|failure())?;
    let directory=directory(base,false)?.ok_or_else(failure)?;
    let _writer=WriterLock::acquire(&directory)?;
    let records=load(&directory)?;
    if serde_json::to_value(&records).map_err(|_|failure())?!=expected["records"]{return Err("Original SSH repair journal changed; no reconciliation was recorded".into())}
    let scope=scoped_digest(base,target)?;
    let mut record=records.iter().filter(|r|r.target_digest==scope).max_by_key(|r|r.recorded_at_ms).cloned().ok_or_else(failure)?;
    if record.operation!="controller_ssh_repair"||record.request_digest!=request_digest||!matches!(record.state.as_str(),"dispatch_intent"|"uncertain")
        ||records.iter().any(|r|r.target_digest==scope&&r.id!=record.id&&r.recorded_at_ms>=record.recorded_at_ms){return Err(failure())}
    record.state="verified_target_outcome".into();record.observed_at_ms=Some(now()?);record.response_ok=Some(true);
    write(&directory,&record,false)
}

/// One original failed metadata request, observed by the bounded native cleanup.
/// It cannot reconcile a caller-selected request, grant authority, or replay it.
pub(crate) fn reconcile_gateway_metadata_rejection(base:&Path,target:&Value,proof:&Value)->Result<(),String>{
 if *target!=json!({"kind":"remote","host":"167.86.83.83","port":22,"root":"/opt/synergy"})
  ||proof["ok"]!=true||proof["result"]["schema"]!="synergy-gateway-access-cleanup-v1"
  ||proof["result"]["authorization_outcome"]!="rejected_before_write"
  ||proof["result"]["host"]!="167.86.83.83"||proof["result"]["account"]["uid"]!=61900
  ||proof["result"]["controller_sha256"]!="2c6f3ca6e1f57e4af35ce4170c11f56f904af51042d092be90cb7ccba2a5e285"
  ||proof["result"]["policy_sha256"]!="85cb993c6a5e99b41480166a3a418dd9e668e3ef3d06bd0ac602bfdbc0b19513"
  ||proof["result"]["record_sha256"]!="64c89d965abf9a3904f41fcdc22e2aff3f8169dbced0d4dfcd8f3018ffa81bd5"
  ||!proof["review_sha256"].as_str().is_some_and(pin)
  ||proof["review_sha256"]!=digest(&proof["result"]){return Err(failure())}
 let _serial=SERIAL.lock().map_err(|_|failure())?;
 let path=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&path)?;
 let scope=scoped_digest(base,target)?;let records=load(&path)?;
 let mut original=records.iter().find(|r|r.id=="b11b6b8eb3e5b2a6c079469806f880fca8bf2c3924db2eef630a703bd1370b60").ok_or_else(failure)?.clone();
 if original.target_digest!=scope||original.operation!="gateway_metadata_restore"
  ||original.request_digest!="7bad96dfbca8825775bebe9537f29175e3e3f0b3fd7019f45953d2f065276b80"
  ||records.iter().any(|r|r.target_digest==scope&&r.id!=original.id&&matches!(r.state.as_str(),"dispatch_intent"|"uncertain")){return Err(failure())}
 if original.state=="verified_gateway_metadata_not_applied"&&original.response_ok==Some(false){return Ok(())}
 if original.state!="uncertain"||original.response_ok.is_some(){return Err(failure())}
 let observed=now()?;if original.observed_at_ms.is_none_or(|at|at>observed){return Err(failure())}
 original.state="verified_gateway_metadata_not_applied".into();original.response_ok=Some(false);original.observed_at_ms=Some(observed);
 write(&path,&original,false)
}
/// A short-lived native observation ticket, never a grant or dispatch request.
/// Public pins originate in the authenticated native installation/provider owner.
pub(super) struct VpnResumeFailure {
 id:String,scope:String,request:String,snapshot:String,expected:Value,
 challenge:String,issued:std::time::Instant,
}
impl VpnResumeFailure {pub(super) fn challenge(&self)->&str{&self.challenge}}
fn vpn_resume_failure_candidate<'a>(records:&'a [Record],scope:&str,request:&str)->Result<&'a Record,String>{
 let mut candidates=records.iter().filter(|r|r.target_digest==scope&&r.operation=="vpn_resume"&&r.request_digest==request
  &&r.state=="uncertain"&&r.response_ok.is_none()&&r.observed_at_ms.is_some_and(|at|at>=r.recorded_at_ms));
 let record=candidates.next().ok_or_else(failure)?;
 if candidates.next().is_some()||records.iter().any(|r|r.target_digest==scope&&r.id!=record.id
  &&(r.recorded_at_ms>=record.recorded_at_ms||matches!(r.state.as_str(),"dispatch_intent"|"uncertain"))){return Err(failure())}Ok(record)
}
fn vpn_failure_pins(target:&Value,expected:&Value)->Result<(),String>{
 use base64::Engine;
 let fields=["binding","provider_sha256","account_id","peer_id","name","ip","original_enrollment_sha256","original_server_binding_sha256","wireguard_public_key"];
 if expected.as_object().is_none_or(|o|o.len()!=fields.len()||fields.iter().any(|k|!o.contains_key(*k)))
  ||expected["binding"]["target_sha256"]!=digest(target)
  ||["provider_sha256","original_enrollment_sha256","original_server_binding_sha256"].iter().any(|k|!expected[*k].as_str().is_some_and(pin))
  ||["manifest_sha256","formation_sha256"].iter().any(|k|!expected["binding"][*k].as_str().is_some_and(pin))
  ||!expected["binding"]["network_id"].as_str().is_some_and(|s|!s.is_empty()&&s.len()<=128)
  ||!expected["binding"]["chain_id"].as_u64().is_some_and(|v|v>0)
  ||["account_id","peer_id","name"].iter().any(|k|!expected[*k].as_str().is_some_and(|s|!s.is_empty()&&s.len()<=128&&s.is_ascii()&&!s.bytes().any(|b|b.is_ascii_control())))
  ||!expected["ip"].as_str().is_some_and(|s|s.parse::<std::net::IpAddr>().is_ok())
  ||!expected["wireguard_public_key"].as_str().is_some_and(|s|base64::engine::general_purpose::STANDARD.decode(s).is_ok_and(|v|v.len()==32&&v.iter().any(|b|*b!=0))){return Err(failure())}Ok(())
}
pub(super) fn vpn_resume_failure_ticket(base:&Path,target:&Value,request:&str,expected:&Value)->Result<VpnResumeFailure,String>{
 if !pin(request){return Err(failure())}vpn_failure_pins(target,expected)?;
 let _serial=SERIAL.lock().map_err(|_|failure())?;let path=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&path)?;
 let records=load(&path)?;let scope=scoped_digest(base,target)?;
 let record=vpn_resume_failure_candidate(&records,&scope,request)?;
 let snapshot=snapshot(&records,&scope)?;
 let challenge=digest(&json!(["vpn-resume-failure-v1",record.id,scope,request,snapshot,expected,now()?,std::process::id()]));
 Ok(VpnResumeFailure{id:record.id.clone(),scope,request:request.into(),snapshot,expected:expected.clone(),challenge,issued:std::time::Instant::now()})
}
pub(super) fn verify_vpn_resume_failed(base:&Path,target:&Value,ticket:VpnResumeFailure,local:&Value,provider:&Value)->Result<(),String>{
 vpn_failure_pins(target,&ticket.expected)?;
 if ticket.issued.elapsed()>std::time::Duration::from_secs(120)
  ||local["schema"]!="nodenetwork-vpn-reauthorization-preflight-v1"||local["challenge"]!=ticket.challenge||local["request_sha256"]!=ticket.request
  ||local["resume_consumed"]!=true||local["resume_audit_count"]!=1||local["resume_grant_present"]!=false
  ||local["daemon_status"]!="NeedsLogin"||local["node_stopped"]!=true||local["mutation_performed"]!=false
  ||["binding","original_enrollment_sha256","original_server_binding_sha256","wireguard_public_key"].iter().any(|k|local[*k]!=ticket.expected[*k])
  ||provider["schema"]!="nodenetwork-vpn-bound-peer-observation-v1"||provider["peer_present"]!=false||provider["peer_absence_verified"]!=true
  ||provider["connected"]!=false||provider["mutation_performed"]!=false
  ||["binding","provider_sha256","account_id","peer_id","name","ip"].iter().any(|k|provider[*k]!=ticket.expected[*k]){return Err(failure())}
 let _serial=SERIAL.lock().map_err(|_|failure())?;let path=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&path)?;
 let mut records=load(&path)?;let scope=scoped_digest(base,target)?;
 if scope!=ticket.scope||snapshot(&records,&scope)?!=ticket.snapshot{return Err("Original VPN resume journal changed during observation; nothing reconciled".into())}
 if vpn_resume_failure_candidate(&records,&scope,&ticket.request)?.id!=ticket.id{return Err(failure())}
 let record=records.iter_mut().find(|r|r.id==ticket.id).ok_or_else(failure)?;let observed=now()?;
 if observed<record.observed_at_ms.unwrap_or(record.recorded_at_ms){return Err(failure())}
 record.state="verified_vpn_resume_failed".into();record.response_ok=Some(false);record.observed_at_ms=Some(observed);write(&path,record,false)
}

pub(crate) fn reconcile_verified(base:&Path,target:&Value,operation:&str,request_digest:&str)->Result<bool,String>{
    if !reconcilable_operation(operation) || !pin(request_digest) { return Err(failure()); }
    let _serial=SERIAL.lock().map_err(|_|failure())?;
    let Some(directory)=directory(base,false)? else{return Ok(false);};
    let _writer=WriterLock::acquire(&directory)?;
    let target_digest=scoped_digest(base,target)?;
    let Some(mut record)=load(&directory)?.into_iter().find(|r|r.target_digest==target_digest&&r.operation==operation&&r.request_digest==request_digest&&matches!(r.state.as_str(),"dispatch_intent"|"uncertain"))else{return Ok(false);};
    record.state="verified_target_outcome".into();
    record.observed_at_ms=Some(now()?);
    record.response_ok=Some(true);
    write(&directory,&record,false)?;
    Ok(true)
}

fn inspect_records(base: &Path) -> Result<Vec<Record>, String> {
    let _serial = SERIAL.lock().map_err(|_| failure())?;
    let lock = base.join("nodenetwork-requests-v1.lock");
    match fs::symlink_metadata(&lock) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
        _ => return Err("Local request journal writer is busy or interrupted. History is unavailable; no empty state is inferred.".into()),
    }
    match directory(base, false)? { Some(path) => load(&path), None => Ok(Vec::new()) }
}

#[derive(Clone, Copy)]
pub(super) enum CustodyReceiptKind { GenesisStaging, GenesisBinding, Formation, Identity }

impl CustodyReceiptKind {
    pub(super) fn operation(self) -> &'static str {
        match self { Self::GenesisStaging => "genesis_stage", Self::GenesisBinding => "genesis_bind", Self::Formation => "formation_prepare", Self::Identity => "identity_generate" }
    }

    pub(super) fn label(self) -> &'static str {
        match self { Self::GenesisStaging => "Genesis staging", Self::GenesisBinding => "Genesis binding", Self::Formation => "formation preparation", Self::Identity => "identity preparation" }
    }
}

pub(super) fn unresolved_custody_receipt(base: &Path, target: &Value, record_id: &str, kind: CustodyReceiptKind) -> Result<Record, String> {
    unresolved_dispatch(base,target,record_id,kind.operation(),kind.label())
}

pub(super) fn unresolved_software_receipt(base: &Path, target: &Value, record_id: &str, operation: &str, request_digest: &str) -> Result<Record, String> {
    if !matches!(operation,"install"|"upgrade") { return Err("Select a supported installation receipt review.".into()); }
    let record=unresolved_dispatch(base,target,record_id,operation,operation)?;
    if record.request_digest!=request_digest {
        return Err(match operation {
            "install"=>"The entered references and validator identity do not match this install dispatch.",
            _=>"The entered release and manifest do not match this upgrade dispatch.",
        }.into());
    }
    Ok(record)
}

fn unresolved_dispatch(base: &Path, target: &Value, record_id: &str, operation: &str, label: &str) -> Result<Record, String> {
    if !pin(record_id) { return Err(format!("Select an exact local {label} journal entry.")); }
    let target_digest = scoped_digest(base,target)?;
    inspect_records(base)?.into_iter().find(|record| record.id == record_id && record.target_digest == target_digest
        && record.operation == operation && matches!(record.state.as_str(), "dispatch_intent" | "uncertain"))
        .ok_or_else(|| format!("The unresolved {label} entry does not match this target. Refresh local history and select it again."))
}

pub(super) struct TreasuryNotApplied{original:Value,scope:String,snapshot:String,issued:std::time::Instant}
pub(super) fn treasury_not_applied_ticket(base:&Path,target:&Value)->Result<TreasuryNotApplied,String>{
 let _serial=SERIAL.lock().map_err(|_|failure())?;let directory=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&directory)?;
 let scope=scoped_digest(base,target)?;let records=load(&directory)?;let original=treasury_original_records(&records,&scope)?;
 Ok(TreasuryNotApplied{original,scope:scope.clone(),snapshot:snapshot(&records,&scope)?,issued:std::time::Instant::now()})
}
impl TreasuryNotApplied{pub(super) fn original(&self)->&Value{&self.original}}
pub(super) fn verify_treasury_not_applied(base:&Path,target:&Value,ticket:TreasuryNotApplied,commit:impl FnOnce()->Result<(),String>)->Result<(),String>{
 let _serial=SERIAL.lock().map_err(|_|failure())?;let directory=directory(base,false)?.ok_or_else(failure)?;let _writer=WriterLock::acquire(&directory)?;let records=load(&directory)?;let scope=scoped_digest(base,target)?;
 if ticket.issued.elapsed()>std::time::Duration::from_secs(120)||scope!=ticket.scope||snapshot(&records,&scope)?!=ticket.snapshot||treasury_original_records(&records,&scope)?!=ticket.original{return Err(failure())}
 let id=ticket.original["id"].as_str().ok_or_else(failure)?;let current=records.iter().find(|r|r.id==id).ok_or_else(failure)?;let observed=now()?;
 if observed<current.observed_at_ms.unwrap_or(current.recorded_at_ms){return Err(failure())}
 commit()?;let mut changed=current.clone();changed.state="verified_treasury_prepare_not_applied".into();changed.response_ok=Some(false);changed.observed_at_ms=Some(observed);write(&directory,&changed,false)
}

pub(super) fn treasury_phase_original(base:&Path,target:&Value)->Result<Value,String>{
 let scope=scoped_digest(base,target)?;let records=inspect_records(base)?;treasury_original_records(&records,&scope)
}
fn treasury_original_records(records:&[Record],scope:&str)->Result<Value,String>{
 let mut selected=records.iter().filter(|r|r.target_digest==scope).collect::<Vec<_>>();selected.sort_by_key(|r|r.recorded_at_ms);
 let r=selected.last().ok_or("No original treasury preparation is available")?;
 if r.operation!="treasury_send_prepare"||r.state!="uncertain"||r.response_ok.is_some()||r.observed_at_ms.is_none_or(|t|t<r.recorded_at_ms)||selected.iter().any(|v|v.id!=r.id&&(v.recorded_at_ms>=r.recorded_at_ms||matches!(v.state.as_str(),"uncertain"|"dispatch_intent"))){return Err("Select the unchanged original uncertain treasury preparation; no diagnostic replay is allowed".into())}
 serde_json::to_value(r).map_err(|_|failure())
}

pub fn inspect(base: &Path) -> Result<Value, String> {
    let records = inspect_records(base)?;
    Ok(json!({"schema":"nodenetwork-local-requests-v1", "records":records, "limit":MAX_RECORDS,
        "remoteJobRecovery":false, "automaticReplay":false}))
}

pub(crate) fn reconcile_guest_stopped(base:&Path,target:&Value,resume:&str,stop:&str)->Result<bool,String>{
    if !pin(resume)||!pin(stop){return Err(failure())}
    let _serial=SERIAL.lock().map_err(|_|failure())?;
    let Some(directory)=directory(base,false)? else{return Ok(false)};
    let _writer=WriterLock::acquire(&directory)?;let records=load(&directory)?;let scope=scoped_digest(base,target)?;
    let scoped:Vec<_>=records.iter().filter(|r|r.target_digest==scope).collect();
    let Some(original)=scoped.iter().find(|r|r.operation=="guest_resume"&&r.request_digest==resume&&matches!(r.state.as_str(),"uncertain"|"verified_guest_resume_stopped"))else{return Ok(false)};
    let Some(stopped)=scoped.iter().filter(|r|r.operation=="guest_stop"&&r.request_digest==stop&&r.recorded_at_ms>original.recorded_at_ms).max_by_key(|r|r.recorded_at_ms)else{return Err(failure())};
    if scoped.iter().any(|r|r.id!=original.id&&r.id!=stopped.id&&matches!(r.state.as_str(),"dispatch_intent"|"uncertain"))
        ||scoped.iter().any(|r|r.id!=stopped.id&&r.recorded_at_ms>=stopped.recorded_at_ms)
        ||!matches!(stopped.state.as_str(),"dispatch_intent"|"uncertain"|"response_received"|"verified_target_outcome")
        ||stopped.response_ok==Some(false){return Err(failure())}
    let mut stopped=(**stopped).clone();stopped.state="verified_target_outcome".into();stopped.observed_at_ms=Some(now()?);stopped.response_ok=Some(true);write(&directory,&stopped,false)?;
    let mut original=(**original).clone();original.state="verified_guest_resume_stopped".into();original.observed_at_ms=Some(now()?);original.response_ok=Some(false);write(&directory,&original,false)?;
    Ok(true)
}

#[cfg(test)]mod reinstallation_tests{
 use super::*;
 struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn scratch()->Cleanup{static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);let p=std::env::temp_dir().canonicalize().unwrap().join(format!("nn-incarnation-{}-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));fs::create_dir(&p).unwrap();Cleanup(p)}
 #[test]fn exact_guest_remove_readback_preserves_original_uncertain_request(){
  let c=scratch();let target=json!({"kind":"remote","host":"73.79.66.255","port":5619,"root":"/opt/synergy"});
  let request=json!({"version":1,"operation":"guest_remove","parameters":{"guest_id":"validator-05"}});
  Dispatch::begin(&c.0,&target,"guest_remove",&request).unwrap().finish(&Err("lost result".into())).unwrap();
  let path=directory(&c.0,false).unwrap().unwrap();let original=load(&path).unwrap().remove(0);
  reconcile_verified(&c.0,&target,"guest_remove",&"f".repeat(64)).unwrap();
  assert!(load(&path).unwrap()[0]==original);
  reconcile_verified(&c.0,&target,"guest_remove",&digest(&request)).unwrap();
  let verified=load(&path).unwrap().remove(0);assert_eq!(verified.id,original.id);assert_eq!(verified.request_digest,original.request_digest);assert_eq!(verified.recorded_at_ms,original.recorded_at_ms);assert_eq!(verified.state,"verified_target_outcome");assert_eq!(verified.response_ok,Some(true));
  reconcile_verified(&c.0,&target,"guest_remove",&digest(&request)).unwrap();assert_eq!(load(&path).unwrap().len(),1);
 }
 fn pure_upgrade_proof(request:&Value,challenge:&str)->Value{json!({"schema":"nodenetwork-upgrade-observation-v1","vpn_observation":{},"pending_intent_stage":null,"pending_registered":null,"guard_migration_present":false,"guard_migration_already_complete_verified":false,"guard_observation":null,"guard_observation_error":null,"wallet_release_present":false,"old_guest_package_members":[],"old_guest_feature":null,"challenge":challenge,"request_sha256":digest(request),"installed_manifest_sha256":request["parameters"]["manifest_sha256"],"intent_present":false,"exact_completion":true,"upgrade_completed_verified":true,"mutation_performed":false,"custody_configuration_and_services_preserved":true,"conformance_error":null,"package_mismatches":[],"undeclared_members":[],"removed_empty_directories":[]})}
 #[test]fn pure_read_upgrade_completion_is_exact_closed_fresh_and_preserves_original_identity(){
  let c=scratch();let target=json!({"kind":"remote","host":"62.146.182.209","port":22,"root":"/opt/synergy"});let request=json!({"version":1,"operation":"upgrade","parameters":{"release_id":"exact","manifest_sha256":"a".repeat(64)}});
  Dispatch::begin(&c.0,&target,"upgrade",&request).unwrap().finish(&Err("lost ACK".into())).unwrap();let path=directory(&c.0,false).unwrap().unwrap();let original=load(&path).unwrap().remove(0);
  let ticket=read_only_upgrade_completion_ticket(&c.0,&target,&original.id,&request).unwrap().unwrap();assert_eq!(ticket.challenge(),ticket.challenge());let template=pure_upgrade_proof(&request,ticket.challenge());
  for field in template.as_object().unwrap().keys(){let ticket=read_only_upgrade_completion_ticket(&c.0,&target,&original.id,&request).unwrap().unwrap();let mut missing=pure_upgrade_proof(&request,ticket.challenge());missing.as_object_mut().unwrap().remove(field);assert!(verify_read_only_upgrade_completed(&c.0,&target,&request,ticket,&missing).is_err(),"missing {field}");}
  for(field,value)in[("challenge",json!("f".repeat(64))),("request_sha256",json!("f".repeat(64))),("installed_manifest_sha256",json!("f".repeat(64))),("schema",json!("foreign")),("mutation_performed",json!(true)),("intent_present",json!(true)),("exact_completion",json!(false)),("upgrade_completed_verified",json!(false)),("custody_configuration_and_services_preserved",json!(false)),("conformance_error",json!("error")),("package_mismatches",json!(["member"])),("undeclared_members",json!(["member"])),("removed_empty_directories",json!(["lib/guest-tools"])),("guard_migration_present",json!(true)),("pending_intent_stage",json!("commissioned")),("wallet_release_present",json!(true)),("unexpected",json!(true))]{
   let ticket=read_only_upgrade_completion_ticket(&c.0,&target,&original.id,&request).unwrap().unwrap();let mut wrong=pure_upgrade_proof(&request,ticket.challenge());wrong[field]=value;assert!(verify_read_only_upgrade_completed(&c.0,&target,&request,ticket,&wrong).is_err(),"{field}");assert!(load(&path).unwrap()[0]==original);
  }
  let mut stale=read_only_upgrade_completion_ticket(&c.0,&target,&original.id,&request).unwrap().unwrap();let proof=pure_upgrade_proof(&request,stale.challenge());stale.original.issued-=std::time::Duration::from_secs(121);assert!(verify_read_only_upgrade_completed(&c.0,&target,&request,stale,&proof).is_err());
  let ticket=read_only_upgrade_completion_ticket(&c.0,&target,&original.id,&request).unwrap().unwrap();let proof=pure_upgrade_proof(&request,ticket.challenge());assert!(verify_read_only_upgrade_completed(&c.0,&json!({"host":"foreign"}),&request,ticket,&proof).is_err());
  let ticket=read_only_upgrade_completion_ticket(&c.0,&target,&original.id,&request).unwrap().unwrap();let proof=pure_upgrade_proof(&request,ticket.challenge());let mut other=request.clone();other["parameters"]["release_id"]=json!("other");assert!(verify_read_only_upgrade_completed(&c.0,&target,&other,ticket,&proof).is_err());
  let ticket=read_only_upgrade_completion_ticket(&c.0,&target,&original.id,&request).unwrap().unwrap();let proof=pure_upgrade_proof(&request,ticket.challenge());let mut changed=original.clone();changed.observed_at_ms=Some(original.observed_at_ms.unwrap()+1);write(&path,&changed,false).unwrap();assert!(verify_read_only_upgrade_completed(&c.0,&target,&request,ticket,&proof).is_err());write(&path,&original,false).unwrap();
  let ticket=read_only_upgrade_completion_ticket(&c.0,&target,&original.id,&request).unwrap().unwrap();let proof=pure_upgrade_proof(&request,ticket.challenge());verify_read_only_upgrade_completed(&c.0,&target,&request,ticket,&proof).unwrap();let final_record=load(&path).unwrap().remove(0);
  assert_eq!(final_record.id,original.id);assert_eq!(final_record.request_digest,original.request_digest);assert_eq!(final_record.recorded_at_ms,original.recorded_at_ms);assert_eq!(final_record.state,"verified_target_outcome");assert_eq!(final_record.response_ok,Some(true));
  assert!(read_only_upgrade_completion_ticket(&c.0,&target,&original.id,&request).unwrap().is_none());assert!(load(&path).unwrap()[0]==final_record);assert!(require_resumable_scope(&c.0,&target).is_ok());
 }
 #[test]fn original_upgrade_completion_requires_full_exact_proof_and_preserves_identity(){
  let c=scratch();let target=json!({"host":"pinned","root":"/opt/synergy"});let request=json!({"version":1,"operation":"upgrade","parameters":{"release_id":"exact","manifest_sha256":"a".repeat(64)}});
  Dispatch::begin(&c.0,&target,"upgrade",&request).unwrap().finish(&Err("lost result".into())).unwrap();
  let path=directory(&c.0,false).unwrap().unwrap();let original=load(&path).unwrap().remove(0);
  let proof=json!({"schema":"nodenetwork-upgrade-observation-v1","request_sha256":digest(&request),"installed_manifest_sha256":"a".repeat(64),"intent_present":false,"exact_completion":true,"upgrade_completed_verified":true,"mutation_performed":true,"custody_configuration_and_services_preserved":true,"conformance_error":null,"package_mismatches":[],"undeclared_members":[],"removed_empty_directories":["lib/guest-tools/bin","lib/guest-tools/lib","lib/guest-tools"]});
  for field in ["exact_completion","upgrade_completed_verified","custody_configuration_and_services_preserved"]{
   let mut wrong=proof.clone();wrong[field]=json!(false);let ticket=upgrade_not_applied_ticket(&c.0,&target,&original.id,&request).unwrap();
   assert!(verify_upgrade_completed(&c.0,&target,&request,ticket,&wrong).is_err());assert_eq!(load(&path).unwrap()[0].state,"uncertain");
  }
  let ticket=upgrade_not_applied_ticket(&c.0,&target,&original.id,&request).unwrap();verify_upgrade_completed(&c.0,&target,&request,ticket,&proof).unwrap();
  let final_record=load(&path).unwrap().remove(0);assert_eq!(final_record.id,original.id);assert_eq!(final_record.request_digest,original.request_digest);assert_eq!(final_record.state,"verified_target_outcome");assert_eq!(final_record.response_ok,Some(true));
  assert!(upgrade_not_applied_ticket(&c.0,&target,&original.id,&request).is_err());
 }
 #[test]fn exact_gateway_metadata_rejection_preserves_request_and_fails_closed_on_foreign_proof(){
  let c=scratch();let target=json!({"kind":"remote","host":"167.86.83.83","port":22,"root":"/opt/synergy"});let path=directory(&c.0,true).unwrap().unwrap();
  let record=Record{version:1,id:"b11b6b8eb3e5b2a6c079469806f880fca8bf2c3924db2eef630a703bd1370b60".into(),target_digest:scoped_digest(&c.0,&target).unwrap(),request_digest:"7bad96dfbca8825775bebe9537f29175e3e3f0b3fd7019f45953d2f065276b80".into(),operation:"gateway_metadata_restore".into(),recorded_at_ms:1,observed_at_ms:Some(2),state:"uncertain".into(),response_ok:None};write(&path,&record,true).unwrap();
  let mut proof=json!({"ok":true,"review_sha256":"a".repeat(64),"result":{"schema":"synergy-gateway-access-cleanup-v1","authorization_outcome":"rejected_before_write","host":"167.86.83.83","account":{"uid":61900},"controller_sha256":"2c6f3ca6e1f57e4af35ce4170c11f56f904af51042d092be90cb7ccba2a5e285","policy_sha256":"85cb993c6a5e99b41480166a3a418dd9e668e3ef3d06bd0ac602bfdbc0b19513","record_sha256":"64c89d965abf9a3904f41fcdc22e2aff3f8169dbced0d4dfcd8f3018ffa81bd5"}});
  proof["review_sha256"]=json!(digest(&proof["result"]));
  let mut wrong=proof.clone();wrong["result"]["policy_sha256"]=json!("f".repeat(64));assert!(reconcile_gateway_metadata_rejection(&c.0,&target,&wrong).is_err());assert!(reconcile_gateway_metadata_rejection(&c.0,&json!({"host":"foreign"}),&proof).is_err());assert!(load(&path).unwrap()[0]==record);
  reconcile_gateway_metadata_rejection(&c.0,&target,&proof).unwrap();let final_record=load(&path).unwrap().remove(0);assert_eq!(final_record.request_digest,record.request_digest);assert_eq!(final_record.id,record.id);assert_eq!(final_record.state,"verified_gateway_metadata_not_applied");assert_eq!(final_record.response_ok,Some(false));reconcile_gateway_metadata_rejection(&c.0,&target,&proof).unwrap();
 }
 #[test]fn gateway_control_origin_survives_upgrade_but_not_pending_mutations_or_a_new_incarnation(){
  let c=scratch();let target=json!({"host":"pinned"});let install=json!({"operation":"gateway_install","master":"original"});
  Dispatch::begin(&c.0,&target,"gateway_install",&install).unwrap().finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
  Dispatch::begin(&c.0,&target,"upgrade",&json!({"master":"new"})).unwrap().finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
  assert_eq!(installed_gateway_origin(&c.0,&target,&digest(&install)).unwrap()["request_digest"],digest(&install));
  assert!(installed_gateway_origin(&c.0,&target,&"f".repeat(64)).is_err());
  Dispatch::begin(&c.0,&target,"stop",&json!({"attempt":1})).unwrap().finish(&Err("lost".into())).unwrap();
  assert!(installed_gateway_origin(&c.0,&target,&digest(&install)).is_err());
  let d=scratch();Dispatch::begin(&d.0,&target,"gateway_install",&install).unwrap().finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
  Dispatch::begin(&d.0,&target,"uninstall",&json!({"scope":"exact"})).unwrap().finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
  assert!(installed_gateway_origin(&d.0,&target,&digest(&install)).is_err());
 }
 #[test]fn controller_ssh_repair_positive_reconcile_is_exact_snapshot_cas(){
  let c=scratch();let target=json!({"host":"pinned"});let request=json!({"operation":"controller_ssh_repair","release":"fixed"});
  Dispatch::begin(&c.0,&target,"controller_ssh_repair",&request).unwrap().finish(&Err("lost".into())).unwrap();
  let expected=inspect(&c.0).unwrap();let key=digest(&request);
  assert!(reconcile_controller_ssh(&c.0,&json!({"host":"foreign"}),&key,&expected).is_err());
  let mut stale=expected.clone();stale["records"][0]["request_digest"]=json!("f".repeat(64));
  assert!(reconcile_controller_ssh(&c.0,&target,&key,&stale).is_err());
  assert!(reconcile_controller_ssh(&c.0,&target,&"e".repeat(64),&expected).is_err());
  assert_eq!(inspect(&c.0).unwrap(),expected);
  reconcile_controller_ssh(&c.0,&target,&key,&expected).unwrap();
  let observed=inspect(&c.0).unwrap();assert_eq!(observed["records"][0]["state"],"verified_target_outcome");
  assert_eq!(observed["records"][0]["response_ok"],true);
 }
 #[test]fn treasury_nonapplication_is_fresh_exact_false_cas_and_durable_before_release(){
 let c=scratch();let target=json!({"host":"pinned"});let r=json!({"version":1,"operation":"treasury_send_prepare","parameters":{"nonce":0}});
 Dispatch::begin(&c.0,&target,"treasury_send_prepare",&r).unwrap().finish(&Err("lost".into())).unwrap();
 let mut stale=treasury_not_applied_ticket(&c.0,&target).unwrap();stale.issued-=std::time::Duration::from_secs(121);assert!(verify_treasury_not_applied(&c.0,&target,stale,||panic!("stale commit")).is_err());
 let ticket=treasury_not_applied_ticket(&c.0,&target).unwrap();assert!(verify_treasury_not_applied(&c.0,&json!({"host":"foreign"}),ticket,||panic!("foreign commit")).is_err());
 let ticket=treasury_not_applied_ticket(&c.0,&target).unwrap();assert!(verify_treasury_not_applied(&c.0,&target,ticket,||Err("durable receipt interrupted".into())).is_err());assert_eq!(inspect(&c.0).unwrap()["records"][0]["state"],"uncertain");assert!(require_resumable_scope(&c.0,&target).is_err());
 let ticket=treasury_not_applied_ticket(&c.0,&target).unwrap();let directory=directory(&c.0,false).unwrap().unwrap();let mut changed=load(&directory).unwrap()[0].clone();changed.request_digest="f".repeat(64);write(&directory,&changed,false).unwrap();assert!(verify_treasury_not_applied(&c.0,&target,ticket,||panic!("changed commit")).is_err());changed.request_digest=digest(&r);write(&directory,&changed,false).unwrap();
 let ticket=treasury_not_applied_ticket(&c.0,&target).unwrap();verify_treasury_not_applied(&c.0,&target,ticket,||Ok(())).unwrap();let v=inspect(&c.0).unwrap();assert_eq!(v["records"][0]["state"],"verified_treasury_prepare_not_applied");assert_eq!(v["records"][0]["response_ok"],false);require_resumable_scope(&c.0,&target).unwrap();assert!(treasury_not_applied_ticket(&c.0,&target).is_err());
 }
 #[test]fn treasury_phase_original_requires_exact_sole_latest_uncertainty_and_never_writes(){
 let c=scratch();let target=json!({"host":"pinned"});let r=json!({"version":1,"operation":"treasury_send_prepare","parameters":{"nonce":0}});
 Dispatch::begin(&c.0,&target,"treasury_send_prepare",&r).unwrap().finish(&Err("lost".into())).unwrap();let before=inspect(&c.0).unwrap();let original=treasury_phase_original(&c.0,&target).unwrap();assert_eq!(original["request_digest"],digest(&r));assert_eq!(inspect(&c.0).unwrap(),before);assert!(treasury_phase_original(&c.0,&json!({"host":"foreign"})).is_err());
 let directory=directory(&c.0,false).unwrap().unwrap();let mut newer=load(&directory).unwrap()[0].clone();newer.id="f".repeat(64);newer.operation="register".into();newer.recorded_at_ms+=1;newer.observed_at_ms=Some(newer.recorded_at_ms+1);newer.state="response_received".into();newer.response_ok=Some(true);write(&directory,&newer,true).unwrap();assert!(treasury_phase_original(&c.0,&target).is_err());
 }
 #[test]fn transport_nonapplication_cas_is_false_exact_fresh_and_never_replays(){
  let c=scratch();let target=json!({"host":"pinned","root":"/opt/synergy"});let request=json!({"operation":"commission","artifact_sha256":{"fixed":"a".repeat(64)}});let key=digest(&request);
  Dispatch::begin(&c.0,&target,"authorization_stage",&request).unwrap().finish(&Err("lost reply".into())).unwrap();
  assert!(transport_not_applied_ticket(&c.0,&json!({"host":"foreign"}),&key).is_err());assert!(transport_not_applied_ticket(&c.0,&target,&"f".repeat(64)).is_err());
  let mut stale=transport_not_applied_ticket(&c.0,&target,&key).unwrap();stale.issued-=std::time::Duration::from_secs(121);
  assert!(verify_transport_not_applied(&c.0,&target,&key,stale,||panic!("stale proof committed")).is_err());
  let ticket=transport_not_applied_ticket(&c.0,&target,&key).unwrap();assert!(verify_transport_not_applied(&c.0,&target,&key,ticket,||Err("receipt interrupted".into())).is_err());
  let directory=directory(&c.0,false).unwrap().unwrap();assert_eq!(load(&directory).unwrap()[0].state,"uncertain");
  let ticket=transport_not_applied_ticket(&c.0,&target,&key).unwrap();verify_transport_not_applied(&c.0,&target,&key,ticket,||Ok(())).unwrap();
  let records=load(&directory).unwrap();assert_eq!(records[0].state,"verified_transport_not_applied");assert_eq!(records[0].response_ok,Some(false));
  // A retained intent can obtain a fresh proof after an interrupted local cleanup.
  let ticket=transport_not_applied_ticket(&c.0,&target,&key).unwrap();verify_transport_not_applied(&c.0,&target,&key,ticket,||Ok(())).unwrap();
  let ticket=transport_not_applied_ticket(&c.0,&target,&key).unwrap();Dispatch::begin(&c.0,&target,"register",&json!({})).unwrap().finish(&Ok(json!({"ok":true}))).unwrap();
  assert!(verify_transport_not_applied(&c.0,&target,&key,ticket,||panic!("changed journal committed")).is_err());
 }
 #[test]fn unused_stage_replacement_is_direct_distinct_and_never_invents_upgrade_dispatch(){
  let c=scratch();let target=json!({"host":"pinned","root":"/opt/synergy"});let upgrade=json!({"version":1,"operation":"upgrade","parameters":{"release_id":"unused","manifest_sha256":"a".repeat(64)}});
  let original=json!({"version":1,"operation":"update_stage","parameters":upgrade["parameters"]});let new=json!({"version":1,"operation":"update_stage","parameters":{"release_id":"corrected","manifest_sha256":"b".repeat(64)}});
  assert!(update_replacement_ticket(&c.0,&target,&upgrade,&new).is_err());
  Dispatch::begin(&c.0,&target,"update_stage",&original).unwrap().finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
  let ticket=update_replacement_ticket(&c.0,&target,&upgrade,&new).unwrap();assert!(ticket.unused());
  assert!(update_replacement_ticket(&c.0,&json!({"host":"foreign"}),&upgrade,&new).is_err());
  let mut changed=upgrade.clone();changed["parameters"]["manifest_sha256"]=json!("f".repeat(64));assert!(update_replacement_ticket(&c.0,&target,&changed,&new).is_err());
  let mut stale=update_replacement_ticket(&c.0,&target,&upgrade,&new).unwrap();stale.issued-=std::time::Duration::from_secs(121);assert!(Dispatch::begin_update_replacement(&c.0,&target,&new,stale).is_err());
  Dispatch::begin_update_replacement(&c.0,&target,&new,ticket).unwrap().finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
  let path=directory(&c.0,false).unwrap().unwrap();let records=load(&path).unwrap();assert_eq!(records.len(),2);assert!(records.iter().all(|r|r.operation=="update_stage"&&r.response_ok==Some(true)));assert!(update_replacement_ticket(&c.0,&target,&upgrade,&new).is_err());
 }
 #[test]fn unused_stage_refuses_any_upgrade_dispatch_other_uncertainty_or_newer_mutation(){
  for operation in ["upgrade","register"]{let c=scratch();let target=json!({"host":"pinned","root":"/opt/synergy"});let old=json!({"version":1,"operation":"upgrade","parameters":{"release_id":"old","manifest_sha256":"a".repeat(64)}});let stage=json!({"version":1,"operation":"update_stage","parameters":old["parameters"]});let new=json!({"version":1,"operation":"update_stage","parameters":{"release_id":"new","manifest_sha256":"b".repeat(64)}});
   Dispatch::begin(&c.0,&target,"update_stage",&stage).unwrap().finish(&Ok(json!({"version":1,"ok":true}))).unwrap();let ticket=update_replacement_ticket(&c.0,&target,&old,&new).unwrap();
   Dispatch::begin(&c.0,&target,operation,&old).unwrap().finish(&Err("unknown".into())).unwrap();assert!(update_replacement_ticket(&c.0,&target,&old,&new).is_err());assert!(Dispatch::begin_update_replacement(&c.0,&target,&new,ticket).is_err());
  }
 }
 #[test]fn staged_replacement_requires_latest_false_upgrade_and_new_request_cas(){
  let c=scratch();let t=json!({"host":"pinned","root":"/opt/synergy"});let old=json!({"version":1,"operation":"upgrade","parameters":{"release_id":"old-stage","manifest_sha256":"a".repeat(64)}});
  let new=json!({"version":1,"operation":"update_stage","parameters":{"release_id":"new-stage","manifest_sha256":"b".repeat(64)}});
  Dispatch::begin(&c.0,&t,"upgrade",&old).unwrap().finish(&Err("lost reply".into())).unwrap();
  assert!(update_replacement_ticket(&c.0,&t,&old,&new).is_err());
  let path=directory(&c.0,false).unwrap().unwrap();let id=load(&path).unwrap()[0].id.clone();let proof=upgrade_not_applied_ticket(&c.0,&t,&id,&old).unwrap();verify_upgrade_not_applied(&c.0,&t,&old,proof).unwrap();
  assert!(update_replacement_ticket(&c.0,&json!({"host":"other"}),&old,&new).is_err());
  let mut replay=new.clone();replay["parameters"]=old["parameters"].clone();assert!(update_replacement_ticket(&c.0,&t,&old,&replay).is_err());
  let ticket=update_replacement_ticket(&c.0,&t,&old,&new).unwrap();assert!(Dispatch::begin_update_replacement(&c.0,&t,&replay,ticket).is_err());
  let mut expired=update_replacement_ticket(&c.0,&t,&old,&new).unwrap();expired.issued-=std::time::Duration::from_secs(121);assert!(Dispatch::begin_update_replacement(&c.0,&t,&new,expired).is_err());
  let ticket=update_replacement_ticket(&c.0,&t,&old,&new).unwrap();
  let mut foreign=load(&path).unwrap().remove(0);foreign.id="f".repeat(64);foreign.recorded_at_ms+=1;foreign.observed_at_ms=Some(foreign.recorded_at_ms);foreign.operation="install".into();foreign.state="response_received".into();foreign.response_ok=Some(false);write(&path,&foreign,true).unwrap();
  assert!(Dispatch::begin_update_replacement(&c.0,&t,&new,ticket).is_err());assert!(update_replacement_ticket(&c.0,&t,&old,&new).is_err());fs::remove_file(path.join(format!("{}.json",foreign.id))).unwrap();
  let ticket=update_replacement_ticket(&c.0,&t,&old,&new).unwrap();let repeat=update_replacement_ticket(&c.0,&t,&old,&new).unwrap();
  let dispatch=Dispatch::begin_update_replacement(&c.0,&t,&new,ticket).unwrap();assert!(Dispatch::begin_update_replacement(&c.0,&t,&new,repeat).is_err());dispatch.finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
  let records=load(&path).unwrap();assert_eq!(records.len(),2);assert!(records.iter().any(|r|r.id==id&&r.state=="verified_upgrade_not_applied"&&r.response_ok==Some(false)));
 }
 #[test]fn upgrade_not_applied_requires_exact_latest_uncertainty_and_cas(){
  let c=scratch();let t=json!({"host":"pinned","root":"/opt/synergy"});let q=json!({"version":1,"operation":"upgrade","parameters":{"release_id":"exact","manifest_sha256":"a".repeat(64)}});
  Dispatch::begin(&c.0,&t,"upgrade",&q).unwrap().finish(&Err("lost reply".into())).unwrap();
  let path=directory(&c.0,false).unwrap().unwrap();let id=load(&path).unwrap()[0].id.clone();
  assert!(upgrade_not_applied_ticket(&c.0,&t,&id,&json!({"changed":true})).is_err());
  assert!(upgrade_not_applied_ticket(&c.0,&json!({"host":"foreign"}),&id,&q).is_err());
  let ticket=upgrade_not_applied_ticket(&c.0,&t,&id,&q).unwrap();
  assert!(verify_upgrade_not_applied(&c.0,&t,&json!({"changed":true}),ticket).is_err());
  let mut expired=upgrade_not_applied_ticket(&c.0,&t,&id,&q).unwrap();expired.issued-=std::time::Duration::from_secs(121);
  assert!(verify_upgrade_not_applied(&c.0,&t,&q,expired).is_err());
  let changed=upgrade_not_applied_ticket(&c.0,&t,&id,&q).unwrap();
  let mut foreign=load(&path).unwrap().remove(0);foreign.id="f".repeat(64);foreign.operation="install".into();foreign.recorded_at_ms+=1;foreign.observed_at_ms=Some(foreign.recorded_at_ms);foreign.state="response_received".into();foreign.response_ok=Some(false);write(&path,&foreign,true).unwrap();
  assert!(verify_upgrade_not_applied(&c.0,&t,&q,changed).is_err());assert!(upgrade_not_applied_ticket(&c.0,&t,&id,&q).is_err());
  fs::remove_file(path.join(format!("{}.json",foreign.id))).unwrap();
  let proof=upgrade_not_applied_ticket(&c.0,&t,&id,&q).unwrap();let replay=upgrade_not_applied_ticket(&c.0,&t,&id,&q).unwrap();
  verify_upgrade_not_applied(&c.0,&t,&q,proof).unwrap();assert!(verify_upgrade_not_applied(&c.0,&t,&q,replay).is_err());
  let result=load(&path).unwrap().remove(0);assert_eq!(result.state,"verified_upgrade_not_applied");assert_eq!(result.response_ok,Some(false));
  assert!(upgrade_not_applied_ticket(&c.0,&t,&id,&q).is_err());
 }
 #[test]fn reinstall_retry_requires_direct_exact_removal_and_cas_unchanged_scope(){
  let c=scratch();let t=json!({"host":"pinned","root":"/opt/synergy"});let q=json!({"bootstrap":"exact"});
  Dispatch::begin(&c.0,&t,"uninstall",&json!({})).unwrap().finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
  let removal=with_latest_success(&c.0,&t,"uninstall",Ok).unwrap();std::thread::sleep(std::time::Duration::from_millis(2));
  Dispatch::begin(&c.0,&t,"bootstrap",&q).unwrap().finish(&Err("timeout".into())).unwrap();
  let proof=bootstrap_absence_candidate(&c.0,&t,&q).unwrap().unwrap();let replay=bootstrap_absence_candidate(&c.0,&t,&q).unwrap().unwrap();
  verify_bootstrap_absence(&c.0,&t,&q,proof).unwrap();assert!(verify_bootstrap_absence(&c.0,&t,&q,replay).is_err());
  assert!(bootstrap_retry(&c.0,&t,&json!({"changed":true}),&removal).is_err());
  let mut changed=removal.clone();changed["id"]=json!("a".repeat(64));assert!(bootstrap_retry(&c.0,&t,&q,&changed).is_err());
  let retry=bootstrap_retry(&c.0,&t,&q,&removal).unwrap().unwrap();
  let path=directory(&c.0,false).unwrap().unwrap();let mut newer=load(&path).unwrap().remove(0);newer.id="f".repeat(64);newer.operation="install".into();newer.recorded_at_ms+=1;newer.state="response_received".into();newer.response_ok=Some(false);write(&path,&newer,true).unwrap();
  assert!(Dispatch::begin_bootstrap(&c.0,&t,&q,Some(retry)).is_err());assert!(bootstrap_retry(&c.0,&t,&q,&removal).unwrap().is_none());
  fs::remove_file(path.join(format!("{}.json",newer.id))).unwrap();
  let retry=bootstrap_retry(&c.0,&t,&q,&removal).unwrap().unwrap();
  let parent=c.0.join("nodenetwork-engineering-v1");fs::create_dir(&parent).unwrap();
  let pointer=parent.join(format!("incarnation-{}.json",digest(&t)));fs::write(&pointer,serde_json::to_vec(&json!({"initial_sha256":"a".repeat(64),"target_sha256":digest(&t)})).unwrap()).unwrap();
  #[cfg(unix)]{use std::os::unix::fs::PermissionsExt;fs::set_permissions(&pointer,fs::Permissions::from_mode(0o600)).unwrap();}
  assert!(Dispatch::begin_bootstrap(&c.0,&t,&q,Some(retry)).is_err());assert!(bootstrap_retry(&c.0,&t,&q,&removal).unwrap().is_none());
  fs::remove_file(pointer).unwrap();
  for _ in 0..2{
   std::thread::sleep(std::time::Duration::from_millis(2));
   let retry=bootstrap_retry(&c.0,&t,&q,&removal).unwrap().unwrap();Dispatch::begin_bootstrap(&c.0,&t,&q,Some(retry)).unwrap().finish(&Err("retry interrupted".into())).unwrap();
   assert!(bootstrap_retry(&c.0,&t,&q,&removal).unwrap().is_none());
   let proof=bootstrap_absence_candidate(&c.0,&t,&q).unwrap().unwrap();verify_bootstrap_absence(&c.0,&t,&q,proof).unwrap();
  }
  let retry=bootstrap_retry(&c.0,&t,&q,&removal).unwrap().unwrap();
  // A same-state different request cannot join the allowed absence prefix.
  let prior=load(&path).unwrap();
  let older=prior.iter().rfind(|r|r.state=="verified_bootstrap_absence").unwrap();let mut foreign=Record{version:older.version,id:older.id.clone(),target_digest:older.target_digest.clone(),request_digest:"a".repeat(64),operation:older.operation.clone(),recorded_at_ms:older.recorded_at_ms,observed_at_ms:older.observed_at_ms,state:older.state.clone(),response_ok:older.response_ok};write(&path,&foreign,false).unwrap();
  assert!(bootstrap_retry(&c.0,&t,&q,&removal).is_err());foreign.request_digest=digest(&q);foreign.state="response_received".into();foreign.response_ok=Some(false);foreign.operation="install".into();write(&path,&foreign,false).unwrap();assert!(bootstrap_retry(&c.0,&t,&q,&removal).is_err());
  foreign.state="verified_bootstrap_absence".into();foreign.operation="bootstrap".into();foreign.response_ok=None;write(&path,&foreign,false).unwrap();
  std::thread::sleep(std::time::Duration::from_millis(2));Dispatch::begin_bootstrap(&c.0,&t,&q,Some(retry)).unwrap();
 }
 #[test]fn uncertain_bootstrap_absence_is_exact_terminal_and_never_success(){
  let c=scratch();let t=json!({"host":"pinned","root":"/opt/synergy"});let q=json!({"operation":"bootstrap","operator":"admin","bootstrapPin":"script","parameters":{"manifest":"exact"}});
  assert!(bootstrap_absence_candidate(&c.0,&t,&q).unwrap().is_none());
  let d=Dispatch::begin(&c.0,&t,"bootstrap",&q).unwrap();
  assert!(bootstrap_absence_candidate(&c.0,&t,&q).is_err());
  d.finish(&Err("timeout".into())).unwrap();
  let changed_ticket=bootstrap_absence_candidate(&c.0,&t,&json!({"changed":true})).unwrap().unwrap();
  assert!(verify_bootstrap_absence(&c.0,&t,&q,changed_ticket).is_err());
  assert!(bootstrap_absence_candidate(&c.0,&json!({"host":"foreign"}),&q).unwrap().is_none());
  let ticket=bootstrap_absence_candidate(&c.0,&t,&q).unwrap().unwrap();
  verify_bootstrap_absence(&c.0,&t,&q,ticket).unwrap();
  let records=inspect(&c.0).unwrap();let r=&records["records"][0];
  assert_eq!(r["state"],"verified_bootstrap_absence");assert!(r["response_ok"].is_null());
  assert!(with_latest_success(&c.0,&t,"bootstrap",Ok).is_err());
  assert!(bootstrap_absence_candidate(&c.0,&t,&q).unwrap().is_none());
  std::thread::sleep(std::time::Duration::from_millis(2));
  Dispatch::begin(&c.0,&t,"bootstrap",&q).unwrap().finish(&Err("new timeout".into())).unwrap();
  let mut ticket=bootstrap_absence_candidate(&c.0,&t,&q).unwrap().unwrap();ticket.issued=std::time::Instant::now()-std::time::Duration::from_secs(121);
  assert!(verify_bootstrap_absence(&c.0,&t,&q,ticket).is_err());
 }
 #[test]fn bootstrap_absence_reconciles_original_record_across_release_and_script_drift_only(){
  let c=scratch();let target=json!({"kind":"remote","host":"pinned.example","root":"/opt/synergy"});
  let original=json!({"version":1,"operation":"bootstrap","operator":"original-admin","parameters":{"release_id":"old-release","manifest_sha256":"a".repeat(64)},"bootstrapPin":"b".repeat(64)});
  let current=json!({"version":1,"operation":"bootstrap","operator":"reviewed-admin","parameters":{"release_id":"current-release","manifest_sha256":"c".repeat(64)},"bootstrapPin":"d".repeat(64)});
  let review=json!({"request":current,"operator_public_key_sha256":"e".repeat(64)});
  Dispatch::begin(&c.0,&target,"bootstrap",&original).unwrap().finish(&Err("upload uncertain".into())).unwrap();
  let ticket=bootstrap_absence_candidate(&c.0,&target,&review).unwrap().unwrap();
  assert_eq!(ticket.original_request_sha256(),digest(&original));
  let mut changed=review.clone();changed["operator_public_key_sha256"]=json!("f".repeat(64));
  assert!(verify_bootstrap_absence(&c.0,&target,&changed,ticket).is_err());
  let ticket=bootstrap_absence_candidate(&c.0,&target,&review).unwrap().unwrap();
  let replay=bootstrap_absence_candidate(&c.0,&target,&review).unwrap().unwrap();
  let before=inspect(&c.0).unwrap()["records"][0].clone();
  verify_bootstrap_absence(&c.0,&target,&review,ticket).unwrap();
  assert!(verify_bootstrap_absence(&c.0,&target,&review,replay).is_err());
  let after=inspect(&c.0).unwrap()["records"][0].clone();
  for field in ["id","request_digest","target_digest","recorded_at_ms"]{assert_eq!(after[field],before[field],"{field}");}
  assert_eq!(after["request_digest"],digest(&original));assert_ne!(after["request_digest"],digest(&current));
  assert_eq!(after["state"],"verified_bootstrap_absence");assert!(after["response_ok"].is_null());
  assert!(with_latest_success(&c.0,&target,"bootstrap",Ok).is_err());
  std::thread::sleep(std::time::Duration::from_millis(2));
  // Reconciliation did not dispatch. Only a separate call can record a fresh attempt.
  Dispatch::begin(&c.0,&target,"bootstrap",&current).unwrap().finish(&Err("second upload uncertain".into())).unwrap();
  let ticket=bootstrap_absence_candidate(&c.0,&target,&review).unwrap().unwrap();
  assert!(verify_bootstrap_absence(&c.0,&json!({"host":"foreign"}),&review,ticket).is_err());
 }
 #[test]fn bootstrap_absence_cas_rejects_cross_operation_newer_and_changed_journal(){
  let c=scratch();let t=json!({"host":"pinned"});let q=json!({"same":1});
  Dispatch::begin(&c.0,&t,"install",&q).unwrap().finish(&Err("lost".into())).unwrap();
  assert!(bootstrap_absence_candidate(&c.0,&t,&q).is_err());
  let c=scratch();Dispatch::begin(&c.0,&t,"bootstrap",&q).unwrap().finish(&Err("lost".into())).unwrap();
  let ticket=bootstrap_absence_candidate(&c.0,&t,&q).unwrap().unwrap();
  let path=directory(&c.0,false).unwrap().unwrap();let mut records=load(&path).unwrap();
  let r=&mut records[0];r.observed_at_ms=Some(r.observed_at_ms.unwrap().saturating_sub(1));write(&path,r,false).unwrap();
  assert!(verify_bootstrap_absence(&c.0,&t,&q,ticket).is_err());
  let mut newer=load(&path).unwrap().remove(0);newer.id="e".repeat(64);newer.operation="install".into();newer.recorded_at_ms+=1;newer.state="response_received".into();newer.response_ok=Some(false);write(&path,&newer,true).unwrap();
  assert!(bootstrap_absence_candidate(&c.0,&t,&q).is_err());
  assert_eq!(inspect(&c.0).unwrap()["records"].as_array().unwrap().len(),2);
 }
 #[test]fn terminal_uninstall_requires_latest_success_and_never_clears_uncertainty(){
  let c=scratch();let t=json!({"host":"example","root":"/opt/synergy"});
  assert!(with_latest_success(&c.0,&t,"uninstall",Ok).is_err());
  let d=Dispatch::begin(&c.0,&t,"uninstall",&json!({})).unwrap();d.finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
  assert!(with_latest_success(&c.0,&t,"uninstall",Ok).is_ok());
  std::thread::sleep(std::time::Duration::from_millis(2));
  let d=Dispatch::begin(&c.0,&t,"bootstrap",&json!({"new":1})).unwrap();d.finish(&Err("interrupted".into())).unwrap();
  assert!(with_latest_success(&c.0,&t,"uninstall",Ok).is_err());assert!(with_latest_success(&c.0,&t,"bootstrap",Ok).is_err());
  assert!(Dispatch::begin(&c.0,&t,"install",&json!({})).is_err());assert_eq!(inspect(&c.0).unwrap()["records"].as_array().unwrap().len(),2);
 }
 #[test]fn terminal_selection_rejects_all_uncertainty_and_ambiguous_timestamp_ties(){
  let c=scratch();let t=json!({"host":"example","root":"/opt/synergy"});let path=directory(&c.0,true).unwrap().unwrap();let when=now().unwrap();
  let terminal=Record{version:1,id:"a".repeat(64),target_digest:scoped_digest(&c.0,&t).unwrap(),request_digest:"b".repeat(64),operation:"uninstall".into(),recorded_at_ms:when,observed_at_ms:Some(when),state:"response_received".into(),response_ok:Some(true)};write(&path,&terminal,true).unwrap();
  let mut other=Record{version:1,id:"f".repeat(64),target_digest:terminal.target_digest.clone(),request_digest:"c".repeat(64),operation:"bootstrap".into(),recorded_at_ms:when,observed_at_ms:Some(when),state:"uncertain".into(),response_ok:None};write(&path,&other,true).unwrap();
  assert!(with_latest_success(&c.0,&t,"uninstall",|_|->Result<(),String>{panic!("uncertainty must not invoke transition")}).is_err());
  other.recorded_at_ms=when.saturating_sub(1);write(&path,&other,false).unwrap();assert!(with_latest_success(&c.0,&t,"uninstall",|_|->Result<(),String>{panic!("older uncertainty must remain visible")}).is_err());
  other.recorded_at_ms=when;other.state="response_received".into();other.response_ok=Some(true);write(&path,&other,false).unwrap();assert!(with_latest_success(&c.0,&t,"uninstall",|_|->Result<(),String>{panic!("tie must not authorize transition")}).is_err());
  assert_eq!(inspect(&c.0).unwrap()["records"].as_array().unwrap().len(),2);
 }
 #[test]fn incarnation_changes_journal_scope_without_deleting_old_history(){
  let c=scratch();let t=json!({"host":"example","root":"/opt/synergy"});
  let d=Dispatch::begin(&c.0,&t,"uninstall",&json!({})).unwrap();d.finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
  let old=scoped_digest(&c.0,&t).unwrap();let directory=c.0.join("nodenetwork-engineering-v1");fs::create_dir(&directory).unwrap();
  #[cfg(unix)]{use std::os::unix::fs::PermissionsExt;fs::set_permissions(&directory,fs::Permissions::from_mode(0o700)).unwrap();}
  let pin="a".repeat(64);let path=directory.join(format!("incarnation-{}.json",digest(&t)));
  fs::write(&path,json!({"initial_sha256":pin,"target_sha256":digest(&t)}).to_string()).unwrap();
  #[cfg(unix)]{use std::os::unix::fs::PermissionsExt;fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}
  assert_ne!(scoped_digest(&c.0,&t).unwrap(),old);assert!(with_latest_success(&c.0,&t,"uninstall",Ok).is_err());
  let d=Dispatch::begin(&c.0,&t,"install",&json!({})).unwrap();d.finish(&Ok(json!({"version":1,"ok":true}))).unwrap();assert_eq!(inspect(&c.0).unwrap()["records"].as_array().unwrap().len(),2);
  fs::write(path.with_extension("pending"),b"partial").unwrap();assert!(Dispatch::begin(&c.0,&t,"register",&json!({})).is_err());assert_eq!(inspect(&c.0).unwrap()["records"].as_array().unwrap().len(),2);
 }
 #[test]fn vpn_stop_uncertainty_cannot_be_blindly_replayed(){
  let c=scratch();let t=json!({"kind":"remote","host":"same.example","port":22,"root":"/opt/synergy"});
  let q=json!({"version":1,"operation":"vpn_stop","parameters":{}});
  Dispatch::begin(&c.0,&t,"vpn_stop",&q).unwrap().finish(&Err("reply lost".into())).unwrap();
  assert!(Dispatch::begin(&c.0,&t,"vpn_stop",&q).is_err());
  assert!(Dispatch::begin(&c.0,&t,"vpn_enroll",&json!({})).is_err());
  let records=inspect(&c.0).unwrap();assert_eq!(records["records"][0]["operation"],"vpn_stop");assert_eq!(records["records"][0]["state"],"uncertain");
  assert!(!reconcile_verified(&c.0,&t,"vpn_stop",&"f".repeat(64)).unwrap());
  assert!(reconcile_verified(&c.0,&t,"vpn_stop",&digest(&q)).unwrap());
  assert!(!reconcile_verified(&c.0,&t,"vpn_stop",&digest(&q)).unwrap());
  assert_eq!(inspect(&c.0).unwrap()["records"][0]["state"],"verified_target_outcome");

 }
 #[test]fn boot_policy_lost_reply_blocks_all_new_grants_until_exact_observed_digest(){
  let c=scratch();let t=json!({"kind":"remote","host":"same.example","port":22,"root":"/opt/synergy"});
  let q=json!({"version":1,"operation":"boot_policy","parameters":{"service":"vpn","enabled":true}});
  Dispatch::begin(&c.0,&t,"boot_policy",&q).unwrap().finish(&Err("reply lost".into())).unwrap();
  let mut grants=0;if require_resumable_scope(&c.0,&t).is_ok(){grants+=1}assert_eq!(grants,0);
  let other=json!({"version":1,"operation":"boot_policy","parameters":{"service":"node","enabled":true}});
  assert!(!reconcile_verified(&c.0,&t,"boot_policy",&digest(&other)).unwrap());assert!(require_resumable_scope(&c.0,&t).is_err());
  assert!(reconcile_verified(&c.0,&t,"boot_policy",&digest(&q)).unwrap());require_resumable_scope(&c.0,&t).unwrap();
  Dispatch::begin(&c.0,&t,"boot_policy",&q).unwrap().finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
 }
 #[test]fn original_r1_proof_observation_reconciles_only_same_target_operation_and_request(){
  for operation in ["r1_identity_prove","r1_identity_rebind"]{
   let c=scratch();let target=json!({"kind":"remote","host":"validator.example","port":22,"root":"/opt/synergy"});
   let request=json!({"version":1,"operation":operation,"parameters":{"PUBLIC":"SYNTHETIC-ONLY"}});
   Dispatch::begin(&c.0,&target,operation,&request).unwrap().finish(&Err("original response lost".into())).unwrap();
   assert!(require_resumable_scope(&c.0,&target).is_err());
   let foreign=json!({"kind":"remote","host":"other.example","port":22,"root":"/opt/synergy"});
   let other=if operation=="r1_identity_prove"{"r1_identity_rebind"}else{"r1_identity_prove"};
   assert!(!reconcile_verified(&c.0,&foreign,operation,&digest(&request)).unwrap());
   assert!(!reconcile_verified(&c.0,&target,other,&digest(&request)).unwrap());
   assert!(!reconcile_verified(&c.0,&target,operation,&"f".repeat(64)).unwrap());
   assert!(require_resumable_scope(&c.0,&target).is_err());
   assert!(reconcile_verified(&c.0,&target,operation,&digest(&request)).unwrap());
   require_resumable_scope(&c.0,&target).unwrap();
   assert!(!reconcile_verified(&c.0,&target,operation,&digest(&request)).unwrap());
   let records=inspect(&c.0).unwrap();assert_eq!(records["records"].as_array().unwrap().len(),1);
   assert_eq!(records["records"][0]["request_digest"],digest(&request));
   assert_eq!(records["records"][0]["state"],"verified_target_outcome");
  }
 }
 #[test]fn gateway_and_sentry_lost_replies_require_exact_owner_observation_before_new_grant(){
  for operation in ["gateway_admission_prepare","gateway_admission_sign","gateway_install","gateway_target_generate","gateway_target_commission","sentry_install","sentry_commission","gateway_route_update","validator_ingress_update"]{
   let c=scratch();let t=json!({"kind":"remote","host":"issuer.example","port":22,"root":"/opt/synergy"});let q=json!({"version":1,"operation":operation,"parameters":{"review_sha256":"a".repeat(64)}});
   Dispatch::begin(&c.0,&t,operation,&q).unwrap().finish(&Err("reply lost".into())).unwrap();
   let mut grants=0;if require_resumable_scope(&c.0,&t).is_ok(){grants+=1}assert_eq!(grants,0);
   let foreign=json!({"kind":"remote","host":"other.example","port":22,"root":"/opt/synergy"});assert!(!reconcile_verified(&c.0,&foreign,operation,&digest(&q)).unwrap());assert!(!reconcile_verified(&c.0,&t,operation,&"b".repeat(64)).unwrap());assert!(require_resumable_scope(&c.0,&t).is_err());
   assert!(reconcile_verified(&c.0,&t,operation,&digest(&q)).unwrap());require_resumable_scope(&c.0,&t).unwrap();assert!(!reconcile_verified(&c.0,&t,operation,&digest(&q)).unwrap());
  }
 }
 #[test]
 fn gateway_start_absence_preserves_the_exact_failed_dispatch() {
     let work = scratch();
     let target = json!({"kind":"remote","host":"gateway.example","port":22,"root":"/opt/synergy"});
     let foreign = json!({"kind":"remote","host":"foreign.example","port":22,"root":"/opt/synergy"});
     let start = json!({"version":1,"operation":"start","parameters":{}});
     Dispatch::begin(&work.0, &target, "start", &start).unwrap()
         .finish(&Err("reply lost".into())).unwrap();
     assert!(require_resumable_scope(&work.0, &target).is_err());
     assert!(gateway_start_observation(&work.0, &foreign).is_err());
     let mut stale = gateway_start_observation(&work.0, &target).unwrap();
     stale.issued -= std::time::Duration::from_secs(121);
     assert!(record_gateway_start_absence(&work.0, &target, stale).is_err());
     let observation = gateway_start_observation(&work.0, &target).unwrap();
     record_gateway_start_absence(&work.0, &target, observation).unwrap();
     let rows = inspect(&work.0).unwrap();
     assert_eq!(rows["records"][0]["state"], "verified_gateway_start_not_applied");
     assert_eq!(rows["records"][0]["request_digest"], gateway_start_digest());
     assert_eq!(rows["records"][0]["response_ok"], false);
     require_resumable_scope(&work.0, &target).unwrap();
     assert!(gateway_start_observation(&work.0, &target).is_err());
 }
 fn vpn_failure_fixture()->(Cleanup,Value,Value,Value){
  use base64::Engine;
  let c=scratch();let t=json!({"kind":"remote","host":"same.example","port":22,"root":"/opt/synergy"});
  let q=json!({"version":1,"operation":"vpn_resume","parameters":{}});
  Dispatch::begin(&c.0,&t,"vpn_resume",&q).unwrap().finish(&Err("lost reply".into())).unwrap();
  let expected=json!({"binding":{"target_sha256":digest(&t),"manifest_sha256":"a".repeat(64),"formation_sha256":"b".repeat(64),"network_id":"canary","chain_id":99999},
   "provider_sha256":"c".repeat(64),"account_id":"account","peer_id":"original-peer","name":"val3","ip":"10.69.253.215",
   "original_enrollment_sha256":"d".repeat(64),"original_server_binding_sha256":"e".repeat(64),"wireguard_public_key":base64::engine::general_purpose::STANDARD.encode([7;32])});
  (c,t,q,expected)
 }
 fn vpn_failure_proofs(ticket:&VpnResumeFailure)->(Value,Value){
  let e=&ticket.expected;
  (json!({"schema":"nodenetwork-vpn-reauthorization-preflight-v1","challenge":ticket.challenge,"request_sha256":ticket.request,
   "resume_consumed":true,"resume_audit_count":1,"resume_grant_present":false,"daemon_status":"NeedsLogin","node_stopped":true,"mutation_performed":false,
   "binding":e["binding"],"original_enrollment_sha256":e["original_enrollment_sha256"],"original_server_binding_sha256":e["original_server_binding_sha256"],"wireguard_public_key":e["wireguard_public_key"]}),
   json!({"schema":"nodenetwork-vpn-bound-peer-observation-v1","binding":e["binding"],"provider_sha256":e["provider_sha256"],"account_id":e["account_id"],"peer_id":e["peer_id"],"name":e["name"],"ip":e["ip"],"peer_present":false,"peer_absence_verified":true,"connected":false,"mutation_performed":false}))
 }
 #[test]fn vpn_resume_failure_closes_only_the_original_consumed_failure_without_granting_success(){
  let(c,t,q,e)=vpn_failure_fixture();let before=inspect(&c.0).unwrap();let ticket=vpn_resume_failure_ticket(&c.0,&t,&digest(&q),&e).unwrap();let(local,provider)=vpn_failure_proofs(&ticket);
  assert!(require_resumable_scope(&c.0,&t).is_err());verify_vpn_resume_failed(&c.0,&t,ticket,&local,&provider).unwrap();
  let after=inspect(&c.0).unwrap();assert_eq!(after["records"][0]["id"],before["records"][0]["id"]);assert_eq!(after["records"][0]["request_digest"],before["records"][0]["request_digest"]);
  assert_eq!(after["records"][0]["recorded_at_ms"],before["records"][0]["recorded_at_ms"]);assert_eq!(after["records"][0]["state"],"verified_vpn_resume_failed");assert_eq!(after["records"][0]["response_ok"],false);
  require_resumable_scope(&c.0,&t).unwrap();assert!(vpn_resume_failure_ticket(&c.0,&t,&digest(&q),&e).is_err());
 }
 #[test]fn vpn_resume_failure_refuses_foreign_stale_mutating_or_incomplete_observations(){
  let(c,t,q,e)=vpn_failure_fixture();let before=inspect(&c.0).unwrap();
  for (side,key,value) in [(0,"resume_consumed",json!(false)),(0,"resume_audit_count",json!(2)),(0,"resume_grant_present",json!(true)),(0,"daemon_status",json!("Idle")),(0,"node_stopped",json!(false)),(0,"mutation_performed",json!(true)),(0,"request_sha256",json!("f".repeat(64))),(0,"challenge",json!("f".repeat(64))),(0,"original_enrollment_sha256",json!("f".repeat(64))),(0,"wireguard_public_key",json!("foreign")),(1,"peer_present",json!(true)),(1,"peer_absence_verified",json!(false)),(1,"mutation_performed",json!(true)),(1,"peer_id",json!("foreign")),(1,"ip",json!("10.0.0.1")),(1,"provider_sha256",json!("f".repeat(64)))] {
   let ticket=vpn_resume_failure_ticket(&c.0,&t,&digest(&q),&e).unwrap();let(mut local,mut provider)=vpn_failure_proofs(&ticket);if side==0{local[key]=value}else{provider[key]=value}
   assert!(verify_vpn_resume_failed(&c.0,&t,ticket,&local,&provider).is_err());assert_eq!(inspect(&c.0).unwrap(),before);
  }
  let mut stale=vpn_resume_failure_ticket(&c.0,&t,&digest(&q),&e).unwrap();let(local,provider)=vpn_failure_proofs(&stale);stale.issued-=std::time::Duration::from_secs(121);assert!(verify_vpn_resume_failed(&c.0,&t,stale,&local,&provider).is_err());
  assert!(vpn_resume_failure_ticket(&c.0,&t,&"f".repeat(64),&e).is_err());let foreign=json!({"host":"foreign"});assert!(vpn_resume_failure_ticket(&c.0,&foreign,&digest(&q),&e).is_err());
  let ticket=vpn_resume_failure_ticket(&c.0,&t,&digest(&q),&e).unwrap();let(local,provider)=vpn_failure_proofs(&ticket);let path=directory(&c.0,false).unwrap().unwrap();let mut changed=load(&path).unwrap().remove(0);changed.observed_at_ms=Some(now().unwrap()+1);write(&path,&changed,false).unwrap();
  assert!(verify_vpn_resume_failed(&c.0,&t,ticket,&local,&provider).is_err());assert_eq!(inspect(&c.0).unwrap()["records"][0]["state"],"uncertain");
 }
 #[test]fn vpn_resume_uncertainty_cannot_be_blindly_replayed(){
  let c=scratch();let t=json!({"kind":"remote","host":"same.example","port":22,"root":"/opt/synergy"});
  let q=json!({"version":1,"operation":"vpn_resume","parameters":{}});
  Dispatch::begin(&c.0,&t,"vpn_resume",&q).unwrap().finish(&Err("reply lost".into())).unwrap();
  let mut grant_calls=0;
  if require_resumable_scope(&c.0,&t).is_ok(){grant_calls+=1;}
  assert_eq!(grant_calls,0);assert!(Dispatch::begin(&c.0,&t,"vpn_resume",&q).is_err());
  assert!(Dispatch::begin(&c.0,&t,"vpn_enroll",&json!({})).is_err());
  let records=inspect(&c.0).unwrap();assert_eq!(records["records"][0]["operation"],"vpn_resume");assert_eq!(records["records"][0]["state"],"uncertain");
  assert!(!reconcile_verified(&c.0,&t,"vpn_resume",&"f".repeat(64)).unwrap());
  assert!(reconcile_verified(&c.0,&t,"vpn_resume",&digest(&q)).unwrap());
  assert!(!reconcile_verified(&c.0,&t,"vpn_resume",&digest(&q)).unwrap());
  assert_eq!(inspect(&c.0).unwrap()["records"][0]["state"],"verified_target_outcome");
  require_resumable_scope(&c.0,&t).unwrap();
  Dispatch::begin(&c.0,&t,"vpn_resume",&q).unwrap().finish(&Ok(json!({"version":1,"ok":true}))).unwrap();

 }

 #[test]fn guest_resume_uncertainty_only_allows_exact_reviewed_stop_and_cancelled_outcome(){
  let c=scratch();let t=json!({"host":"physical","root":"/opt/synergy"});
  let resume=json!({"version":1,"operation":"guest_resume","parameters":{"guest_id":"fifth","resume_sequence":1,"create_request_sha256":"a".repeat(64)}});
  let stop=json!({"version":1,"operation":"guest_stop","parameters":{"guest_id":"fifth"}});
  let dispatch=Dispatch::begin(&c.0,&t,"guest_resume",&resume).unwrap();
  assert!(Dispatch::begin_guest_stop(&c.0,&t,&stop,&resume).is_err()); // Still running, not uncertain.
  dispatch.finish(&Err("lost start response".into())).unwrap();
  assert!(Dispatch::begin(&c.0,&t,"guest_stop",&stop).is_err());
  let mut foreign=resume.clone();foreign["parameters"]["create_request_sha256"]=json!("b".repeat(64));
  assert!(Dispatch::begin_guest_stop(&c.0,&t,&stop,&foreign).is_err());
  let mut foreign_stop=stop.clone();foreign_stop["parameters"]["guest_id"]=json!("other");
  assert!(Dispatch::begin_guest_stop(&c.0,&t,&foreign_stop,&resume).is_err());
  assert!(reconcile_guest_stopped(&c.0,&t,&digest(&resume),&digest(&stop)).is_err()); // No reviewed/audited stop dispatch.
  std::thread::sleep(std::time::Duration::from_millis(2));
  Dispatch::begin_guest_stop(&c.0,&t,&stop,&resume).unwrap().finish(&Err("lost stop response".into())).unwrap();
  assert!(reconcile_guest_stopped(&c.0,&t,&digest(&resume),&digest(&stop)).unwrap());
  let records=load(&directory(&c.0,false).unwrap().unwrap()).unwrap();
  let old=records.iter().find(|r|r.operation=="guest_resume").unwrap();assert_eq!(old.state,"verified_guest_resume_stopped");assert_eq!(old.response_ok,Some(false));
  let mut next=resume.clone();next["parameters"]["resume_sequence"]=json!(2);
  Dispatch::begin(&c.0,&t,"guest_resume",&next).unwrap().finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
 }
 #[test]fn guest_stop_exception_rejects_other_uncertainty_and_newer_records(){
  for other in ["vpn_enroll","guest_resume"]{
   let c=scratch();let t=json!({"host":"same","root":"/opt/synergy"});let resume=json!({"version":1,"operation":"guest_resume","parameters":{"guest_id":"fifth","resume_sequence":1,"create_request_sha256":"a".repeat(64)}});let stop=json!({"operation":"guest_stop","parameters":{"guest_id":"fifth"}});
   Dispatch::begin(&c.0,&t,other,&resume).unwrap().finish(&Err("unknown".into())).unwrap();
   if other=="guest_resume"{let directory=directory(&c.0,false).unwrap().unwrap();let mut newer=load(&directory).unwrap().remove(0);newer.id="f".repeat(64);newer.operation="install".into();newer.recorded_at_ms+=1;newer.state="response_received".into();newer.response_ok=Some(true);write(&directory,&newer,true).unwrap();}
   assert!(Dispatch::begin_guest_stop(&c.0,&t,&stop,&resume).is_err());
  }
 }

}

#[cfg(test)]mod continuation_reconciliation_tests{
 use super::*;
 struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn scratch()->Cleanup{let p=std::env::temp_dir().canonicalize().unwrap().join(format!("nn-continuation-{}-{}",std::process::id(),now().unwrap()));fs::create_dir(&p).unwrap();Cleanup(p)}
 #[test]fn continuation_reconciliation_historical_stop_is_bounded_and_cas_protected(){
  let c=scratch();let target=json!({"host":"pinned","root":"/opt/synergy"});let request=json!({"version":1,"operation":"stop","parameters":{}});let key=digest(&request);
  Dispatch::begin(&c.0,&target,"stop",&request).unwrap().finish(&Ok(json!({"version":1,"ok":true}))).unwrap();
  let path=directory(&c.0,false).unwrap().unwrap();let mut r=load(&path).unwrap().remove(0);let issued=now().unwrap()-1000;
  r.recorded_at_ms=issued-1000;r.observed_at_ms=Some(issued-500);write(&path,&r,false).unwrap();
  assert!(undispatched_continuation_snapshot(&c.0,&target,&key,None).is_err());
  let snap=undispatched_continuation_snapshot(&c.0,&target,&key,Some(issued)).unwrap();
  assert_eq!(with_undispatched_continuation(&c.0,&target,&key,Some(issued),&snap,||Ok(7)).unwrap(),7);
  for kind in 0..9{let mut wrong=r.clone();match kind{
   0=>wrong.recorded_at_ms=issued,1=>wrong.observed_at_ms=Some(issued),2=>wrong.observed_at_ms=None,
   3=>wrong.observed_at_ms=Some(wrong.recorded_at_ms-1),4=>wrong.operation="start".into(),
   5=>wrong.response_ok=Some(false),6=>{wrong.state="uncertain".into();wrong.response_ok=None},
   7=>{wrong.state="dispatch_intent".into();wrong.response_ok=None},_=>wrong.recorded_at_ms=0}
   assert!(require_undispatched(&[wrong],&r.target_digest,&key,Some(issued)).is_err(),"kind {kind}");
  }
  assert!(require_undispatched(&[r.clone()],&r.target_digest,&key,Some(now().unwrap()+1000)).is_err());
  assert!(require_undispatched(&[r.clone()],&r.target_digest,&"f".repeat(64),Some(issued)).is_err());
  let mut changed=r.clone();changed.observed_at_ms=Some(issued-1);write(&path,&changed,false).unwrap();
  assert!(with_undispatched_continuation(&c.0,&target,&key,Some(issued),&snap,|| ->Result<(),String>{panic!("changed snapshot must not retire")}).is_err());
  let mut uncertain=r.clone();uncertain.request_digest="f".repeat(64);uncertain.state="uncertain".into();uncertain.response_ok=None;
  assert!(require_undispatched(&[r.clone(),uncertain],&r.target_digest,&key,Some(issued)).is_err());
 }
 #[test]fn continuation_reconciliation_cas_refuses_dispatch_uncertainty_and_changed_snapshot(){
  let c=scratch();let target=json!({"host":"pinned","root":"/opt/synergy"});let request=json!({"version":1,"operation":"genesis_stage","parameters":{}});let key=digest(&request);
  let snapshot=undispatched_continuation_snapshot(&c.0,&target,&key,None).unwrap();
  assert_eq!(with_undispatched_continuation(&c.0,&target,&key,None,&snapshot,||Ok(17)).unwrap(),17);
  assert!(with_undispatched_continuation(&c.0,&json!({"host":"foreign"}),&key,None,&snapshot,||Ok(())).is_err());
  Dispatch::begin(&c.0,&target,"genesis_stage",&request).unwrap().finish(&Err("ambiguous".into())).unwrap();
  assert!(undispatched_continuation_snapshot(&c.0,&target,&key,None).is_err());
  assert!(with_undispatched_continuation(&c.0,&target,&key,None,&snapshot,|| -> Result<(),String>{panic!("must not retire")}).is_err());
  let directory=directory(&c.0,false).unwrap().unwrap();let mut record=load(&directory).unwrap().remove(0);record.state="response_received".into();record.response_ok=Some(true);record.observed_at_ms=Some(record.recorded_at_ms);write(&directory,&record,false).unwrap();
  assert!(undispatched_continuation_snapshot(&c.0,&target,&key,None).is_err());
  assert!(with_undispatched_continuation(&c.0,&target,&"f".repeat(64),None,&snapshot,||Ok(())).is_err());
 }
}

#[cfg(test)]mod commission_reconciliation_tests{
 use super::*;
 struct Clean(PathBuf);impl Drop for Clean{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn fixture()->(Clean,Value,PathBuf,Record,Record){
  static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);let p=std::env::temp_dir().canonicalize().unwrap().join(format!("nn-commission-proof-{}-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));fs::create_dir(&p).unwrap();let base=Clean(p);let target=json!({"host":"approved","root":"/opt/synergy"});let scope=scoped_digest(&base.0,&target).unwrap();let directory=directory(&base.0,true).unwrap().unwrap();let at=now().unwrap()-1000;let key=digest(&json!({"version":1,"operation":"commission","parameters":{}}));
  let prior=Record{version:1,id:"a".repeat(64),target_digest:scope.clone(),request_digest:digest(&json!({"operation":"commission","request_sha256":key,"artifact_sha256":"c".repeat(64)})),operation:"authorization_stage".into(),recorded_at_ms:at,observed_at_ms:Some(at+10),state:"response_received".into(),response_ok:Some(true)};
  let current=Record{version:1,id:"b".repeat(64),target_digest:scope,request_digest:key,operation:"commission".into(),recorded_at_ms:at+100,observed_at_ms:Some(at+110),state:"uncertain".into(),response_ok:None};write(&directory,&prior,true).unwrap();write(&directory,&current,true).unwrap();(base,target,directory,prior,current)
 }
 #[test]fn commission_ticket_refuses_foreign_stale_ties_uncertainty_and_changed_predecessor(){
  let(base,target,directory,prior,current)=fixture();assert!(commission_not_applied_ticket(&base.0,&json!({"host":"foreign"})).is_err());let ticket=commission_not_applied_ticket(&base.0,&target).unwrap();assert!(ticket.accepts_readiness(&"c".repeat(64)));assert!(!ticket.accepts_readiness(&"d".repeat(64)));
  let mut stale=commission_not_applied_ticket(&base.0,&target).unwrap();stale.issued-=std::time::Duration::from_secs(121);assert!(verify_commission_not_applied(&base.0,&target,stale,||panic!("stale commit")).is_err());
  for kind in 0..5{let mut changed=prior.clone();match kind{0=>changed.operation="register".into(),1=>{changed.state="uncertain".into();changed.response_ok=None},2=>changed.response_ok=Some(false),3=>changed.recorded_at_ms=current.recorded_at_ms,4=>changed.observed_at_ms=Some(current.recorded_at_ms),_=>unreachable!()};write(&directory,&changed,false).unwrap();assert!(commission_not_applied_ticket(&base.0,&target).is_err());}write(&directory,&prior,false).unwrap();
  let mut changed=current.clone();changed.request_digest="f".repeat(64);write(&directory,&changed,false).unwrap();assert!(commission_not_applied_ticket(&base.0,&target).is_err());write(&directory,&current,false).unwrap();
  let mut newer=prior.clone();newer.id="d".repeat(64);newer.operation="register".into();newer.recorded_at_ms=current.recorded_at_ms+1;newer.observed_at_ms=Some(current.recorded_at_ms+2);write(&directory,&newer,true).unwrap();assert!(verify_commission_not_applied(&base.0,&target,ticket,||panic!("changed journal commit")).is_err());
 }
 #[test]fn commission_receipt_failure_preserves_uncertainty_then_false_state_allows_new_review(){
  let(base,target,_,_,_)=fixture();let ticket=commission_not_applied_ticket(&base.0,&target).unwrap();assert!(verify_commission_not_applied(&base.0,&target,ticket,||Err("durable receipt failed".into())).is_err());assert_eq!(inspect(&base.0).unwrap()["records"][0]["state"],"uncertain");
  assert!(require_resumable_scope(&base.0,&target).is_err());let ticket=commission_not_applied_ticket(&base.0,&target).unwrap();verify_commission_not_applied(&base.0,&target,ticket,||Ok(())).unwrap();assert_eq!(inspect(&base.0).unwrap()["records"][0]["state"],"verified_commission_not_applied");assert_eq!(inspect(&base.0).unwrap()["records"][0]["response_ok"],false);require_resumable_scope(&base.0,&target).unwrap();
 }
}
