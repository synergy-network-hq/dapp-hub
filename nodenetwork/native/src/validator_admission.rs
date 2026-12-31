//! Closed possession authoring. Core verifies all finalized authority and keys;
//! a Wallet separately authorizes its bond using the returned exact bytes.
use crate::node_controller::Request;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};

fn exact(v:&Value,keys:&[&str])->bool{v.as_object().is_some_and(|o|o.len()==keys.len()&&keys.iter().all(|k|o.contains_key(*k)))}
fn pin(v:&Value)->bool{v.as_str().is_some_and(|s|s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))}
pub(super) fn validate(r:&Request)->Result<bool,String>{
 let authoring=matches!(r.operation.as_str(),"validator_admission_prepare"|"validator_admission_status");
 if !authoring&&!matches!(r.operation.as_str(),"validator_admission_import_chain"|"validator_admission_import_shadow"){return Err("Unsupported closed validator admission operation".into())}
 let keys: &[&str]=if authoring{&["owner_wallet","source_json"]}else{&["source_json"]};
 if !exact(&r.parameters,keys){return Err("Exact public admission source and owner required".into())}
 let raw=r.parameters["source_json"].as_str().filter(|s|!s.is_empty()&&s.len()<=4*1024*1024).ok_or("Bounded native finalized admission proof required")?;
 let source:Value=serde_json::from_str(raw).map_err(|_|"Invalid public admission proof")?;
 let source_keys: &[&str]=if r.operation=="validator_admission_import_chain"{&["version","origin_context_root","transitions"]}else{&["version","finalized","witness","evidence"]};
 if !exact(&source,source_keys)||source["version"]!=1{return Err("Unsupported finalized admission proof envelope".into())}
 if authoring{
  let owner=r.parameters["owner_wallet"].as_str().ok_or("Exact bond owner required")?;
  let ordinary=owner.starts_with("syna1")&&(15..=128).contains(&owner.len())&&owner.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit());
  let protected=owner.strip_prefix("synw").is_some_and(|b|b.len()==40&&b.bytes().all(|c|c.is_ascii_hexdigit()));
  if !ordinary&&!protected{return Err("Native financial owner candidate required; Core verifies checksum and account".into())}
 }
 Ok(r.operation!="validator_admission_status")
}
pub(super) fn summary(r:&Request)->Value{
 json!({"owner_wallet":r.parameters["owner_wallet"],"source_sha256":r.parameters["source_json"].as_str().map(|s|format!("{:x}",Sha256::digest(s.as_bytes()))),"scope":"original Genesis, native finalized World and local sealed node possession; no financial consent, consensus start or membership granted"})
}
pub(super) fn prepared(value:&Value)->Result<(),String>{
 let raw=value["request_json"].as_str().filter(|s|!s.is_empty()&&s.len()<=128*1024).ok_or("Exact native admission bytes unavailable")?;
 let parsed:Value=serde_json::from_str(raw).map_err(|_|"Invalid native admission bytes")?;
 if value["schema"]!="synergy-validator-admission-authoring-v1"||!pin(&value["request_sha256"])
  ||value["request_sha256"]!=format!("{:x}",Sha256::digest(raw.as_bytes()))||parsed!=value["request"]
  ||parsed["spec"]["owner_wallet"]!=value["owner_wallet"]||value["financial_signature_required"]!=true
  ||value["consensus_authorized"]!=false||value["consensus_started"]!=false{
  return Err("Native admission differs from exact public request/owner or claims financial authority".into())
 }Ok(())
}
pub(super) fn acknowledged(request:&Request,reply:Value)->Result<Value,String>{
 if !request.operation.starts_with("validator_admission_")||reply["ok"]!=true{return Ok(reply)}
 let value=&reply["result"];
 if request.operation=="validator_admission_prepare"||request.operation=="validator_admission_status"&&value["schema"]=="synergy-validator-admission-authoring-v1"{
  prepared(value)?;
  if value["owner_wallet"]!=request.parameters["owner_wallet"]{return Err("Native admission owner changed".into())}
 }else if request.operation=="validator_admission_status"{
  if value["schema"]!="synergy-validator-admission-authoring-status-v1"||value["prepared"]!=false||value["mutation_performed"]!=false||!pin(&value["source_request_sha256"]){return Err("Unsupported read-only original admission status".into())}
 }else{
  let schema=if request.operation=="validator_admission_import_chain"{"synergy-validator-admission-epoch-import-v1"}else{"synergy-validator-shadow-import-v1"};
  if value["schema"]!=schema||value["consensus_started"]!=false{return Err("Native proof import outcome is uncertain".into())}
 }Ok(reply)
}
pub(super) fn reconciled(request:&Request,reply:&Value)->Option<String>{
 if request.operation!="validator_admission_status"||reply["ok"]!=true||prepared(&reply["result"]).is_err()||reply["result"]["owner_wallet"]!=request.parameters["owner_wallet"]{return None}
 let mut original=request.clone();original.operation="validator_admission_prepare".into();Some(original.approval_id())
}

#[cfg(test)]mod tests{
 use super::*;
 #[test]fn only_closed_owner_and_proof_enter_native_authoring(){
  let base=Request{version:1,operation:"validator_admission_prepare".into(),parameters:json!({"owner_wallet":format!("synw{}","a".repeat(40)),"source_json":"{\"version\":1,\"finalized\":{},\"witness\":{},\"evidence\":{}}"})};
  assert_eq!(base.validate(),Ok(true));let mut read=base.clone();read.operation="validator_admission_status".into();assert_eq!(read.validate(),Ok(false));
  for extra in [json!({"config":"/arbitrary"}),json!({"signing_bytes":[]}),json!({"owner_wallet":format!("0x{}","a".repeat(40))})]{let mut bad=base.clone();bad.parameters.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());assert!(bad.validate().is_err());}
  let raw="{\"spec\":{\"owner_wallet\":\"native-owner\"}}";let mut reply=json!({"schema":"synergy-validator-admission-authoring-v1","request_json":raw,"request_sha256":format!("{:x}",Sha256::digest(raw.as_bytes())),"request":serde_json::from_str::<Value>(raw).unwrap(),"owner_wallet":"native-owner","financial_signature_required":true,"consensus_authorized":false,"consensus_started":false});
  assert!(prepared(&reply).is_ok());reply["request_json"]=json!(format!("{raw} "));assert!(prepared(&reply).is_err());
 }
}
