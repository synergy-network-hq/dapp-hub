//! Public carriers only. APQE owns policy decoding/signing and Core owns durable results.
use crate::node_controller::Request;
use serde_json::Value;
use base64::{engine::general_purpose::STANDARD,Engine};
pub(crate) const MAX_REQUEST:usize=1024*1024;
pub(crate) const MAX_PUBLIC_RESULT:usize=1024*1024;
pub(crate) const MAX_RESPONSE:u64=(4*((MAX_PUBLIC_RESULT+2)/3)+256) as u64;
fn exact(v:&Value,fields:&[&str])->bool{v.as_object().is_some_and(|m|m.len()==fields.len()&&fields.iter().all(|k|m.contains_key(*k)))}
fn text(v:&Value,max:usize)->bool{v.as_str().is_some_and(|s|!s.is_empty()&&s.len()<=max&&s.bytes().all(|b|b.is_ascii_graphic()))}
fn hex(v:&Value,n:usize,nonzero:bool)->bool{v.as_str().is_some_and(|s|s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&(!nonzero||s.bytes().any(|b|b!=b'0')))}
fn decimal(v:&Value,max:u64)->bool{v.as_str().is_some_and(|s|!s.starts_with('0')&&s.parse::<u64>().is_ok_and(|n|n>0&&n<=max&&n.to_string()==s))}
// Public review syntax only; owning Core/APQE still decides profile and issuance authority.
fn review_validator_identity(identity:&str)->bool{
 identity.strip_prefix("synv1.2.").is_some_and(|body|body.len()==64&&body.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'))
}
fn public_key(v:&Value)->bool{
 if !exact(v,&["role","algorithm","key_generation","full_public_key_hex"])||!text(&v["role"],64)||!v["key_generation"].as_u64().is_some_and(|n|n>0){return false}
 let width=match v["algorithm"].as_str(){Some("ML-DSA-87")=>2592,Some("ML-DSA-65")=>1952,_=>return false};
 hex(&v["full_public_key_hex"],width*2,false)
}
fn proof(p:&Value)->Result<(),String>{
 if !exact(p,&["creation","expected_journal_generation","expected_envelope_commitment_hex","public_key","proof_plan"]){return Err("Exact public R1 proof parameters required".into())}
 let q=Request{version:1,operation:"r1_identity_preview".into(),parameters:p["creation"].clone()};
 crate::r1_identity_creation::validate(&q)?;
 let c=&p["creation"];let key=&p["public_key"];let plan=&p["proof_plan"];
 if !decimal(&p["expected_journal_generation"],u64::MAX-2)||!hex(&p["expected_envelope_commitment_hex"],128,true)
  ||!public_key(key)||key["role"]!=c["role"]||key["algorithm"]!=c["algorithm"]
  ||key["key_generation"].as_u64().map(|n|n.to_string()).as_deref()!=c["key_generation"].as_str(){
  return Err("R1 public key and journal must match original creation exactly".into())
 }
 if !exact(plan,&["namespace","expected_identity","birth_nonce_hex","enrollment_nonce_hex","birth_policy_frame_hex","current_policy_frame_hex","node"])
  ||plan["namespace"]!="synv1"||!hex(&plan["birth_nonce_hex"],64,false)||!hex(&plan["enrollment_nonce_hex"],64,false){
  return Err("Exact public user-validator proof plan required".into())
 }
 let identity=plan["expected_identity"].as_str().ok_or("Exact identity text required")?;
 if !identity.is_empty()&&!review_validator_identity(identity){
  return Err("Complete case-preserved validator identity required".into())
 }
 for k in ["birth_policy_frame_hex","current_policy_frame_hex"]{
  let s=plan[k].as_str().ok_or("Complete policy bytes required")?;
  if s.len()<2||s.len()>MAX_REQUEST||s.len()%2!=0||!hex(&plan[k],s.len(),false){return Err("Bounded complete public policy bytes required".into())}
 }
 let node=&plan["node"];
 if !exact(node,&["node_class","birth_root","role_keys"])||node["node_class"]!=1||!public_key(&node["birth_root"])
  ||node["birth_root"]["role"]!="node_birth_root"||node["birth_root"]["algorithm"]!="ML-DSA-87"
  ||!node["role_keys"].as_array().is_some_and(|keys|keys.len()<=64&&keys.iter().all(public_key)){
  return Err("User-validator class and complete public role keys required".into())
 }
 Ok(())
}
pub(crate) fn creation(request:&Request)->Result<&Value,String>{
 match request.operation.as_str(){
 "r1_identity_prove"=>Ok(&request.parameters["creation"]),
 "r1_identity_rebind"=>Ok(&request.parameters["pending"]["creation"]),
 _=>Err("Exact native identity operation required".into()),
 }
}
pub(crate) fn validate(request:&Request)->Result<bool,String>{
 if request.version!=1||request.canonical().to_string().len()+1>MAX_REQUEST{return Err("Native R1 identity carrier exceeds its bound".into())}
 match request.operation.as_str(){
 "r1_identity_prove"=>proof(&request.parameters)?,
 "r1_identity_rebind"=>{
  if !exact(&request.parameters,&["pending","original_creation_request_digest_hex"])||!hex(&request.parameters["original_creation_request_digest_hex"],64,true){return Err("Exact original creation request required for same-key rebind".into())}
  proof(&request.parameters["pending"])?;
  if request.parameters["pending"]["proof_plan"]["expected_identity"].as_str().is_none_or(str::is_empty){return Err("Same-key binding requires the exact prepared validator identity".into())}
 },
 _=>return Err("Unsupported current identity operation".into()),
 }
 Ok(true)
}
pub(crate) fn result(request:&Request,reply:&Value)->Result<Value,&'static str>{
 const ERROR:&str="Original durable identity bytes unavailable; observe the original operation without signing again";
 validate(request).map_err(|_|ERROR)?;
 if !exact(reply,&["version","ok","result"])||reply["version"]!=1||reply["ok"]!=true{return Err(ERROR)}
 canonical_public_result(&reply["result"],false).map_err(|_|ERROR)?;
 Ok(reply.clone())
}
pub(crate) fn canonical_public_result(value:&Value,allow_absent:bool)->Result<(),String>{
 if value.is_null()&&allow_absent{return Ok(())}
 let text=value.as_str().filter(|s|!s.is_empty()&&s.len()<=4*((MAX_PUBLIC_RESULT+2)/3)).ok_or("Exact original public result required")?;
 let bytes=STANDARD.decode(text).map_err(|_|"Invalid original public encoding")?;
 if bytes.is_empty()||bytes.len()>MAX_PUBLIC_RESULT||STANDARD.encode(&bytes)!=text{return Err("Noncanonical original public encoding".into())}
 Ok(())
}
pub(crate) fn observed_operation(operation:&str)->Option<&'static str>{
 match operation{"r1_identity_proof_result"=>Some("r1_identity_prove"),"r1_identity_rebind_result"=>Some("r1_identity_rebind"),_=>None}
}
pub(crate) fn validate_observation(request:&Request)->Result<bool,String>{
 if request.version!=1||observed_operation(&request.operation).is_none()
  ||!exact(&request.parameters,&["operation_nonce_hex","original_request_sha256"])
  ||!["operation_nonce_hex","original_request_sha256"].iter().all(|k|hex(&request.parameters[*k],64,true)){
  return Err("Exact original public identity coordinates required".into())
 }
 Ok(false)
}
/// Preserve the complete original request natively, including full u64 fields.
/// An observation can only read its existing result; it cannot dispatch signing.
pub(crate) fn observation_request(request:&Request)->Result<Request,String>{
 validate(request)?;
 let operation=match request.operation.as_str(){"r1_identity_prove"=>"r1_identity_proof_result","r1_identity_rebind"=>"r1_identity_rebind_result",_=>return Err("Original proof or binding request required".into())};
 let read=Request{version:1,operation:operation.into(),parameters:serde_json::json!({
  "operation_nonce_hex":creation(request)?["operation_nonce_hex"],"original_request_sha256":request.approval_id()})};
 validate_observation(&read)?;Ok(read)
}
pub(crate) fn observation_result(request:&Request,reply:&Value)->Result<Value,&'static str>{
 const ERROR:&str="Original durable identity observation unavailable; no signing was requested";
 validate_observation(request).map_err(|_|ERROR)?;
 if !exact(reply,&["version","ok","result"])||reply["version"]!=1||reply["ok"]!=true{return Err(ERROR)}
 canonical_public_result(&reply["result"],true).map_err(|_|ERROR)?;Ok(reply.clone())
}
pub(crate) fn read_parameters(path:&std::path::Path)->Result<Value,String>{
 let bytes=crate::node_bootstrap::read_bounded(path,MAX_REQUEST)?;
 crate::operator_authorization::decode_r1_public_json(&bytes)
}
#[cfg(test)]mod tests{
 use super::*;use serde_json::json;
 #[test]fn restored_review_identity_rejects_amendment_and_noncanonical_text(){
 assert!(review_validator_identity(&format!("synv1.2.{}","A".repeat(64))));
 assert!(review_validator_identity(&format!("synv1.2.{}","aZ0-_bC9".repeat(8))));
 for bad in [format!("synv1{}","ab".repeat(48)),format!("synv2.2.{}","A".repeat(64)),
  format!("synv1.2.{}=","A".repeat(64)),format!("synv1.2.{}\n","A".repeat(64)),
  format!("synv1.2.{}","A".repeat(63)),format!("synv1.2.{}","A".repeat(65))]{
  assert!(!review_validator_identity(&bad));
 }
 }
 fn key(role:&str,algorithm:&str,n:u64)->Value{json!({"role":role,"algorithm":algorithm,"key_generation":n,"full_public_key_hex":"08".repeat(if algorithm=="ML-DSA-87"{2592}else{1952})})}
 fn parameters()->Value{
 let n=u64::MAX;
 json!({"creation":{"release_id":"PUBLIC-SYNTHETIC","manifest_sha256":"01".repeat(32),"slot_ref":"PUBLIC-ONLY-SLOT","role":"node_birth_root","algorithm":"ML-DSA-87","key_generation":n.to_string(),"operation_nonce_hex":"02".repeat(32),"creation_scope_frame_hex":"80","creation_scope_commitment_hex":"03".repeat(64),"provider_report_sha256":"04".repeat(32),"profile_catalog_commitment_hex":"05".repeat(64)},
 "expected_journal_generation":"1","expected_envelope_commitment_hex":"06".repeat(64),"public_key":key("node_birth_root","ML-DSA-87",n),
 "proof_plan":{"namespace":"synv1","expected_identity":"","birth_nonce_hex":"07".repeat(32),"enrollment_nonce_hex":"09".repeat(32),"birth_policy_frame_hex":"80","current_policy_frame_hex":"80","node":{"node_class":1,"birth_root":key("node_birth_root","ML-DSA-87",n),"role_keys":[]}}})
 }
 #[test]fn exact_native_u64_survives_public_json_and_never_accepts_rounded_or_secret_fields(){
 let p=parameters();let raw=serde_json::to_vec(&p).unwrap();let decoded:Value=serde_json::from_slice(&raw).unwrap();
 assert_eq!(decoded["public_key"]["key_generation"].as_u64(),Some(u64::MAX));
 let q=Request{version:1,operation:"r1_identity_prove".into(),parameters:decoded};assert_eq!(validate(&q).unwrap(),true);
 for field in ["private_key","authorized","runtime_authority_granted"]{let mut bad=q.clone();bad.parameters[field]=json!(true);assert!(validate(&bad).is_err())}
 let mut bad=q.clone();bad.parameters["public_key"]["key_generation"]=json!(9007199254740992u64);assert!(validate(&bad).is_err());
 let mut bad=q;bad.parameters["proof_plan"]["node"]["node_class"]=json!(5);assert!(validate(&bad).is_err());
 }
 #[test]fn original_bytes_are_bounded_canonical_and_not_a_success_report(){
 let b=json!(STANDARD.encode(b"PUBLIC-SYNTHETIC-ORIGINAL"));assert!(canonical_public_result(&b,false).is_ok());
 assert!(canonical_public_result(&Value::Null,false).is_err());assert!(canonical_public_result(&Value::Null,true).is_ok());
 for bad in [json!({"verified":true}),json!(""),json!("YQ"),json!("YQ==\n")]{assert!(canonical_public_result(&bad,false).is_err())}
 }
 #[test]fn same_key_rebind_requires_explicit_prepared_identity_without_changing_initial_proof(){
 let p=parameters();
 let initial=Request{version:1,operation:"r1_identity_prove".into(),parameters:p.clone()};
 assert!(validate(&initial).is_ok());
 let mut q=Request{version:1,operation:"r1_identity_rebind".into(),parameters:json!({"pending":p,"original_creation_request_digest_hex":"03".repeat(32)})};
 assert!(validate(&q).is_err());
 q.parameters["pending"]["proof_plan"]["expected_identity"]=json!(format!("synv1.2.{}",base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xab;48])));
 assert!(validate(&q).is_ok());
 for bad in [json!(""),Value::Null,json!(format!("synv1{}","ab".repeat(48))),json!(format!("synv2.2.{}","A".repeat(64))),json!(format!("synv1.2.{}\n","A".repeat(64)))]{
 q.parameters["pending"]["proof_plan"]["expected_identity"]=bad;assert!(validate(&q).is_err());
 }
 }

 #[test]fn observation_uses_exact_original_native_request_and_never_a_new_grant(){
 let original=Request{version:1,operation:"r1_identity_prove".into(),parameters:parameters()};
 let read=observation_request(&original).unwrap();
 assert_eq!(read.validate().unwrap(),false);
 assert_eq!(read.parameters["original_request_sha256"],original.approval_id());
 assert_eq!(read.parameters["operation_nonce_hex"],original.parameters["creation"]["operation_nonce_hex"]);
 assert_ne!(read.approval_id(),original.approval_id());
 let complete=json!({"version":1,"ok":true,"result":STANDARD.encode(b"PUBLIC-ORIGINAL-ONLY")});
 assert_eq!(observation_result(&read,&complete).unwrap(),complete);
 let absent=json!({"version":1,"ok":true,"result":null});assert_eq!(observation_result(&read,&absent).unwrap(),absent);
 for value in [json!("YQ==\n"),json!({"approved":true}),json!("")]{
  assert!(observation_result(&read,&json!({"version":1,"ok":true,"result":value})).is_err());
 }
 for (field,value) in [("operation_nonce_hex",json!("00".repeat(32))),("original_request_sha256",json!("AB".repeat(32))),("approved",json!(true))]{
  let mut bad=read.clone();bad.parameters[field]=value;assert!(bad.validate().is_err());
 }
 let mut rebind=original.clone();rebind.operation="r1_identity_rebind".into();
 rebind.parameters["proof_plan"]["expected_identity"]=json!(format!("synv1.2.{}",base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xab;48])));
 rebind.parameters=json!({"pending":rebind.parameters,"original_creation_request_digest_hex":"03".repeat(32)});
 let read=observation_request(&rebind).unwrap();assert_eq!(read.operation,"r1_identity_rebind_result");
 assert_eq!(read.parameters["original_request_sha256"],rebind.approval_id());
 }

}
