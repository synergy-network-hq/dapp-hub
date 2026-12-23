//! Separate spending-account review over the existing native treasury custody.
//! Neither validator votes nor renderer data can substitute for its signature.
use crate::{commands,node_controller::{self,Request,Target},request_journal};
use serde_json::{json,Value};
use std::{sync::Mutex,time::{Duration,Instant}};
use tauri::Manager;
use tauri_plugin_dialog::{DialogExt,MessageDialogButtons};
struct Quote {target:Value,request:Request,summary:Value,at:Instant}
static QUOTE:Mutex<Option<Quote>>=Mutex::new(None);
fn exact(v:&Value,keys:&[&str])->bool{v.as_object().is_some_and(|o|o.len()==keys.len()&&keys.iter().all(|k|o.contains_key(*k)))}
fn pin(v:&Value)->bool{v.as_str().is_some_and(|s|s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))}
fn nonce(v:&Value)->bool{v.as_u64().is_some_and(|n|n<1u64<<53)}
fn decimal(v:&Value)->bool{v.as_str().is_some_and(|s|s.parse::<u128>().is_ok_and(|n|n.to_string()==s))}
pub(super) fn validate(r:&Request)->Result<bool,String>{
 if r.operation.starts_with("membership_retirement_"){
  let mut shared=r.clone();shared.operation=r.operation.replacen("membership_retirement_","ethereum_activation_",1);return validate(&shared)
 }
 let p=&r.parameters;
 let valid=match r.operation.as_str(){
  "ethereum_activation_fee_preflight"=>exact(p,&["execution_json"])&&p["execution_json"].as_str().is_some_and(|s|!s.is_empty()&&s.len()<=256*1024&&serde_json::from_str::<Value>(s).is_ok_and(|v|v.is_object())),
  "ethereum_activation_fee_prepare"=>exact(p,&["formation_sha256","genesis_sha256","processing_context_json","processing_context_sha256","receiver","amount_nwei","nonce","observed_balance_nwei","timestamp_unix","governance_execution"])
   &&["formation_sha256","genesis_sha256","processing_context_sha256"].iter().all(|k|pin(&p[*k]))&&p["amount_nwei"]=="0"&&nonce(&p["nonce"])&&decimal(&p["observed_balance_nwei"])
   &&p["timestamp_unix"].as_u64().is_some_and(|n|n>0&&n<1<<53)&&p["receiver"].as_str().is_some_and(|s|s.starts_with("syna1")&&s.len()<=128)&&p["governance_execution"].is_object()
   &&p["processing_context_json"].as_str().is_some_and(|s|!s.is_empty()&&s.len()<=1024*1024&&{use sha2::{Digest,Sha256};format!("{:x}",Sha256::digest(s.as_bytes()))==p["processing_context_sha256"].as_str().unwrap()}),
  "ethereum_activation_fee_status"=>exact(p,&["nonce"])&&nonce(&p["nonce"]),
  "ethereum_activation_submit"=>exact(p,&["nonce","request_sha256"])&&nonce(&p["nonce"])&&pin(&p["request_sha256"]),
  _=>false,
 };
 if !valid{return Err("Invalid exact governance fee request".into())}
 Ok(matches!(r.operation.as_str(),"ethereum_activation_fee_prepare"|"ethereum_activation_submit"))
}
fn receipt(v:&Value)->Result<Value,String>{
 let fields=["schema","request_sha256","formation_sha256","genesis_sha256","transaction_id","receipt_id","admission_sha256","sender","receiver","amount_nwei","nonce","fee_nwei","state","automatic_retry","governance_execution_sha256","proposal_root","gas_limit"];
 let gas=v["gas_limit"].as_u64().filter(|n|*n>75000&&*n<=75000+256*1024).ok_or("Invalid governance gas bound")?;
 if !exact(v,&fields)||!matches!(v["schema"].as_str(),Some("nodenetwork-ethereum-activation-fee-v1"|"nodenetwork-membership-retirement-fee-v1"))||v["automatic_retry"]!=false||!matches!(v["state"].as_str(),Some("prepared"|"dispatch_unknown"))
  ||v["sender"]!=v["receiver"]||v["amount_nwei"]!="0"||!nonce(&v["nonce"])||v["fee_nwei"]!=(u128::from(gas)*40).to_string()
  ||!v["sender"].as_str().is_some_and(|s|s.starts_with("syna1")&&s.len()<=128)||!["request_sha256","formation_sha256","genesis_sha256","transaction_id","admission_sha256","governance_execution_sha256","proposal_root"].iter().all(|k|pin(&v[*k]))
  ||!v["receipt_id"].as_str().is_some_and(|s|s.len()==128&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))){return Err("Unsupported native governance fee receipt".into())}
 Ok(v.clone())
}
fn observed(v:&Value)->Result<Value,String>{
 if !exact(v,&["schema","prepared","admission_status","finalized_observation","automatic_retry"])||!matches!(v["schema"].as_str(),Some("nodenetwork-ethereum-activation-status-v1"|"nodenetwork-membership-retirement-status-v1"))||v["automatic_retry"]!=false{return Err("Unsupported governance settlement observation".into())}
 receipt(&v["prepared"])?;
 if (v["schema"]=="nodenetwork-membership-retirement-status-v1")!=(v["prepared"]["schema"]=="nodenetwork-membership-retirement-fee-v1"){return Err("Governance status belongs to a different operation family".into())}
 let a=&v["admission_status"];
 if !a.is_null()&&(!exact(a,&["admitted","durable","lifecycle_status"])||!a["admitted"].is_boolean()||!a["durable"].is_boolean()||!matches!(a["lifecycle_status"].as_str(),Some("queued"|"accepted"|"admitted"|"ordered"|"reveal_authorized"|"execution_completed"|"certified"|"finalized"|"rejected"|"failed"|"retired"))){return Err("Unsupported native governance admission observation".into())}
 let f=&v["finalized_observation"];
 if !f.is_null()&&(!exact(f,&["transaction_id","block_height","block_hash","finality_certificate_id","status"])||f["transaction_id"]!=v["prepared"]["transaction_id"]||f["block_height"].as_u64().is_none_or(|n|n==0)||!pin(&f["block_hash"])||!pin(&f["finality_certificate_id"])||!matches!(f["status"].as_str(),Some("applied"|"reverted"))){return Err("Unsupported finalized governance observation".into())}
 Ok(v.clone())
}
fn prepared_for_review(v:&Value,review:&Value)->Result<Value,String>{
 let result=receipt(v)?;
 if review.get("fee_schema").is_some_and(|schema|schema!=&result["schema"]){return Err("Fee receipt belongs to another governed operation".into())}
 for (actual,expected) in [("request_sha256","quote_sha256"),("sender","sender"),("genesis_sha256","genesis_sha256"),("nonce","nonce"),("gas_limit","gas_limit"),("fee_nwei","maximum_fee_nwei"),("proposal_root","proposal_root"),("governance_execution_sha256","governance_execution_sha256")] {
  if result[actual]!=review[expected]{return Err("Governance preparation outcome is uncertain: exact reviewed fee intent differs".into())}
 }
 Ok(result)
}
fn dispatched_for_review(v:&Value,review:&Value)->Result<Value,String>{
 let result=observed(v)?;
 let mut expected=review.clone();expected["state"]=json!("dispatch_unknown");
 if result["prepared"]!=expected{return Err("Governance dispatch outcome is uncertain: original immutable intent differs".into())}
 Ok(result)
}
async fn call(app:&tauri::AppHandle,target:Target,r:Request,control:&std::path::Path)->Result<Value,String>{
 let reply=commands::controller(app,target,r,control).await?;
 if reply["version"]!=1||reply["ok"]!=true{return Err("Native governance fee request refused or uncertain; reconcile its original intent".into())}
 Ok(reply["result"].clone())
}
pub(super) async fn handle(window:tauri::WebviewWindow,app:tauri::AppHandle,target:Target,op:String,p:Value,prefix:&str)->Result<Option<Value>,String>{
 if !matches!(prefix,"ethereum_activation"|"membership_retirement"){return Err("Unknown governed operation family".into())}
 let family=if prefix=="membership_retirement"{"membership-retirement"}else{"ethereum-activation"};
 let control=node_controller::control_directory(&app.path().home_dir().map_err(|_|"Operator home unavailable")?)?;
 let base=app.path().app_local_data_dir().map_err(|_|"Portal state unavailable")?;
 if op=="fee_quote" {
  let request=Request{version:1,operation:format!("{prefix}_fee_preflight"),parameters:p};validate(&request)?;
  let selected:Value=serde_json::from_str(request.parameters["execution_json"].as_str().unwrap()).map_err(|_|"Invalid selected public governance execution")?;
  let v=call(&app,target.clone(),request,&control).await?;
  if !exact(&v,&["schema","sender","network_id","chain_id","finalized_height","request","governance_execution_sha256","gas_limit","maximum_fee_nwei"])||v["schema"]!=format!("nodenetwork-{family}-fee-quote-v1")||!pin(&v["governance_execution_sha256"]){return Err("Unsupported verified governance fee quote".into())}
  let r:Request=serde_json::from_value(v["request"].clone()).map_err(|_|"Malformed governance fee intent")?;validate(&r)?;
  if r.operation!=format!("{prefix}_fee_prepare")||r.parameters["governance_execution"]!=selected||r.parameters["receiver"]!=v["sender"]||v["gas_limit"].as_u64().is_none_or(|gas|gas<=75000||gas>75000+256*1024)||v["maximum_fee_nwei"]!=(u128::from(v["gas_limit"].as_u64().unwrap())*40).to_string(){return Err("Governance fee quote differs from exact native intent".into())}
  let summary=json!({"schema":"nodenetwork-native-governance-fee-quote-v1","fee_schema":format!("nodenetwork-{family}-fee-v1"),"quote_sha256":r.approval_id(),"sender":v["sender"],"network_id":v["network_id"],"chain_id":v["chain_id"],"finalized_height":v["finalized_height"],"genesis_sha256":r.parameters["genesis_sha256"],"nonce":r.parameters["nonce"],"gas_limit":v["gas_limit"],"maximum_fee_nwei":v["maximum_fee_nwei"],"governance_execution_sha256":v["governance_execution_sha256"],"proposal_root":r.parameters["governance_execution"]["proposal"]["proposal_root"]});
  *QUOTE.lock().map_err(|_|"Governance fee quote lock unavailable")?=Some(Quote{target:target.journal_identity(),request:r,summary:summary.clone(),at:Instant::now()});
  return Ok(Some(summary))
 }
 let (request,review)=if op=="fee_prepare" {
  if !exact(&p,&["quote_sha256"])||!pin(&p["quote_sha256"]){return Err("Read the exact native fee quote first".into())}
  let guard=QUOTE.lock().map_err(|_|"Governance quote lock unavailable")?;
  let q=guard.as_ref().filter(|q|q.target==target.journal_identity()&&q.summary["quote_sha256"]==p["quote_sha256"]&&q.request.operation==format!("{prefix}_fee_prepare")&&q.at.elapsed()<Duration::from_secs(120)).ok_or("Governance fee quote expired or changed")?;
  (q.request.clone(),q.summary.clone())
 } else {
  if !matches!(op.as_str(),"fee_status"|"submit")||!exact(&p,&["nonce"])||!nonce(&p["nonce"]){return Err("Enter the original governance fee intent nonce".into())}
  let original_nonce=p["nonce"].clone();
  let status=Request{version:1,operation:format!("{prefix}_fee_status"),parameters:p};validate(&status)?;
  let v=observed(&call(&app,target.clone(),status,&control).await?)?;
  let prepared=&v["prepared"];
  if prepared["schema"]!=format!("nodenetwork-{family}-fee-v1"){return Err("Original fee nonce belongs to another governed operation".into())}
  if prepared["nonce"]!=original_nonce {return Err("Native governance status differs from the original requested nonce".into())}
  request_journal::reconcile_verified(&base,&target.journal_identity(),&format!("{prefix}_fee_prepare"),prepared["request_sha256"].as_str().unwrap())?;
  if op=="fee_status" {return Ok(Some(v))}
  if prepared["state"]!="prepared"{return Err("Governance dispatch is already consumed or uncertain; read its original status".into())}
  (Request{version:1,operation:format!("{prefix}_submit"),parameters:json!({"nonce":prepared["nonce"],"request_sha256":prepared["request_sha256"]})},prepared.clone())
 };
 validate(&request)?;
 let fee=review.get("maximum_fee_nwei").unwrap_or(&review["fee_nwei"]);
 let message=format!("Separate governance fee-account authorization\nTarget: {}\nSpending account: {}\nOriginal signed Genesis artifact: {}\nProposal: {}\nExact governance digest: {}\nNonce: {}\nGas limit: {}\nMaximum fee: {} nWei\nRequest: {}\n\n{}\nValidator approvals do not authorize this account. The existing sealed ML-DSA-87 spending key signs both the exact native transaction and its encrypted admission. No value transfer, mint, Genesis replacement, automatic retry or duplicate dispatch is authorized.",target.label(),review["sender"],review["genesis_sha256"],review["proposal_root"],review["governance_execution_sha256"],review["nonce"],review["gas_limit"],fee,request.approval_id(),if op=="fee_prepare"{"Prepare this immutable encrypted intent without broadcasting."}else{"Consume and dispatch this original encrypted intent exactly once."});
 let yes=tauri::async_runtime::spawn_blocking(move||window.dialog().message(message).parent(&window).title("Review separate fee-account authorization").buttons(MessageDialogButtons::OkCancel).blocking_show()).await.map_err(|_|"Fee-account review interrupted")?;
 if !yes{return Ok(None)}
 let transaction=crate::authorization_lifecycle::continuation_lock(&base,&target)?;
 request_journal::require_resumable_scope(&base,&target.journal_identity())?;
 if op=="fee_prepare" {let guard=QUOTE.lock().map_err(|_|"Governance quote lock unavailable")?;if !guard.as_ref().is_some_and(|q|q.target==target.journal_identity()&&q.request.approval_id()==request.approval_id()&&q.at.elapsed()<Duration::from_secs(120)){return Err("Governance fee quote expired during review; no signing dispatched".into())}}
 crate::authorization_lifecycle::grant_locked(&base,&target,&request,&control,None,&transaction).await?;
 let dispatch=request_journal::Dispatch::begin(&base,&target.journal_identity(),&request.operation,&request.canonical())?;
 let result=call(&app,target,request,&control).await.and_then(|v|if op=="fee_prepare"{prepared_for_review(&v,&review)}else{dispatched_for_review(&v,&review)});
 let journal=result.as_ref().map(|v|json!({"version":1,"ok":true,"result":v})).map_err(Clone::clone);dispatch.finish(&journal)?;
 if op=="fee_prepare"{*QUOTE.lock().map_err(|_|"Governance quote lock unavailable")?=None;}
 result.map(Some)
}

#[cfg(test)]mod tests {
 use super::*;
 #[test]fn a_well_formed_other_fee_intent_cannot_settle_the_reviewed_dispatch(){
  let receipt=json!({"schema":"nodenetwork-ethereum-activation-fee-v1","request_sha256":"a".repeat(64),"formation_sha256":"b".repeat(64),"genesis_sha256":"c".repeat(64),"transaction_id":"d".repeat(64),"receipt_id":"e".repeat(128),"admission_sha256":"f".repeat(64),"sender":"syna1ordinary","receiver":"syna1ordinary","amount_nwei":"0","nonce":0,"fee_nwei":"4000000","state":"dispatch_unknown","automatic_retry":false,"governance_execution_sha256":"1".repeat(64),"proposal_root":"2".repeat(64),"gas_limit":100000});
  let v=json!({"schema":"nodenetwork-ethereum-activation-status-v1","prepared":receipt,"admission_status":null,"finalized_observation":null,"automatic_retry":false});
  let mut review=receipt.clone();review["state"]=json!("prepared");
  assert!(dispatched_for_review(&v,&review).is_ok());
  for k in ["request_sha256","transaction_id","admission_sha256","governance_execution_sha256","proposal_root"] {let mut bad=v.clone();bad["prepared"][k]=json!("9".repeat(64));assert!(dispatched_for_review(&bad,&review).is_err());}
  let mut bad=v;bad["prepared"]["private_key"]=json!("forbidden");assert!(dispatched_for_review(&bad,&review).is_err());
 }
 #[test]fn membership_fee_keeps_its_own_native_intent_family(){
  let r=Request{version:1,operation:"membership_retirement_fee_status".into(),parameters:json!({"nonce":1})};assert_eq!(validate(&r),Ok(false));
  let r=Request{version:1,operation:"membership_retirement_submit".into(),parameters:json!({"nonce":1,"request_sha256":"a".repeat(64)})};assert_eq!(validate(&r),Ok(true));
  let receipt=json!({"schema":"nodenetwork-membership-retirement-fee-v1","request_sha256":"a".repeat(64),"formation_sha256":"b".repeat(64),"genesis_sha256":"c".repeat(64),"transaction_id":"d".repeat(64),"receipt_id":"e".repeat(128),"admission_sha256":"f".repeat(64),"sender":"syna1ordinary","receiver":"syna1ordinary","amount_nwei":"0","nonce":1,"fee_nwei":"4000000","state":"dispatch_unknown","automatic_retry":false,"governance_execution_sha256":"1".repeat(64),"proposal_root":"2".repeat(64),"gas_limit":100000});
  let status=json!({"schema":"nodenetwork-membership-retirement-status-v1","prepared":receipt,"admission_status":null,"finalized_observation":null,"automatic_retry":false});assert!(observed(&status).is_ok());
  let mut wrong=status;wrong["schema"]=json!("nodenetwork-ethereum-activation-status-v1");assert!(observed(&wrong).is_err());
 }
}
