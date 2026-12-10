//! Typed original-formation Wallet release owner operations. No generic signer.
use crate::{commands,node_controller::{self,Request,Target},request_journal};
use serde_json::{json,Value};
use tauri::Manager;
use tauri_plugin_dialog::{DialogExt,MessageDialogButtons};

fn exact(v:&Value,keys:&[&str])->bool {v.as_object().is_some_and(|m|m.len()==keys.len()&&keys.iter().all(|k|m.contains_key(*k)))}
fn pin(v:&Value)->bool {v.as_str().is_some_and(|s|s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))}
pub(super) fn validate(r:&Request)->Result<bool,String> {
 let p=&r.parameters;
 let valid=match r.operation.as_str(){
  "wallet_release_contract"=>exact(p,&[]),
  "wallet_release_authoring_prepare"|"wallet_release_authoring_preflight"=>exact(p,&["policy","predecessor","parameters","managed_artifacts_json"])
   &&["policy","predecessor","parameters"].iter().all(|k|p[*k].as_object().is_some_and(|m|!m.is_empty()))
   &&p["managed_artifacts_json"].as_str().is_some_and(|s|!s.is_empty()&&s.len()<=8192&&serde_json::from_str::<Value>(s).is_ok_and(|v|v.is_object())),
  "wallet_release_authoring_status"|"wallet_release_issuer_preflight"=>exact(p,&["request_sha256"])&&pin(&p["request_sha256"]),
  "wallet_release_authoring_sign"=>exact(p,&["request_sha256","review_sha256"])&&pin(&p["request_sha256"])&&pin(&p["review_sha256"]),
  "wallet_release_delegate_issuer"=>exact(p,&["formation_sha256","formation_review_sha256","genesis_sha256","authority_sha256","authority_root_sha256","attachment_sha256","issuer_sha256","issuer_key_id","qualification_sha256","managed_release_manifest_sha256","off_chain_approval_sha256","release_attestation_sha256","predecessor","parameters"])
   &&["formation_sha256","formation_review_sha256","genesis_sha256","authority_sha256","authority_root_sha256","attachment_sha256","issuer_sha256","qualification_sha256","managed_release_manifest_sha256","off_chain_approval_sha256","release_attestation_sha256"].iter().all(|k|pin(&p[*k]))
   &&p["issuer_key_id"].as_str().is_some_and(|s|!s.is_empty()&&s.len()<=256)&&p["predecessor"].is_object()&&p["parameters"].is_object(),
  _=>false
 };
 if !valid||serde_json::to_vec(&r.canonical()).map_err(|_|"Invalid typed request")?.len()>128*1024{return Err("Invalid bounded typed Wallet release request".into())}
 Ok(matches!(r.operation.as_str(),"wallet_release_authoring_prepare"|"wallet_release_authoring_sign"|"wallet_release_delegate_issuer"))
}
async fn call(app:&tauri::AppHandle,target:Target,r:Request,control:&std::path::Path)->Result<Value,String>{
 let v=commands::controller(app,target,r,control).await?;
 if v["version"]!=1||v["ok"]!=true{return Err("Wallet release operation refused; read the original native state before another mutation".into())}
 Ok(v["result"].clone())
}
fn author(v:&Value,key:&Value)->Result<(),String>{
 if v["schema"]!="nodenetwork-wallet-release-authoring-v1"||v["request_sha256"]!=*key
  ||!matches!(v["state"].as_str(),Some("absent"|"prepared"|"signed"))
  ||serde_json::to_vec(v).map_err(|_|"Invalid owner review")?.len()>256*1024{return Err("Native Wallet authoring scope differs".into())}
 if v["state"]!="absent"&&(!pin(&v["review_sha256"])||!pin(&v["issuer_sha256"])||!v["payload"]["policy"].is_object()
  ||v["origin_delegation_verified"]!=false||v["certified_activation_verified"]!=false){return Err("Unsupported native Wallet authoring review".into())}
 Ok(())
}

#[tauri::command]
pub async fn portal_nodenetwork_wallet_release(window:tauri::WebviewWindow,app:tauri::AppHandle,target:Target,operation:String,parameters:Value)->Result<Option<Value>,String>{
 commands::main_only(&window)?;target.validate()?;
 let r=Request{version:1,operation,parameters};let mutation=validate(&r)?;
 let control=node_controller::control_directory(&app.path().home_dir().map_err(|_|"Operator home unavailable")?)?;
 let base=app.path().app_local_data_dir().map_err(|_|"Portal state unavailable")?;
 if !mutation{
  let v=call(&app,target.clone(),r.clone(),&control).await?;
  if r.operation=="wallet_release_authoring_status"{
   author(&v,&r.parameters["request_sha256"])?;
   if v["state"]!="absent"{
    let original=Request{version:1,operation:"wallet_release_authoring_prepare".into(),parameters:json!({"policy":v["payload"]["policy"],"predecessor":v["predecessor"],"parameters":v["parameters"],"managed_artifacts_json":v["managed_artifacts_json"]})};validate(&original)?;
    if json!(original.approval_id())!=v["request_sha256"]{return Err("Native authoring state differs from its original public request".into())}
    request_journal::reconcile_verified(&base,&target.journal_identity(),&original.operation,&original.approval_id())?;
    if v["state"]=="signed"{
     let signed=Request{version:1,operation:"wallet_release_authoring_sign".into(),parameters:json!({"request_sha256":v["request_sha256"],"review_sha256":v["review_sha256"]})};validate(&signed)?;
     request_journal::reconcile_verified(&base,&target.journal_identity(),&signed.operation,&signed.approval_id())?;
    }
   }
  }else if r.operation=="wallet_release_issuer_preflight"&&v["inspection"]["state"]=="signed"{
   let original:Request=serde_json::from_value(v["request"].clone()).map_err(|_|"Invalid native origin delegation request")?;validate(&original)?;
   if original.operation!="wallet_release_delegate_issuer"||json!(original.approval_id())!=v["inspection"]["request_sha256"]{return Err("Native original delegation scope differs".into())}
   request_journal::reconcile_verified(&base,&target.journal_identity(),&original.operation,&original.approval_id())?;
  }
  return Ok(Some(v))
 }
 // Read the actual sealed original operation immediately before confirmation;
 // no renderer-supplied reply is accepted as signing authority.
 let review=if r.operation=="wallet_release_authoring_prepare" {
  let v=call(&app,target.clone(),Request{version:1,operation:"wallet_release_authoring_preflight".into(),parameters:r.parameters.clone()},&control).await?;
  if v["schema"]!="nodenetwork-wallet-release-authoring-preflight-v1"||v["parameters"]!=r.parameters||json!(r.approval_id())!=v["request_sha256"]||v["mutation_performed"]!=false{return Err("Native Wallet preflight differs from the exact selected request".into())}v
 }
 else {
  let lookup=if r.operation=="wallet_release_authoring_sign"{
   Request{version:1,operation:"wallet_release_authoring_status".into(),parameters:json!({"request_sha256":r.parameters["request_sha256"]})}
  }else{
   // The full exact delegation was produced by the native issuer preflight;
   // the native owner re-derives and checks it before signing.
   r.clone()
  };
  if r.operation=="wallet_release_authoring_sign"{
   let v=call(&app,target.clone(),lookup,&control).await?;author(&v,&r.parameters["request_sha256"])?;
   if v["state"]!="prepared"||v["review_sha256"]!=r.parameters["review_sha256"]{return Err("Read the original prepared Wallet review before signing".into())} v
  }else{r.parameters.clone()}
 };
 let message=format!("Review exact Canary Wallet release operation\nTarget: {}\nOperation: {}\nRequest SHA-256: {}\n\n{}\n\nThe original formation owner retains all private custody. Authoring uses a separate sealed issuer; origin delegation grants only this exact signed release. Neither operation proves certified epoch adoption or enables sponsorship by itself.",target.label(),r.operation,r.approval_id(),serde_json::to_string_pretty(&review).map_err(|_|"Invalid public review")?);
 let accepted=tauri::async_runtime::spawn_blocking(move||window.dialog().message(message).parent(&window).title("Review Wallet dispatch release").buttons(MessageDialogButtons::OkCancelCustom("Approve this exact operation".into(),"Cancel".into())).blocking_show()).await.map_err(|_|"Wallet release confirmation interrupted")?;
 if !accepted{return Ok(None)}
 let transaction=crate::authorization_lifecycle::continuation_lock(&base,&target)?;
 crate::authorization_lifecycle::grant_locked(&base,&target,&r,&control,None,&transaction).await?;
 let dispatch=request_journal::Dispatch::begin(&base,&target.journal_identity(),&r.operation,&r.canonical())?;
 let reply=commands::controller(&app,target,r.clone(),&control).await.and_then(|v|{
  if v["ok"]==true&&r.operation!="wallet_release_delegate_issuer"{
   let key=if r.operation=="wallet_release_authoring_prepare"{json!(r.approval_id())}else{r.parameters["request_sha256"].clone()};author(&v["result"],&key)?;
  }
  Ok(v)
 });
 dispatch.finish(&reply)?;
 let v=reply?;if v["ok"]!=true{return Err("Wallet release operation refused or uncertain; read its original native record".into())}
 Ok(Some(v["result"].clone()))
}

#[cfg(test)]mod tests{use super::*;
 #[test]fn no_generic_signer(){for op in ["wallet_release_sign_raw","wallet_release_contract"]{assert!(validate(&Request{version:1,operation:op.into(),parameters:json!({"transcript":"arbitrary"})}).is_err())}}
 #[test]fn exact_sign_scope(){let r=|p|Request{version:1,operation:"wallet_release_authoring_sign".into(),parameters:p};assert!(validate(&r(json!({"request_sha256":"a".repeat(64),"review_sha256":"b".repeat(64)}))).unwrap());assert!(validate(&r(json!({"request_sha256":"a".repeat(64),"review_sha256":"b".repeat(64),"key":"x"}))).is_err());}
}
