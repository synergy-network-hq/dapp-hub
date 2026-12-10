//! Restore absent transport on an attributed existing Gateway through the app.
//! No runtime installation, mutation grants, custody export or service restart.
use crate::{authorization_lifecycle,node_bootstrap,node_controller,request_journal};
use node_controller::{Target,Request};
use serde_json::{json,Value};
use std::{path::Path,process::Stdio,time::Duration};
use tauri::Manager;
use tauri_plugin_dialog::{DialogExt,MessageDialogButtons};
const ACCESS_CLEANUP:&str=include_str!("gateway_access_cleanup.py");

/// One-time native operator rollback, deliberately not a NodeNetwork operation.
pub async fn cleanup_gateway_access(window:tauri::WebviewWindow,app:tauri::AppHandle)->Result<Option<Value>,String>{
 crate::commands::main_only(&window)?;
 if !cfg!(debug_assertions)||app.config().identifier!="io.synergynetwork.portal.engineering.network-provisioning"{return Err("This bounded operator cleanup is unavailable".into())}
 let target=Target{kind:"remote".into(),host:Some("167.86.83.83".into()),port:Some(22),root:"/opt/synergy".into(),guest:None};
 let control=node_controller::control_directory(&app.path().home_dir().map_err(|_|"Operator home unavailable")?)?;
 let base=app.path().app_local_data_dir().map_err(|_|"Operator journal unavailable")?;
 let _continuation=authorization_lifecycle::continuation_lock(&base,&target)?;
 let(operator,_,_,host_pin)=authorization_lifecycle::gateway_control_restore_origin(&base,&target,&control)?;
 let _serial=node_controller::SERIAL.lock().await;
 node_controller::close_connection_checked(&target,&control,"synergy-nodenetwork").await?;
 let outcome=async {
  let reviewed=access_cleanup_transport(&target,&operator,&control,host_pin.as_deref(),None).await?;
  request_journal::reconcile_gateway_metadata_rejection(&base,&target.journal_identity(),&reviewed)?;
  if reviewed["result"]["removed"]==true{return Ok(Some(reviewed))}
  let review=reviewed["review_sha256"].as_str().filter(|s|valid_pin(s)).ok_or("Exact access review unavailable")?.to_owned();
  let details=serde_json::to_string_pretty(&reviewed).map_err(|_|"Cannot show cleanup scope")?;
  let accepted=tauri::async_runtime::spawn_blocking(move||window.dialog().message(format!("Remove ONLY the attributed synergy-nodenetwork UID61900 account and its two SSH/sudo links on synergy-devrpc (167.86.83.83). The exact installed controller's existing access-removal primitive will be used; uninstall and runtime actions are excluded.\n\nThe fresh authorization was rejected before write. Preserve the running relay PID1262366, configuration, root guard, custody, admission, transport and public Sentry routes. Retain public verification/attribution records. No key or grant is created.\n\n{details}")).parent(&window).title("Remove unnecessary Gateway management access").buttons(MessageDialogButtons::OkCancelCustom("Remove only this access".into(),"Cancel".into())).blocking_show()).await.map_err(|_|"Operator review interrupted")?;
  if !accepted{return Ok(None)}
  let request=Request{version:1,operation:"gateway_management_access_cleanup".into(),parameters:json!({"review_sha256":review})};
  let dispatch=request_journal::Dispatch::begin(&base,&target.journal_identity(),&request.operation,&request.canonical())?;
  let result=access_cleanup_transport(&target,&operator,&control,host_pin.as_deref(),Some(&review)).await;
  dispatch.finish(&result)?;
  result.map(Some)
 }.await;
 node_controller::close_connection_checked(&target,&control,&operator).await?;
 outcome
}
async fn access_cleanup_transport(target:&Target,operator:&str,control:&Path,host_pin:Option<&Path>,review:Option<&str>)->Result<Value,String>{
 let encoded=node_bootstrap::bootstrap_script(ACCESS_CLEANUP)?;
 let action=review.map(|pin|format!("apply {pin}")).unwrap_or_else(||"inspect".into());
 let command=format!("/usr/bin/sudo -n /usr/bin/python3 -I -B -c '{}' {action}",encoded.replace('\'',"'\\''"));
 let mut command=node_controller::remote_command(target,control,operator,&command,host_pin)?;
 command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
 let output=tokio::time::timeout(Duration::from_secs(90),command.output()).await.map_err(|_|"Access cleanup timed out; inspect without replay")?.map_err(|_|"Access cleanup outcome unavailable")?;
 if output.stdout.len()>16384{return Err("Access cleanup response exceeds bound".into())}
 let value:Value=serde_json::from_slice(&output.stdout).map_err(|_|"Access cleanup outcome unavailable; inspect without replay")?;
 if !output.status.success()||value["ok"]!=true||value["result"]["schema"]!="synergy-gateway-access-cleanup-v1"||value["result"]["authorization_outcome"]!="rejected_before_write"{return Err("Exact access cleanup refused; inspect the original outcome without replay".into())}
 Ok(value)
}
fn valid_pin(value:&str)->bool{value.len()==64&&value.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
#[tauri::command]
pub async fn portal_nodenetwork_restore_control(window:tauri::WebviewWindow,app:tauri::AppHandle,target:Target)->Result<Option<Value>,String>{
 let _=(window,app,target); Err("Internal Gateway management is not a NodeNetwork capability".into())
}
#[tauri::command]
pub async fn portal_nodenetwork_restore_gateway_metadata(window:tauri::WebviewWindow,app:tauri::AppHandle,target:Target)->Result<Option<Value>,String>{
 let _=(window,app,target); Err("Internal Gateway management is not a NodeNetwork capability".into())
}
