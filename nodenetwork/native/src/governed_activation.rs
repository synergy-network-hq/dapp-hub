//! App-owned review and exact dispatch. The live Core owner validates and signs
//! the shared governance types; this adapter never owns a validator private key.
use crate::{commands, node_controller::{self, Request, Target}, request_journal};
use serde_json::{json, Value};
use std::{sync::Mutex, time::{Duration, Instant}};
use tauri::Manager;
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};

struct Review { target: Value, draft_json: String, public: Value, at: Instant }
static REVIEW: Mutex<Option<Review>> = Mutex::new(None);
fn exact(v:&Value, fields:&[&str])->bool {
    v.as_object().is_some_and(|o|o.len()==fields.len()&&fields.iter().all(|k|o.contains_key(*k)))
}
fn pin(v:&Value)->bool { v.as_str().is_some_and(|s|s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))) }
fn document(v:&Value, limit:usize)->bool {
    v.as_str().is_some_and(|s|!s.is_empty()&&s.len()<=limit&&serde_json::from_str::<Value>(s).is_ok_and(|d|d.is_object()))
}
fn public_draft(v:&Value)->bool {
    if v["spec"].get("retired_validator_id").is_some(){return membership_draft(v)}
    if !exact(v,&["spec","proposal","constitution"]) {return false}
    let s=&v["spec"];let p=&v["proposal"];let c=&v["constitution"];
    exact(s,&["schema_version","profile_id","chain_id","network_id","genesis_hash","frozen_epoch","frozen_epoch_context_root","install_height","activation_height","policy_sha256","policy_bytes"])
        &&exact(p,&["proposal_id","proposal_root","proposer","constitution_version","created_at_height","expires_at_height","actions","state"])
        &&p["actions"].as_array().is_some_and(|a|a.len()==1&&exact(&a[0],&["kind","target","payload_root"]))
        &&exact(c,&["version","constitution_root","rules"])
        &&c["rules"].as_object().is_some_and(|o|o.len()==1&&o.get("aivm-ethereum-activation-v1").is_some_and(|r|
            exact(r,&["action_kind","eligible_authorities","approval_threshold","minimum_delay_blocks","emergency_permitted"])))
        &&s["policy_bytes"].as_array().is_some_and(|a|!a.is_empty()&&a.len()<=16384&&a.iter().all(|b|b.as_u64().is_some_and(|n|n<=255)))
}
fn membership_draft(v:&Value)->bool{
 if !exact(v,&["spec","proposal","constitution"]){return false}
 let s=&v["spec"];let p=&v["proposal"];let c=&v["constitution"];
 exact(s,&["schema_version","chain_id","network_id","genesis_hash","frozen_epoch","frozen_epoch_context_root","install_not_before_finalized_height","effective_epoch","retired_validator_id","automatic_admission_policy"])
 &&s["schema_version"]==1&&["chain_id","frozen_epoch","install_not_before_finalized_height","effective_epoch"].iter().all(|k|s[*k].as_u64().is_some_and(|n|n>0&&n<1<<53))
 &&s["effective_epoch"].as_u64()==s["frozen_epoch"].as_u64().and_then(|e|e.checked_add(1))
 &&["genesis_hash","frozen_epoch_context_root"].iter().all(|k|pin(&s[*k]))
 &&s["network_id"].as_str().is_some_and(|n|!n.is_empty()&&n.len()<=128)
 &&s["retired_validator_id"].as_str().is_some_and(|n|n.starts_with("synv1")&&n.len()<=128)
 &&(s["automatic_admission_policy"].is_null()||{let a=&s["automatic_admission_policy"];exact(a,&["schema_version","minimum_bond_nwei","initial_frozen_voting_weight","maximum_admissions_per_epoch","minimum_shadow_finalized_blocks"])&&a["schema_version"]==1&&a["minimum_bond_nwei"].as_str().is_some_and(|n|n.parse::<u128>().is_ok_and(|v|v>0&&v.to_string()==n))&&["initial_frozen_voting_weight","maximum_admissions_per_epoch","minimum_shadow_finalized_blocks"].iter().all(|k|a[*k].as_u64().is_some_and(|n|n>0&&n<1<<53))})
 &&exact(p,&["proposal_id","proposal_root","proposer","constitution_version","created_at_height","expires_at_height","actions","state"])
 &&p["actions"].as_array().is_some_and(|a|a.len()==1&&exact(&a[0],&["kind","target","payload_root"])&&a[0]["kind"]=="posy-membership-retirement-v1")
 &&exact(c,&["version","constitution_root","rules"])
 &&c["rules"].as_object().is_some_and(|o|o.len()==1&&o.get("posy-membership-retirement-v1").is_some_and(|r|exact(r,&["action_kind","eligible_authorities","approval_threshold","minimum_delay_blocks","emergency_permitted"])))
}
pub(super) fn validate(r:&Request)->Result<bool,String> {
    if r.operation.starts_with("membership_retirement_"){
     if r.operation.starts_with("membership_retirement_fee_")||r.operation=="membership_retirement_submit"{return crate::governed_activation_fee::validate(r)}
     let suffix=r.operation.strip_prefix("membership_retirement_").unwrap();
     if suffix=="prepare_review"{return if exact(&r.parameters,&["retired_validator_id"])&&r.parameters["retired_validator_id"].as_str().is_some_and(|s|s.starts_with("synv1")&&s.len()<=128){Ok(false)}else{Err("Exact existing validator retirement identity required".into())}}
     if !matches!(suffix,"review"|"approval_status"|"approve"|"assemble"){return Err("Unsupported membership governance operation".into())}
     let mut common=r.clone();common.operation=format!("ethereum_activation_{suffix}");return validate(&common)
    }
    if r.operation.starts_with("ethereum_activation_fee_")||r.operation=="ethereum_activation_submit" {return crate::governed_activation_fee::validate(r)}
    let p=&r.parameters;
    let good=match r.operation.as_str() {
        "ethereum_activation_prepare_review" => exact(p,&["policy_json"])&&document(&p["policy_json"],8192),
        "ethereum_activation_review" | "ethereum_activation_approval_status" => exact(p,&["draft_json"])&&document(&p["draft_json"],65536),
        "ethereum_activation_approve" => exact(p,&["draft_json","review_root"])&&document(&p["draft_json"],65536)&&pin(&p["review_root"]),
        "ethereum_activation_assemble" => exact(p,&["draft_json","review_root","votes_json"])&&document(&p["draft_json"],65536)&&pin(&p["review_root"])
            &&p["votes_json"].as_str().is_some_and(|s|s.len()<=128*1024&&serde_json::from_str::<Value>(s).is_ok_and(|v|v.as_array().is_some_and(|a|(1..=64).contains(&a.len())))),
        _=>false,
    };
    if !good {return Err("Invalid bounded native Ethereum activation request".into())}
    Ok(r.operation=="ethereum_activation_approve")
}
fn public_review(v:&Value)->Result<Value,String> {
    let membership=v["schema"]=="synergy-membership-retirement-review-v1";
    let mut fields=vec!["schema","review_root","finalized_height","finalized_block_id","validator_id","key_id","draft","frozen_validators"];
    if membership{fields.extend(["old_validator_count","old_count_quorum","next_validator_count","next_count_quorum","weighted_quorum_required"])}
    if !exact(v,&fields)
        ||(!membership&&v["schema"]!="synergy-ethereum-activation-review-v1")||!pin(&v["review_root"])||!pin(&v["finalized_block_id"])
        ||v["finalized_height"].as_u64().is_none_or(|n|n==0||n>=1<<53)
        ||!v["validator_id"].as_str().is_some_and(|s|!s.is_empty()&&s.len()<=256)
        ||!v["key_id"].as_str().is_some_and(|s|!s.is_empty()&&s.len()<=256)
        ||!public_draft(&v["draft"])
        ||!v["frozen_validators"].as_array().is_some_and(|a|!a.is_empty()&&a.len()<=64&&a.iter().all(|r|exact(r,&["validator_id","voting_weight"])&&r["validator_id"].as_str().is_some_and(|s|!s.is_empty()&&s.len()<=256)&&r["voting_weight"].as_str().is_some_and(|s|s.parse::<u128>().is_ok_and(|n|n>0&&n.to_string()==s)))) {
        return Err("The controller returned unsupported native activation review evidence".into())
    }
    if membership{
     let old=v["old_validator_count"].as_u64().filter(|n|*n>4&&*n<=64).ok_or("Invalid current frozen committee size")?;
     if !membership_draft(&v["draft"])||v["next_validator_count"]!=old-1||v["old_count_quorum"]!=old*2/3+1||v["next_count_quorum"]!=(old-1)*2/3+1||v["weighted_quorum_required"]!=true||v["frozen_validators"].as_array().is_none_or(|a|a.len()!=old as usize){return Err("Native retirement review does not preserve exact old authority and strict dynamic quorum".into())}
    }
    // Core returns only typed public draft fields; enforce a total disclosure
    // bound here too. No pending ciphertext, custody locator or key is admitted.
    if serde_json::to_vec(v).map_err(|_|"Invalid activation evidence")?.len()>128*1024 {return Err("Activation review exceeds bound".into())}
    Ok(v.clone())
}
async fn call(app:&tauri::AppHandle,target:Target,request:Request,control:&std::path::Path)->Result<Value,String> {
    let v=commands::controller(app,target,request,control).await?;
    if v["version"]!=1||v["ok"]!=true {return Err("Native activation request refused; inspect the exact original request before another approval".into())}
    Ok(v["result"].clone())
}
fn approval(v:&Value,review:&Value)->Result<(),String> {
    let vote=&v["vote"];
    if !exact(v,&["schema","review_root","vote"])||v["schema"]!=if review["draft"]["spec"].get("retired_validator_id").is_some(){"synergy-membership-retirement-approval-v1"}else{"synergy-ethereum-activation-approval-v1"}
        ||v["review_root"]!=review["review_root"]
        ||!exact(vote,&["proposal_root","authority_id","key_id","choice","signature"])
        ||vote["proposal_root"]!=review["draft"]["proposal"]["proposal_root"]
        ||vote["authority_id"]!=review["validator_id"]||vote["key_id"]!=review["key_id"]||vote["choice"]!="approve"
        ||!vote["signature"].as_array().is_some_and(|a|a.len()==3309&&a.iter().all(|n|n.as_u64().is_some_and(|n|n<=255))) {
        return Err("Validator approval outcome is uncertain: native response differs from the reviewed proposal or signer".into())
    }
    Ok(())
}

#[tauri::command]
pub async fn portal_nodenetwork_ethereum_activation(window:tauri::WebviewWindow,app:tauri::AppHandle,
    target:Target,operation:String,parameters:Value)->Result<Option<Value>,String> {
    commands::main_only(&window)?; target.validate()?;
    let membership=operation.starts_with("membership_");
    let operation=if membership{operation.strip_prefix("membership_").unwrap().to_string()}else{operation};
    let prefix=if membership{"membership_retirement"}else{"ethereum_activation"};
    if matches!(operation.as_str(),"fee_quote"|"fee_prepare"|"fee_status"|"submit") {
        return crate::governed_activation_fee::handle(window,app,target,operation,parameters,prefix).await
    }
    let control=node_controller::control_directory(&app.path().home_dir().map_err(|_|"Operator home unavailable")?)?;
    let base=app.path().app_local_data_dir().map_err(|_|"Portal state unavailable")?;
    if operation=="approval_status" {
        let r=Request{version:1,operation:format!("{prefix}_approval_status"),parameters};validate(&r)?;
        let draft:Value=serde_json::from_str(r.parameters["draft_json"].as_str().unwrap()).map_err(|_|"Invalid public draft")?;
        if !public_draft(&draft)||membership!=draft["spec"].get("retired_validator_id").is_some(){return Err("Unsupported public amendment draft".into())}
        let value=call(&app,target.clone(),r,&control).await?;
        if !pin(&value["review_root"])||!["authority_id","key_id"].iter().all(|k|value["vote"][*k].as_str().is_some_and(|s|!s.is_empty()&&s.len()<=256)){return Err("Unsupported original approval lookup".into())}
        approval(&value,&json!({"review_root":value["review_root"],"draft":draft,"validator_id":value["vote"]["authority_id"],"key_id":value["vote"]["key_id"]}))?;
        let original=Request{version:1,operation:format!("{prefix}_approve"),parameters:json!({"draft_json":serde_json::to_string(&draft).map_err(|_|"Invalid original draft")?,"review_root":value["review_root"]})};validate(&original)?;
        request_journal::reconcile_verified(&base,&target.journal_identity(),&original.operation,&original.approval_id())?;
        return Ok(Some(value))
    }
    if operation=="review"||operation=="prepare_review" {
        let r=Request{version:1,operation:format!("{prefix}_{operation}"),parameters}; validate(&r)?;
        let input=r.parameters.clone();
        let public=public_review(&call(&app,target.clone(),r,&control).await?)?;
        if operation=="review" {
            if serde_json::from_str::<Value>(input["draft_json"].as_str().unwrap()).map_err(|_|"Invalid draft")?!=public["draft"] {
                return Err("Native review differs from the selected exact draft".into())
            }
        } else if membership {
            if public["draft"]["spec"]["retired_validator_id"]!=input["retired_validator_id"]{return Err("Native retirement draft changed the selected validator identity".into())}
        } else {
            let bytes:Vec<u8>=serde_json::from_value(public["draft"]["spec"]["policy_bytes"].clone()).map_err(|_|"Invalid native policy bytes")?;
            if serde_json::from_slice::<Value>(&bytes).map_err(|_|"Invalid native policy")?!=serde_json::from_str::<Value>(input["policy_json"].as_str().unwrap()).map_err(|_|"Invalid selected policy")? {
                return Err("Native draft changed the explicitly selected policy".into())
            }
        }
        if membership!=public["draft"]["spec"].get("retired_validator_id").is_some(){return Err("Native governance review belongs to another governed operation".into())}
        let draft_json=serde_json::to_string(&public["draft"]).map_err(|_|"Cannot retain exact public draft")?;
        *REVIEW.lock().map_err(|_|"Activation review lock unavailable")?=Some(Review{target:target.journal_identity(),draft_json,public:public.clone(),at:Instant::now()});
        return Ok(Some(public))
    }
    if !matches!(operation.as_str(),"approve"|"assemble")||!exact(&parameters,if operation=="assemble" {&["review_root","votes_json"]}else{&["review_root"]})||!pin(&parameters["review_root"]) {
        return Err("Review the exact native activation draft before approval".into())
    }
    let (draft_json,public)={
        let guard=REVIEW.lock().map_err(|_|"Activation review lock unavailable")?;
        let reviewed=guard.as_ref().filter(|r|r.target==target.journal_identity()&&r.public["review_root"]==parameters["review_root"]&&r.at.elapsed()<Duration::from_secs(120))
            .ok_or("Native activation review expired or target changed; read it again")?;
        (reviewed.draft_json.clone(),reviewed.public.clone())
    };
    if membership!=public["draft"]["spec"].get("retired_validator_id").is_some(){return Err("Retained review belongs to another governed operation".into())}
    if operation=="assemble" {
        let r=Request{version:1,operation:format!("{prefix}_assemble"),parameters:json!({"draft_json":draft_json,"review_root":public["review_root"],"votes_json":parameters["votes_json"]})};validate(&r)?;
        return call(&app,target,r,&control).await.map(Some)
    }
    let spec=&public["draft"]["spec"];
    if membership!=spec.get("retired_validator_id").is_some(){return Err("Retained review belongs to another governed operation".into())}
    let message=if membership{format!("Retire exactly one existing validator registry membership\nTarget: {}\nNetwork / chain: {} / {}\nOriginal Genesis: {}\nFrozen epoch / root: {} / {}\nRetired validator identity: {}\nCurrent committee / quorum: {} / {}\nNext committee / quorum: {} / {}\nEffective certified epoch: {}\nAutomatic admission policy: {}\nReview: {}\n\nSign only this reviewed proposal with the existing sealed validator ML-DSA-65 key. Require the OLD frozen count AND weight quorum and a separately signed native account transaction. No host removal, new validator identity, Genesis edit or denominator override is authorized.",target.label(),spec["network_id"],spec["chain_id"],spec["genesis_hash"],spec["frozen_epoch"],spec["frozen_epoch_context_root"],spec["retired_validator_id"],public["old_validator_count"],public["old_count_quorum"],public["next_validator_count"],public["next_count_quorum"],spec["effective_epoch"],spec["automatic_admission_policy"],public["review_root"])}else{format!("Approve the exact Canary AIVM compatibility amendment\nTarget: {}\nNetwork / chain: {} / {}\nOriginal Genesis: {}\nFrozen epoch / root: {} / {}\nValidator: {}\nPolicy SHA-256: {}\nInclusion window: {}–{}\nEffective height: {}\nReview: {}\n\nSign this exact proposal with the validator's existing sealed ML-DSA-65 key. This approval supplies no account spending authority. A separate ML-DSA-87 fee-account signature and genuine frozen count/weight quorum are required before encrypted native submission.",
        target.label(),spec["network_id"],spec["chain_id"],spec["genesis_hash"],spec["frozen_epoch"],spec["frozen_epoch_context_root"],public["validator_id"],spec["policy_sha256"],spec["install_height"],public["draft"]["proposal"]["expires_at_height"],spec["activation_height"],public["review_root"])};
    let accepted=tauri::async_runtime::spawn_blocking(move||window.dialog().message(message).parent(&window)
        .title("Review validator governance approval").buttons(MessageDialogButtons::OkCancelCustom("Approve this exact amendment".into(),"Cancel".into())).blocking_show())
        .await.map_err(|_|"Activation approval interrupted")?;
    if !accepted {return Ok(None)}
    {
        let guard=REVIEW.lock().map_err(|_|"Activation review lock unavailable")?;
        if !guard.as_ref().is_some_and(|r|r.target==target.journal_identity()&&r.public["review_root"]==public["review_root"]&&r.at.elapsed()<Duration::from_secs(120)) {
            return Err("Native activation review expired or changed during confirmation; no approval dispatched".into())
        }
    }
    let r=Request{version:1,operation:format!("{prefix}_approve"),parameters:json!({"draft_json":draft_json,"review_root":public["review_root"]})}; validate(&r)?;
    let transaction=crate::authorization_lifecycle::continuation_lock(&base,&target)?;
    request_journal::require_resumable_scope(&base,&target.journal_identity())?;
    crate::authorization_lifecycle::grant_locked(&base,&target,&r,&control,None,&transaction).await?;
    let dispatch=request_journal::Dispatch::begin(&base,&target.journal_identity(),&r.operation,&r.canonical())?;
    // A lost response remains uncertain. Only Core's durable same-proposal
    // approval record may reconcile it; never automatically re-dispatch.
    let reply=commands::controller(&app,target,r,&control).await.and_then(|reply|{
        if reply["ok"]==true {approval(&reply["result"],&public)?;}
        Ok(reply)
    });
    dispatch.finish(&reply)?;
    *REVIEW.lock().map_err(|_|"Activation review lock unavailable")?=None;
    let reply=reply?;
    if reply["ok"]!=true {return Err("Validator approval refused or uncertain; inspect its original native record".into())}
    Ok(Some(reply["result"].clone()))
}

#[cfg(test)] mod tests {
    use super::*;
    #[test] fn requests_refuse_arbitrary_signing_and_extra_input() {
        let request=|p|Request{version:1,operation:"ethereum_activation_approve".into(),parameters:p};
        assert!(validate(&request(json!({"draft_json":"{}","review_root":"a".repeat(64)}))).unwrap());
        for p in [json!({"transcript":"raw","review_root":"a".repeat(64)}),json!({"draft_json":"{}","review_root":"a".repeat(64),"secret":"x"}),json!({"draft_json":"[]","review_root":"a".repeat(64)})] {assert!(validate(&request(p)).is_err())}
    }
    #[test]fn membership_review_keeps_old_authority_weight_and_dynamic_quorum(){
     let identities=(0..5).map(|n|format!("validator-{n}")).collect::<Vec<_>>();
     let draft=json!({"spec":{"schema_version":1,"chain_id":99999,"network_id":"canary","genesis_hash":"a".repeat(64),"frozen_epoch":152,"frozen_epoch_context_root":"b".repeat(64),"install_not_before_finalized_height":151222,"effective_epoch":153,"retired_validator_id":"synv1inactiveexistingidentity","automatic_admission_policy":{"schema_version":1,"minimum_bond_nwei":"50000000000000","initial_frozen_voting_weight":100,"maximum_admissions_per_epoch":4,"minimum_shadow_finalized_blocks":3}},"proposal":{"proposal_id":"original","proposal_root":"c".repeat(64),"proposer":"validator-0","constitution_version":1,"created_at_height":151220,"expires_at_height":151732,"actions":[{"kind":"posy-membership-retirement-v1","target":"registry","payload_root":"d".repeat(64)}],"state":"authorized"},"constitution":{"version":1,"constitution_root":"e".repeat(64),"rules":{"posy-membership-retirement-v1":{"action_kind":"posy-membership-retirement-v1","eligible_authorities":identities,"approval_threshold":4,"minimum_delay_blocks":1,"emergency_permitted":false}}}});
     let review=json!({"schema":"synergy-membership-retirement-review-v1","review_root":"f".repeat(64),"finalized_height":151220,"finalized_block_id":"1".repeat(64),"validator_id":"validator-0","key_id":"existing-key","draft":draft,"frozen_validators":(0..5).map(|n|json!({"validator_id":format!("validator-{n}"),"voting_weight":"100"})).collect::<Vec<_>>(),"old_validator_count":5,"old_count_quorum":4,"next_validator_count":4,"next_count_quorum":3,"weighted_quorum_required":true});
     assert!(public_review(&review).is_ok());
     for(k,v)in[("weighted_quorum_required",json!(false)),("old_count_quorum",json!(3)),("next_count_quorum",json!(2)),("next_validator_count",json!(3))]{let mut bad=review.clone();bad[k]=v;assert!(public_review(&bad).is_err())}
     let approval=json!({"schema":"synergy-membership-retirement-approval-v1","review_root":"f".repeat(64),"vote":{"proposal_root":"c".repeat(64),"authority_id":"validator-0","key_id":"existing-key","choice":"approve","signature":vec![0u8;3309]}});
     assert!(super::approval(&approval,&review).is_ok());let mut wrong=approval;wrong["schema"]=json!("synergy-ethereum-activation-approval-v1");assert!(super::approval(&wrong,&review).is_err());
    }
}
