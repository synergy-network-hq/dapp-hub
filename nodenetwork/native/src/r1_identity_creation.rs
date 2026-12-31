//! Public native NodeNetwork preview of APQE-owned pre-birth semantics.
//! Parsing and correlation never admit a key, network or validator.
use crate::node_controller::Request;
use serde_json::Value;
const FIELDS: &[&str] = &[
    "release_id",
    "manifest_sha256",
    "slot_ref",
    "role",
    "algorithm",
    "key_generation",
    "operation_nonce_hex",
    "creation_scope_frame_hex",
    "creation_scope_commitment_hex",
    "provider_report_sha256",
    "profile_catalog_commitment_hex",
];
fn exact(v: &Value, fields: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.len() == fields.len() && fields.iter().all(|k| m.contains_key(*k)))
}
fn ascii(v: &Value, max: usize) -> bool {
    v.as_str()
        .is_some_and(|s| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic()))
}
fn hex(v: &Value, n: usize) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == n * 2
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && s.bytes().any(|b| b != b'0')
    })
}
fn positive_u64(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        !s.is_empty()
            && !s.starts_with('0')
            && s.bytes().all(|b| b.is_ascii_digit())
            && s.parse::<u64>().is_ok()
    })
}
pub(crate) fn validate(request: &Request) -> Result<bool, String> {
    if request.version != 1
        || !matches!(request.operation.as_str(),"r1_identity_preview"|"r1_identity_generate")
        || !exact(&request.parameters, FIELDS)
    {
        return Err("Exact public R1 creation preview required.".into());
    }
    let p = &request.parameters;
    if !["release_id", "slot_ref", "role"]
        .iter()
        .all(|k| ascii(&p[*k], 120))
        || !matches!(
            p["algorithm"].as_str(),
            Some("ML-DSA-87" | "ML-DSA-65" | "ML-KEM-1024")
        )
        || !positive_u64(&p["key_generation"])
        || ![
            ("manifest_sha256", 32),
            ("operation_nonce_hex", 32),
            ("creation_scope_commitment_hex", 64),
            ("provider_report_sha256", 32),
            ("profile_catalog_commitment_hex", 64),
        ]
        .iter()
        .all(|(k, n)| hex(&p[*k], *n))
        || !p["creation_scope_frame_hex"].as_str().is_some_and(|s| {
            s.len() >= 2
                && s.len() <= 8192
                && s.len() % 2 == 0
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        return Err("Bounded exact public R1 creation parameters required.".into());
    }
    if request.operation=="r1_identity_generate"&&!node_role(&p["role"],&p["algorithm"]){return Err("R1 creation permits only user-validator key roles".into())}
    Ok(request.operation=="r1_identity_generate")
}
pub(crate) fn reply(request: &Request, reply: &Value) -> Result<Value, &'static str> {
    const REFUSED: &str = "Native R1 node-creation preview is unavailable or differs.";
    validate(request).map_err(|_| REFUSED)?;
    if !exact(reply, &["version", "ok", "result"]) || reply["version"] != 1 || reply["ok"] != true {
        return Err(REFUSED);
    }
    let r = &reply["result"];
    let i = &r["inspection"];
    let s = &i["scope"];
    let p = &request.parameters;
    let mut creation = request.clone();
    creation.operation = "r1_identity_generate".into();
    if !exact(
        r,
        &[
            "schema",
            "inspection",
            "runtime_authority_granted",
            "creation_request_sha256",
        ],
    ) || r["schema"] != "synergy-r1-managed-creation-preview-v1"
        || r["runtime_authority_granted"] != false
        || r["creation_request_sha256"] != creation.approval_id()
        || !exact(
            i,
            &[
                "release_id",
                "slot_ref",
                "operation_nonce_hex",
                "manifest_sha256",
                "provider_report_sha256",
                "profile_catalog_commitment_hex",
                "creation_scope_commitment_hex",
                "scope",
                "authority_granted",
            ],
        )
        || i["authority_granted"] != false
        || ![
            "release_id",
            "slot_ref",
            "operation_nonce_hex",
            "manifest_sha256",
            "provider_report_sha256",
            "profile_catalog_commitment_hex",
            "creation_scope_commitment_hex",
        ]
        .iter()
        .all(|k| i[*k] == p[*k])
        || !exact(
            s,
            &[
                "scope_kind",
                "network",
                "genesis",
                "activated_profile_set_commitment_hex",
                "target_namespace",
                "custody_profile",
                "custody_object_ref",
                "purpose",
                "owner_raw48_hex",
                "current_policy_epoch",
                "complete_policy_commitment_hex",
                "role",
                "algorithm",
                "key_generation",
                "trust_domain",
                "authority_granted",
            ],
        )
        || !user_scope(s)
        || s["authority_granted"] != false
        || (s["scope_kind"]!="formation"&&s["activated_profile_set_commitment_hex"] != p["profile_catalog_commitment_hex"])
        || !["role", "algorithm", "key_generation"]
            .iter()
            .all(|k| s[*k] == p[*k])
        || ![
            "owner_raw48_hex",
            "current_policy_epoch",
            "complete_policy_commitment_hex",
        ]
        .iter()
        .all(|k| s[*k].is_null())
        || !(s["target_namespace"]=="synv1"||s["scope_kind"]=="formation"&&s["target_namespace"].is_null())
        || !ascii(&s["custody_object_ref"], 120)
        || !ascii(&s["trust_domain"], 120)
    {
        return Err(REFUSED);
    }
    let n = &s["network"];
    let g = &s["genesis"];
    let profile = &g["profile"];
    if !exact(n, &["chain_id", "network_incarnation_commitment"])
        || !positive_u64(&n["chain_id"])
        || !hex(&n["network_incarnation_commitment"], 64)
        || (s["scope_kind"]=="runtime_identity_creation"&&(
            !exact(g, &["profile", "algorithm", "digest_hex"])
            ||g["algorithm"]!="SHA3-384"||!hex(&g["digest_hex"],48)
            ||!exact(profile,&["name","revision"])
            ||profile["name"]!="SYNERGY-GENESIS-R1"
            ||if n["chain_id"]=="9969"{profile["revision"]!=3&&profile["revision"]!=4&&profile["revision"]!=5}else{profile["revision"]!=1}))
        || (s["scope_kind"]!="runtime_identity_creation"&&!g.is_null())
    {
        return Err(REFUSED);
    }
    Ok(reply.clone())
}

fn node_role(role:&Value,algorithm:&Value)->bool{
 (matches!(role.as_str(),Some("node_birth_root"|"formation_authentication"))&&algorithm=="ML-DSA-87")
 ||(matches!(role.as_str(),Some("consensus"|"transport/public"|"transport/private"|"transport/service"))&&algorithm=="ML-DSA-65")
}
fn user_scope(scope:&Value)->bool{
 if !node_role(&scope["role"],&scope["algorithm"])||(scope["scope_kind"]!="formation"&&!scope["custody_profile"].is_null()){return false}
 match scope["scope_kind"].as_str(){
 Some("runtime_identity_creation")=>scope["purpose"]=="NODE_ENROLLMENT"&&scope["role"]!="formation_authentication",
 Some("initial_identity_creation")=>scope["purpose"]=="GENESIS_NODE"&&scope["role"]!="formation_authentication",
 Some("formation")=>scope["purpose"].is_null()&&scope["role"]=="formation_authentication"
  &&scope["activated_profile_set_commitment_hex"].is_null()
  &&exact(&scope["custody_profile"],&["name","revision"])
  &&scope["custody_profile"]["name"]=="APQE-FORMATION-REGISTRATION"
  &&scope["custody_profile"]["revision"]==1,
 _=>false,
 }
}
pub(crate) fn validate_status(request:&Request)->Result<bool,String>{
 if request.version==1&&request.operation=="r1_identity_status"
  &&exact(&request.parameters,&["slot_ref","original_request_sha256"])
  &&ascii(&request.parameters["slot_ref"],120)&&hex(&request.parameters["original_request_sha256"],32){Ok(false)}
 else{Err("Exact original public R1 custody observation required".into())}
}
fn public_key(key:&Value,generation:&Value)->bool{
 if !exact(key,&["role","algorithm","key_generation","full_public_key_hex"])||key["key_generation"]!=*generation||!positive_u64(generation)||!node_role(&key["role"],&key["algorithm"]){return false}
 let bytes=if key["algorithm"]=="ML-DSA-87"{2592}else{1952};
 hex(&key["full_public_key_hex"],bytes)
}
pub(crate) fn sealed_reply(request:&Request,value:&Value)->Result<Value,&'static str>{
 const ERROR:&str="R1 sealed custody result differs; observe the original request without regenerating";
 validate(request).map_err(|_|ERROR)?;
 if request.operation!="r1_identity_generate"||!exact(value,&["version","ok","result"])||value["version"]!=1||value["ok"]!=true{return Err(ERROR)}
 let r=&value["result"];let p=&request.parameters;
 if !exact(r,&["schema","stage","request_sha256","slot_ref","key_generation","journal_generation","public_key_record","envelope_commitment_hex","runtime_authority_granted"])
  ||r["schema"]!="synergy-r1-managed-sealed-key-v1"||r["stage"]!="sealed_pending"
  ||r["request_sha256"]!=request.approval_id()||r["slot_ref"]!=p["slot_ref"]
  ||r["key_generation"]!=p["key_generation"]||!positive_u64(&r["journal_generation"])||r["runtime_authority_granted"]!=false
  ||!hex(&r["envelope_commitment_hex"],64)||!public_key(&r["public_key_record"],&p["key_generation"])
  ||r["public_key_record"]["role"]!=p["role"]||r["public_key_record"]["algorithm"]!=p["algorithm"]{return Err(ERROR)}
 Ok(value.clone())
}
pub(crate) fn status_reply(request:&Request,value:&Value)->Result<Value,&'static str>{
 const ERROR:&str="R1 public custody observation differs";
 validate_status(request).map_err(|_|ERROR)?;
 if !exact(value,&["version","ok","result"])||value["version"]!=1||value["ok"]!=true{return Err(ERROR)}
 let r=&value["result"];let fields=if r["stage"]=="sealed_pending"{
 vec!["schema","stage","slot_ref","original_request_sha256","runtime_authority_granted","key_generation","journal_generation","public_key_record","envelope_commitment_hex"]}
 else{vec!["schema","stage","slot_ref","original_request_sha256","runtime_authority_granted"]};
 if !exact(r,&fields)||r["schema"]!="synergy-r1-managed-key-status-v1"||r["slot_ref"]!=request.parameters["slot_ref"]
  ||r["original_request_sha256"]!=request.parameters["original_request_sha256"]||r["runtime_authority_granted"]!=false
  ||!matches!(r["stage"].as_str(),Some("absent"|"generating_requires_reconciliation"|"sealed_pending"))
  ||(r["stage"]=="sealed_pending"&&(!positive_u64(&r["journal_generation"])||!public_key(&r["public_key_record"],&r["key_generation"])||!hex(&r["envelope_commitment_hex"],64))){return Err(ERROR)}
 Ok(value.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn request() -> Request {
        Request {
            version: 1,
            operation: "r1_identity_preview".into(),
            parameters: json!({
   "release_id":"PUBLIC-TEST","manifest_sha256":"01".repeat(32),"slot_ref":"PUBLIC-NODE-SLOT",
   "role":"node_birth_root","algorithm":"ML-DSA-87","key_generation":"18446744073709551615",
   "operation_nonce_hex":"02".repeat(32),"creation_scope_frame_hex":"80",
   "creation_scope_commitment_hex":"03".repeat(64),"provider_report_sha256":"04".repeat(32),
   "profile_catalog_commitment_hex":"05".repeat(64)}),
        }
    }
    // Transport-only isolated fixtures; no APQE provider, receipt or creation call.
    fn response(q: &Request) -> Value {
        let p = &q.parameters;
        let mut creation = q.clone();
        creation.operation = "r1_identity_generate".into();
        json!({"version":1,"ok":true,"result":{
   "schema":"synergy-r1-managed-creation-preview-v1","runtime_authority_granted":false,
   "creation_request_sha256":creation.approval_id(),
   "inspection":{"release_id":p["release_id"],"slot_ref":p["slot_ref"],
    "operation_nonce_hex":p["operation_nonce_hex"],"manifest_sha256":p["manifest_sha256"],
    "provider_report_sha256":p["provider_report_sha256"],
    "profile_catalog_commitment_hex":p["profile_catalog_commitment_hex"],
    "creation_scope_commitment_hex":p["creation_scope_commitment_hex"],"authority_granted":false,
    "scope":{"scope_kind":"runtime_identity_creation","network":{"chain_id":"18446744073709551615",
      "network_incarnation_commitment":"06".repeat(64)},
     "genesis":{"profile":{"name":"SYNERGY-GENESIS-R1","revision":1},
      "algorithm":"SHA3-384","digest_hex":"07".repeat(48)},
     "activated_profile_set_commitment_hex":p["profile_catalog_commitment_hex"],
     "target_namespace":"synv1","custody_profile":null,"custody_object_ref":"PUBLIC-NODE-OPERATION",
     "purpose":"NODE_ENROLLMENT","owner_raw48_hex":null,"current_policy_epoch":null,
     "complete_policy_commitment_hex":null,"role":p["role"],"algorithm":p["algorithm"],
     "key_generation":p["key_generation"],"trust_domain":"PUBLIC-SYNTHETIC-ONLY","authority_granted":false}}}})
    }
    #[test]
    fn exact_preview_preserves_full_width_and_generation_requires_native_grant() {
        let q = request();
        assert_eq!(q.validate().unwrap(), false);
        let r = response(&q);
        assert_eq!(reply(&q, &r).unwrap(), r);
        assert_eq!(
            r["result"]["inspection"]["scope"]["genesis"]["digest_hex"]
                .as_str()
                .unwrap()
                .len(),
            96
        );
        let mut generation = q.clone();
        generation.operation = "r1_identity_generate".into();
        assert_eq!(generation.validate().unwrap(),true);
        let mut secret = q.clone();
        secret.parameters["private_key"] = json!("FORBIDDEN");
        assert!(secret.validate().is_err());
        let mut numeric = q.clone();
        numeric.parameters["key_generation"] = json!(1);
        assert!(numeric.validate().is_err());
    }
    #[test]
    fn internal_scopes_and_uncorrelated_or_secret_responses_reject() {
        let q = request();
        let good = response(&q);
        for (path, value) in [
            (
                "/result/inspection/scope/scope_kind",
                json!("bootstrap_root"),
            ),
            ("/result/inspection/scope/scope_kind", json!("formation")),
            (
                "/result/inspection/scope/purpose",
                json!("ACCOUNT_ENROLLMENT"),
            ),
            ("/result/inspection/scope/authority_granted", json!(true)),
            ("/result/inspection/slot_ref", json!("OTHER-PUBLIC-SLOT")),
            ("/result/creation_request_sha256", json!(q.approval_id())),
            (
                "/result/inspection/scope/genesis/digest_hex",
                json!("07".repeat(32)),
            ),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(reply(&q, &bad).is_err(), "{path}");
        }
        let mut bad = good.clone();
        bad["result"]["inspection"]["scope"]["private_key"] = json!("FORBIDDEN");
        assert!(reply(&q, &bad).is_err());
    }
    #[test]fn initial_and_formation_previews_have_no_future_genesis_or_owner(){
        let q=request();let mut initial=response(&q);
        let s=&mut initial["result"]["inspection"]["scope"];
        s["scope_kind"]=json!("initial_identity_creation");s["purpose"]=json!("GENESIS_NODE");s["genesis"]=Value::Null;
        assert!(reply(&q,&initial).is_ok());
        initial["result"]["inspection"]["scope"]["owner_raw48_hex"]=json!("08".repeat(48));
        assert!(reply(&q,&initial).is_err());
        let mut q=request();q.parameters["role"]=json!("formation_authentication");
        let mut formation=response(&q);let s=&mut formation["result"]["inspection"]["scope"];
        s["scope_kind"]=json!("formation");s["purpose"]=Value::Null;s["genesis"]=Value::Null;
        s["target_namespace"]=Value::Null;s["activated_profile_set_commitment_hex"]=Value::Null;
        s["custody_profile"]=json!({"name":"APQE-FORMATION-REGISTRATION","revision":1});
        assert!(reply(&q,&formation).is_ok());
        formation["result"]["inspection"]["scope"]["custody_profile"]["name"]=json!("APQE-BOOTSTRAP-ROOT");
        assert!(reply(&q,&formation).is_err());
    }
    #[test]fn sealed_generation_and_original_status_expose_only_correlated_public_fields(){
        let mut q=request();q.operation="r1_identity_generate".into();assert!(q.validate().unwrap());
        let p=&q.parameters;
        let r=json!({"version":1,"ok":true,"result":{"schema":"synergy-r1-managed-sealed-key-v1","stage":"sealed_pending",
        "request_sha256":q.approval_id(),"slot_ref":p["slot_ref"],"key_generation":p["key_generation"],"journal_generation":"7",
        "public_key_record":{"role":p["role"],"algorithm":p["algorithm"],"key_generation":p["key_generation"],"full_public_key_hex":"08".repeat(2592)},
        "envelope_commitment_hex":"09".repeat(64),"runtime_authority_granted":false}});
        assert!(sealed_reply(&q,&r).is_ok());
        for (name,value) in [("request_sha256",json!("0a".repeat(32))),("runtime_authority_granted",json!(true)),("private_key",json!("FORBIDDEN"))]{
            let mut bad=r.clone();bad["result"][name]=value;assert!(sealed_reply(&q,&bad).is_err());
        }
        let status=Request{version:1,operation:"r1_identity_status".into(),parameters:json!({"slot_ref":p["slot_ref"],"original_request_sha256":q.approval_id()})};
        assert!(!validate_status(&status).unwrap());
        let mut observed=r.clone();observed["result"]["schema"]=json!("synergy-r1-managed-key-status-v1");
        let object=observed["result"].as_object_mut().unwrap();object.remove("request_sha256");object.insert("original_request_sha256".into(),json!(q.approval_id()));
        assert!(status_reply(&status,&observed).is_ok());
        observed["result"]["private_key"]=json!("FORBIDDEN");assert!(status_reply(&status,&observed).is_err());
        let mut forbidden=q;forbidden.parameters["role"]=json!("bootstrap_root");assert!(forbidden.validate().is_err());
    }

    #[test]
    fn selected_genesis_revision_is_correlated_with_exact_chain() {
        let q=request();
        for (chain,revision,accepted) in [("9969",3,true),("9969",4,true),("9969",5,true),("9969",6,false),("9969",2,false),("9969",1,false),("469",1,true),("469",2,false),("1266",1,true),("1266",2,false),("09969",2,false)] {
            let mut r=response(&q);
            let scope=&mut r["result"]["inspection"]["scope"];
            scope["network"]["chain_id"]=json!(chain);
            scope["genesis"]["profile"]["revision"]=json!(revision);
            assert_eq!(reply(&q,&r).is_ok(),accepted,"{chain}/{revision}");
        }
        let mut r=response(&q);
        r["result"]["inspection"]["scope"]["network"]["chain_id"]=json!(9969);
        assert!(reply(&q,&r).is_err());
    }
    #[test]
    fn journal_counter_is_independent_canonical_positive_u64() {
        let mut q=request();q.operation="r1_identity_generate".into();
        let p=&q.parameters;
        let good=json!({"version":1,"ok":true,"result":{
            "schema":"synergy-r1-managed-sealed-key-v1","stage":"sealed_pending",
            "request_sha256":q.approval_id(),"slot_ref":p["slot_ref"],
            "key_generation":p["key_generation"],"journal_generation":"7",
            "public_key_record":{"role":p["role"],"algorithm":p["algorithm"],
             "key_generation":p["key_generation"],"full_public_key_hex":"08".repeat(2592)},
            "envelope_commitment_hex":"09".repeat(64),"runtime_authority_granted":false}});
        let status=Request{version:1,operation:"r1_identity_status".into(),parameters:json!({"slot_ref":p["slot_ref"],"original_request_sha256":q.approval_id()})};
        for counter in [json!("1"),json!("7"),json!("18446744073709551615")] {
            let mut r=good.clone();r["result"]["journal_generation"]=counter;
            assert!(sealed_reply(&q,&r).is_ok());
            r["result"]["schema"]=json!("synergy-r1-managed-key-status-v1");
            let m=r["result"].as_object_mut().unwrap();m.remove("request_sha256");m.insert("original_request_sha256".into(),json!(q.approval_id()));
            assert!(status_reply(&status,&r).is_ok());
        }
        for counter in [Value::Null,json!(7),json!("0"),json!("07"),json!("18446744073709551616"),json!("7\n")] {
            let mut r=good.clone();r["result"]["journal_generation"]=counter;
            assert!(sealed_reply(&q,&r).is_err());
            r["result"]["schema"]=json!("synergy-r1-managed-key-status-v1");
            let m=r["result"].as_object_mut().unwrap();m.remove("request_sha256");m.insert("original_request_sha256".into(),json!(q.approval_id()));
            assert!(status_reply(&status,&r).is_err());
        }
        let mut missing=good;missing["result"].as_object_mut().unwrap().remove("journal_generation");
        assert!(sealed_reply(&q,&missing).is_err());
        for stage in ["absent","generating_requires_reconciliation"] {
            let mut r=json!({"version":1,"ok":true,"result":{"schema":"synergy-r1-managed-key-status-v1","stage":stage,"slot_ref":p["slot_ref"],"original_request_sha256":q.approval_id(),"runtime_authority_granted":false}});
            assert!(status_reply(&status,&r).is_ok());
            r["result"]["journal_generation"]=json!("7");assert!(status_reply(&status,&r).is_err());
        }
    }

}
