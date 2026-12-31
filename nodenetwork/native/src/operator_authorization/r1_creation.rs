//! Independently pinned release acceptance for user-validator R1 creation.
use super::*;
use serde::Deserialize;
const PROFILE:&str="nodenetwork-r1-user-validator-creation-authorization-v1";
const ACCEPTANCE:&str="r1/release-acceptance.json";
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique{
 fn deserialize<D:serde::Deserializer<'de>>(d:D)->Result<Self,D::Error>{
  struct V;
  impl<'de> serde::de::Visitor<'de> for V{
   type Value=Unique;
   fn expecting(&self,f:&mut std::fmt::Formatter)->std::fmt::Result{f.write_str("JSON without duplicate fields")}
   fn visit_map<M:serde::de::MapAccess<'de>>(self,mut m:M)->Result<Unique,M::Error>{
    let mut out=serde_json::Map::new();
    while let Some((k,v))=m.next_entry::<String,Unique>()?{
     if out.insert(k,v.0).is_some(){return Err(serde::de::Error::custom("Duplicate authorization field"))}
    }Ok(Unique(Value::Object(out)))
   }
   fn visit_seq<M:serde::de::SeqAccess<'de>>(self,mut m:M)->Result<Unique,M::Error>{
    let mut out=Vec::new();while let Some(v)=m.next_element::<Unique>()?{out.push(v.0)}
    Ok(Unique(Value::Array(out)))
   }
   fn visit_str<E:serde::de::Error>(self,s:&str)->Result<Unique,E>{Ok(Unique(json!(s)))}
   fn visit_string<E:serde::de::Error>(self,s:String)->Result<Unique,E>{Ok(Unique(json!(s)))}
   fn visit_bool<E:serde::de::Error>(self,b:bool)->Result<Unique,E>{Ok(Unique(json!(b)))}
   fn visit_u64<E:serde::de::Error>(self,n:u64)->Result<Unique,E>{Ok(Unique(json!(n)))}
   fn visit_i64<E:serde::de::Error>(self,n:i64)->Result<Unique,E>{Ok(Unique(json!(n)))}
   fn visit_unit<E:serde::de::Error>(self)->Result<Unique,E>{Ok(Unique(Value::Null))}
  }
  d.deserialize_any(V)
 }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acceptance {
 schema:String,release_id:String,manifest_sha256:String,target:String,chain_id:String,
 nic_hex:String,profile_catalog_commitment_hex:String,bootstrap_input_sha256:String,
 catalog_sha256:String,allowed_scopes:Vec<String>,qualification_evidence_sha256:Vec<String>,
}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn unique(values:&[String],max:usize,predicate:impl Fn(&str)->bool)->bool{
 let mut seen=std::collections::BTreeSet::new();
 !values.is_empty()&&values.len()<=max&&values.iter().all(|s|predicate(s)&&seen.insert(s))
}
fn checked_record(raw:&[u8],doc:&Value)->Result<Acceptance,String>{
 let a:Acceptance=serde_json::from_slice(raw).map_err(|_|"Unsupported closed R1 release acceptance record")?;
 let scope=doc["r1_creation"]["scope"].as_str().ok_or("Missing R1 creation scope")?;
 if a.schema!="nodenetwork-r1-creation-release-acceptance-v1"||a.target!="linux-x86_64"
  ||a.release_id!=doc["release_id"]||a.manifest_sha256!=doc["manifest_sha256"]
  ||a.chain_id!="9969"||doc["chain_id"]!=9969||!hex(&a.nic_hex,128)
  ||!hex(&a.profile_catalog_commitment_hex,128)||!pin(&a.manifest_sha256)
  ||!pin(&a.bootstrap_input_sha256)||!pin(&a.catalog_sha256)
  ||doc["artifacts"]["r1/birth.json"]!=a.bootstrap_input_sha256
  ||doc["artifacts"]["r1/profile-catalog.cbor"]!=a.catalog_sha256
  ||!unique(&a.allowed_scopes,3,|s|matches!(s,"initial"|"formation"|"runtime"))
  ||!a.allowed_scopes.iter().any(|s|s==scope)
  ||!unique(&a.qualification_evidence_sha256,32,pin){
  return Err("R1 release acceptance differs from the exact package, network, inputs or scope".into())
 }
 Ok(a)
}
fn artifact_limit(name:&str)->Option<usize>{match name{
 "r1/birth.json"=>Some(1024*1024),"r1/profile-catalog.cbor"=>Some(4*1024*1024),
 "r1/nic-approvals.json"|"r1/genesis-approvals.json"=>Some(1024*1024),
 "r1/genesis-core.cbor"=>Some(4*1024*1024),ACCEPTANCE=>Some(16384),_=>None}}
fn selection(doc:&Value,target:&Target,a:&Acceptance)->Result<(),String>{
 let selected=&doc["r1_creation"];let scope=selected["scope"].as_str().ok_or("Missing R1 scope")?;
 if selected.as_object().is_none_or(|m|m.len()!=2||!m.contains_key("context")){
  return Err("R1 selection must contain only scope and context".into())
 }
 let c=&selected["context"];
 let fields:&[&str]=if scope=="runtime"{
  &["chain_id","genesis_selection","target_namespace","purpose","allowed_roles"]
 }else{&["chain_id","nic_selection","profile_catalog_commitment_hex","purpose","target_namespace","allowed_roles","selected_slots","custody_object_refs"]};
 if c.as_object().is_none_or(|m|m.len()!=fields.len()||fields.iter().any(|k|!m.contains_key(*k)))
  ||c["chain_id"]!=a.chain_id{return Err("R1 context is not a closed network-bound selection".into())}
 let purpose=match scope{"initial"=>"GENESIS_NODE","formation"=>"FORMATION_AUTHENTICATION","runtime"=>"NODE_ENROLLMENT",_=>return Err("Unsupported R1 user-validator scope".into())};
 if c["purpose"]!=purpose{return Err("R1 creation is limited to user-validator identities".into())}
 if scope=="formation"{
  if !c["target_namespace"].is_null()||c["allowed_roles"]!=json!(["formation_authentication"]){return Err("Formation scope permits only its dedicated authentication identity".into())}
 }else if c["target_namespace"]!="synv1"{
  return Err("R1 user-validator namespace must be the typed synv1 namespace".into())
 }
 let s=if scope=="runtime"{&c["genesis_selection"]}else{&c["nic_selection"]};
 let keys:&[&str]=if scope=="runtime"{&["managed_root","core_path","approvals_path","pinned_bootstrap_input_path","pinned_bootstrap_input_sha256","profile_catalog_path","profile_catalog_sha256","expected_nic_hex","expected_genesis_hex"]}
 else{&["managed_root","approvals_path","pinned_bootstrap_input_path","pinned_bootstrap_input_sha256","profile_catalog_path","profile_catalog_sha256","expected_nic_hex"]};
 if s.as_object().is_none_or(|m|m.len()!=keys.len()||keys.iter().any(|k|!m.contains_key(*k))){return Err("R1 trust selection has unknown or missing fields".into())}
 if scope!="formation"{
  let roles:Vec<String>=serde_json::from_value(c["allowed_roles"].clone()).map_err(|_|"Invalid R1 roles")?;
  if !unique(&roles,5,|s|matches!(s,"node_birth_root"|"consensus"|"transport/public"|"transport/private"|"transport/service")){return Err("Unsupported R1 validator roles".into())}
 }
 if scope!="runtime"{for k in ["selected_slots","custody_object_refs"]{
  let values:Vec<String>=serde_json::from_value(c[k].clone()).map_err(|_|"Invalid R1 slot selection")?;
  if !unique(&values,64,|s|!s.is_empty()&&s.len()<=120&&s.is_ascii()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_./:-".contains(&b))){return Err("R1 slot selection is unbounded or duplicated".into())}
 }}
 let prefix="tmp/controller/authorization/inputs/r1/";
 if s["managed_root"]!=target.root||s["expected_nic_hex"]!=a.nic_hex
  ||s["pinned_bootstrap_input_path"]!=format!("{prefix}birth.json")
  ||s["pinned_bootstrap_input_sha256"]!=a.bootstrap_input_sha256
  ||s["profile_catalog_path"]!=format!("{prefix}profile-catalog.cbor")
  ||s["profile_catalog_sha256"]!=a.catalog_sha256
  ||s["approvals_path"]!=format!("{prefix}{}",if scope=="runtime"{"genesis-approvals.json"}else{"nic-approvals.json"}){
  return Err("R1 trust inputs differ from independently accepted network roots".into())
 }
 if scope!="runtime"&&c["profile_catalog_commitment_hex"]!=a.profile_catalog_commitment_hex{return Err("R1 catalog commitment differs from release acceptance".into())}
 if scope=="runtime"&&s["core_path"]!=format!("{prefix}genesis-core.cbor"){return Err("R1 Genesis path differs".into())}
 Ok(())
}
fn validate_document(doc:&Value,target:&Target,now:u64)->Result<Document,String>{
 if doc.as_object().is_none_or(|o|o.len()!=15)||doc["profile"]!=PROFILE||!doc["genesis_pins"].is_null(){
  return Err("Unsupported exact R1 user-validator authorization".into())
 }
 let mut base=doc.clone();base.as_object_mut().unwrap().remove("r1_creation");
 base["profile"]=json!(super::PROFILE);base["artifacts"]=json!({});
 if let Some(requests)=base["requests"].as_array_mut(){
  for r in requests{
   let permitted=match r["operation"].as_str(){
    Some("r1_identity_generate")=>true,
    Some("r1_identity_prove")=>matches!(doc["r1_creation"]["scope"].as_str(),Some("initial"|"runtime")),
    Some("r1_identity_rebind")=>doc["r1_creation"]["scope"]=="runtime",
    _=>false,
   };
   if !permitted{return Err("R1 operation differs from its exact native phase".into())}
   r["operation"]=json!("identity_generate");
  }
 }
 let base_raw=base.to_string();
 let d=validate(&base_raw,target,&digest(base_raw.as_bytes()),now)?;
 if target.kind=="local"{
  let machine=read(Path::new("/etc/machine-id"),128)?;
  if d.target.machine_id_sha256.as_deref()!=Some(digest(&machine).as_str()){return Err("Local R1 target identity differs".into())}
 }
 Ok(d)
}
pub(super) fn prepare(path:&Path,target:&Target)->Result<Prepared,String>{
 let raw=read(path,65536)?;
 // Reuse closed legacy target validation only for unchanged target fields.
 // The privileged writer independently rejects duplicate original JSON fields.
 let doc=serde_json::from_slice::<Unique>(&raw).map_err(|_|"Invalid or duplicate R1 authorization JSON")?.0;
 let d=validate_document(&doc,target,SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"Clock unavailable")?.as_secs())?;
 let artifacts=doc["artifacts"].as_object().filter(|m|m.len()>=4&&m.len()<=6).ok_or("Missing exact R1 public artifacts")?;
 let directory=path.parent().ok_or("R1 authorization requires a parent directory")?;
 let mut encoded=BTreeMap::new();let mut acceptance=None;
 for (name,p) in artifacts{
  let expected=p.as_str().filter(|s|pin(s)).ok_or("Invalid R1 artifact digest")?;
  let bytes=read(&directory.join(name),artifact_limit(name).ok_or("Unsupported R1 artifact")?)?;
  if digest(&bytes)!=expected{return Err("R1 artifact differs from its exact authorization".into())}
  if name==ACCEPTANCE{
   node_bootstrap::authenticate_r1_creation_release(&doc["manifest_sha256"].as_str().unwrap_or(""),expected)?;
   acceptance=Some((expected.to_owned(),checked_record(&bytes,&doc)?,std::str::from_utf8(&bytes).map_err(|_|"Acceptance must be UTF8")?.to_owned()));
  }
  encoded.insert(name.clone(),STANDARD.encode(bytes.as_slice()));
 }
 let (acceptance_sha,a,acceptance_document)=acceptance.ok_or("Independently approved R1 release acceptance is unavailable")?;
 selection(&doc,target,&a)?;
 let scope=doc["r1_creation"]["scope"].as_str().unwrap();
 let required=if scope=="runtime"{vec!["r1/birth.json","r1/profile-catalog.cbor","r1/genesis-core.cbor","r1/genesis-approvals.json",ACCEPTANCE]}
 else{vec!["r1/birth.json","r1/profile-catalog.cbor","r1/nic-approvals.json",ACCEPTANCE]};
 if artifacts.len()!=required.len()||required.iter().any(|n|!artifacts.contains_key(*n)){return Err("R1 phase requires its exact closed public artifact subset".into())}
 let text=std::str::from_utf8(&raw).map_err(|_|"Authorization must be UTF8")?;
 let sha=digest(&raw);let wire=Zeroizing::new(serde_json::to_vec(&json!({"authorization":text,"artifacts":encoded})).map_err(|_|"Cannot encode R1 scope")?);
 if wire.len()>12*1024*1024{return Err("R1 authorization transfer exceeds bound".into())}
 Ok(Prepared{wire,sha256:sha.clone(),document:text.into(),host_key:d.target.host_key,continuation:None,runtime_profile_sha256:None,
 r1_stage_approval:None,r1_acceptance_document:Some(acceptance_document),r1_acceptance_sha256:Some(acceptance_sha.clone()),r1_nic_hex:Some(a.nic_hex.clone()),summary:json!({
 "sha256":sha,"sequence":d.sequence,"expires_at":d.expires_at,"release_id":d.release_id,"manifest_sha256":d.manifest_sha256,
 "network_id":d.network_id,"chain_id":a.chain_id,"node_name":d.node_name,"requests":doc["requests"],
 "r1_creation_scope":scope,"nic_hex":a.nic_hex,"profile_catalog_commitment_hex":a.profile_catalog_commitment_hex,
 "release_acceptance_sha256":acceptance_sha,"creation_authority_granted":false})})
}
pub(super) fn verify_saved(document:&str,target:&Target,expected:&str,record:&str)->Result<Value,String>{
 if document.len()>65536||record.len()>16384||!pin(expected)||digest(document.as_bytes())!=expected{return Err("Saved R1 installation origin differs".into())}
 let doc=serde_json::from_str::<Unique>(document).map_err(|_|"Invalid saved R1 origin")?.0;
 let expires=doc["expires_at"].as_u64().filter(|n|*n>0).ok_or("Missing R1 origin expiry")?;
 validate_document(&doc,target,expires-1)?;
 let hash=digest(record.as_bytes());
 if doc["artifacts"][ACCEPTANCE]!=hash{return Err("Saved R1 acceptance differs".into())}
 node_bootstrap::authenticate_r1_creation_release(doc["manifest_sha256"].as_str().ok_or("Missing release pin")?,&hash)?;
 let a=checked_record(record.as_bytes(),&doc)?;selection(&doc,target,&a)?;
 Ok(doc)
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn duplicate_authorization_fields_are_rejected_recursively(){
  for raw in [r#"{"profile":"a","profile":"b"}"#,r#"{"context":{"purpose":"a","purpose":"b"}}"#]{assert!(serde_json::from_str::<Unique>(raw).is_err())}
  assert!(serde_json::from_str::<Unique>(r#"{"context":{"purpose":"a"},"version":1}"#).is_ok());
 }
 #[test]fn acceptance_is_exact_and_not_a_candidate_flag(){
 let mut d=json!({"release_id":"release","manifest_sha256":"a".repeat(64),"chain_id":9969,"artifacts":{"r1/birth.json":"b".repeat(64),"r1/profile-catalog.cbor":"c".repeat(64)},"r1_creation":{"scope":"initial"}});
 let a=json!({"schema":"nodenetwork-r1-creation-release-acceptance-v1","release_id":"release","manifest_sha256":"a".repeat(64),"target":"linux-x86_64","chain_id":"9969","nic_hex":"d".repeat(128),"profile_catalog_commitment_hex":"e".repeat(128),"bootstrap_input_sha256":"b".repeat(64),"catalog_sha256":"c".repeat(64),"allowed_scopes":["initial"],"qualification_evidence_sha256":["f".repeat(64)]});
 assert!(checked_record(&serde_json::to_vec(&a).unwrap(),&d).is_ok());
 d["r1_creation"]["scope"]=json!("runtime");assert!(checked_record(&serde_json::to_vec(&a).unwrap(),&d).is_err());
 d["r1_creation"]["scope"]=json!("initial");
 let mut bad=a.clone();bad["accepted"]=json!(true);assert!(checked_record(&serde_json::to_vec(&bad).unwrap(),&d).is_err());
 bad=a.clone();bad["qualification_evidence_sha256"]=json!([]);assert!(checked_record(&serde_json::to_vec(&bad).unwrap(),&d).is_err());
 assert!(node_bootstrap::authenticate_r1_creation_release(&"a".repeat(64),&"f".repeat(64)).is_err());
 }
}

pub(super) fn decode_public_json(raw:&[u8])->Result<Value,String>{serde_json::from_slice::<Unique>(raw).map(|v|v.0).map_err(|_|"Invalid or duplicate public identity JSON".into())}
