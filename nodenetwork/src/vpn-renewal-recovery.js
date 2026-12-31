// Display only closed native renewal evidence; this projection grants no authority.
const pin=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const identifier=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{1,100}$/.test(v);
const publicKey=v=>{try{return typeof v==='string'&&/^[A-Za-z0-9+/]{43}=$/.test(v)&&atob(v).length===32&&btoa(atob(v))===v;}catch{return false;}};
const common=['format','binding','provider_sha256','account_id','reauthorization_sha256','request_sha256','original_enrollment_sha256','original_server_binding_sha256','wireguard_public_key','setup_key_id','name','intent_sha256','unused_verified','setup_key_absent','peer_absence_verified'];
function exact(value,keys){
 if(!value||typeof value!=='object'||Array.isArray(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return false;
 const descriptors=Object.getOwnPropertyDescriptors(value),own=Reflect.ownKeys(descriptors);
 return own.length===keys.length&&keys.every(key=>Object.hasOwn(descriptors,key)&&Object.hasOwn(descriptors[key],'value')&&descriptors[key].enumerable);
}
export function vpnRenewalRecoveryView(value,operation){
 const observation=operation==='renew_inspect',cancel=operation==='renew_cancel_unused';
 const fail=()=>{throw Error('Unsupported exact unused VPN renewal evidence. Read the original operation; do not retry issuance.');};
 if(!observation&&!cancel)fail();
 const keys=observation?[...common,'schema','setup_key_present','cancellation_pending','cancellation_verified','mutation_performed']:common;
 if(!exact(value,keys))fail();
 const binding=value.binding,bindingKeys=['target_sha256','manifest_sha256','formation_sha256','network_id','chain_id'];
 if(!exact(binding,bindingKeys)&&!exact(binding,[...bindingKeys,'attempt_sha256']))fail();
 if(!['target_sha256','manifest_sha256','formation_sha256'].every(k=>pin(binding[k]))||Object.hasOwn(binding,'attempt_sha256')&&!pin(binding.attempt_sha256)||typeof binding.network_id!=='string'||!/^[A-Za-z0-9_.-]{1,128}$/.test(binding.network_id)||!Number.isSafeInteger(binding.chain_id)||binding.chain_id<1)fail();
 if(value.format!=='nodenetwork-vpn-renewal-unused-cancellation-v1'||!['provider_sha256','reauthorization_sha256','request_sha256','original_enrollment_sha256','original_server_binding_sha256','intent_sha256'].every(k=>pin(value[k]))||!identifier(value.account_id)||!identifier(value.setup_key_id)||typeof value.name!=='string'||!/^nn-[0-9a-f]{60}$/.test(value.name)||!publicKey(value.wireguard_public_key)||value.peer_absence_verified!==true)fail();
 if(observation){
  if(value.schema!=='nodenetwork-vpn-renewal-unused-observation-v1'||value.mutation_performed!==false||!['setup_key_present','setup_key_absent','unused_verified','cancellation_pending','cancellation_verified'].every(k=>typeof value[k]==='boolean')||value.setup_key_present===value.setup_key_absent||value.unused_verified!==(value.setup_key_present||value.cancellation_pending)||value.cancellation_verified&&(!value.cancellation_pending||!value.setup_key_absent))fail();
  return Object.fromEntries(['reauthorization_sha256','setup_key_id','setup_key_present','setup_key_absent','unused_verified','peer_absence_verified','cancellation_pending','cancellation_verified','mutation_performed'].map(k=>[k,value[k]]));
 }
 if(value.unused_verified!==true||value.setup_key_absent!==true)fail();
 return Object.fromEntries(['reauthorization_sha256','setup_key_id','unused_verified','setup_key_absent','peer_absence_verified'].map(k=>[k,value[k]]));
}
