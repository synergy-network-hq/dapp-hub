// Public observations never grant enrollment, installation or signing authority.
export const CANARY_PROFILE = Object.freeze({
 id:'posy-canary', name:'PoSy Canary', chainId:99999,
 rpc:'https://canary-rpc.synergy-network.io',
});

export function nodeNetworkTarget(value) {
 if(value?.kind==='local')return {kind:'local',root:'/opt/Synergy'};
 if(value?.kind!=='remote' || typeof value.host!=='string')throw new Error('Choose this machine or a remote host.');
 const host=value.host.trim().toLowerCase();
 const ipv6=/^\[[0-9a-f:]+\]$/.test(host);
 const hostname=host.length<=253 && host.split('.').every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
 if(!host || !(ipv6||hostname))throw new Error('Enter a hostname or IP address without credentials, paths or commands.');
 try {new URL(`https://${host}`);}catch{throw new Error('Invalid remote hostname or IP address.');}
 const port=value.port==null||value.port===''?22:Number(value.port);
 if(!Number.isInteger(port)||port<1||port>65535)throw new Error('Enter an SSH port between 1 and 65535.');
 return {kind:'remote',host,...(port!==22?{port}:{}),root:'/opt/Synergy'};
}

export async function readNodeNetwork(request, profile, signal) {
 if (Number(profile.chainId) === 9969) {
   throw new Error('Chain 9969 operator telemetry requires the managed R1 native read transport and a selected release coordinate. This Portal SDK exposes only the legacy RPC reader.');
 }
 const options={endpoint:profile.rpc,signal};
 const chain=await request('synergy_chainStatus',[],options);
 if (!Number.isSafeInteger(chain?.chain_id) || chain.chain_id!==Number(profile.chainId)) {
  throw new Error(`Network mismatch: expected chain ${profile.chainId}. No node operations are authorized.`);
 }
 const names=['node','posy','sync'];
 const results=await Promise.allSettled(names.map(name=>request(`synergy_${name}Status`,[],options)));
 const observations={}, errors={};
 results.forEach((result,index)=>{
  if(result.status==='fulfilled') observations[names[index]]=result.value;
  else errors[names[index]]=String(result.reason?.message||result.reason);
 });
 return {chain,observations,errors,checkedAt:Date.now()};
}

export const R5_BASELINE=Object.freeze({release_id:'synergy-linux-389c509e47e55219',manifest_sha256:'43eae3fdc42a2bff9e0ba2fa369d708fb60d14e90c6e18a6f344f5071c6cb23b'});
export function releaseParameters(form) {
 const release_id = form.release_id;
 const manifest_sha256 = form.manifest_sha256;
 if (typeof release_id !== 'string' || !/^[a-zA-Z0-9._-]{1,128}$/.test(release_id) ||
     typeof manifest_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(manifest_sha256)) {
   throw new Error('Enter an approved release ID and exact manifest SHA-256.');
 }
 return {release_id,manifest_sha256};
}

export function validatorDraft(profile) {
 return {release_id:'',manifest_sha256:'',network_id:'',chain_id:String(profile.chainId),node_name:''};
}

export function localValidatorReceipt(receipt, profile) {
 if (receipt?.installed !== true) return null;
 const chain = receipt.chainId;
 const chainReported = Number.isSafeInteger(chain) && chain > 0;
 const roleReported = typeof receipt.role === 'string' && receipt.role.trim().length > 0;
 const role = roleReported ? receipt.role.trim() : null;
 const digest = typeof receipt.packageSha256 === 'string' && /^[0-9a-f]{64}$/.test(receipt.packageSha256);
 const observed = typeof receipt.networkId === 'string' && receipt.networkId.trim().length > 0;
 if ((chainReported && chain !== Number(profile.chainId)) || (roleReported && role.toLowerCase() !== 'validator')) {
   return 'The local installation receipt identifies another chain or role.';
 }
 if (!chainReported || !roleReported || !digest || !observed) {
   return 'The local installation receipt is missing a chain ID, role, incarnation or package digest.';
 }
 return 'The local receipt reports the selected chain and Validator role. Release trust, incarnation and admission still require verification.';
}

export function controllerOperation(target,operation,{validatorSetupChainId}={}){
 const entry=target?.operations?.find(row=>row.operation===operation);
 if(entry?.available!==true)return {available:false,blocker:entry?.blocker||'Inspect an enrolled target to establish controller capabilities.'};
 // The validator installation workflow targets a specific role. General
 // management delegates role-specific eligibility to the enrolled controller.
 if ([9969,469].includes(Number(validatorSetupChainId)) && ['start','restart'].includes(operation)) {
  if(target.installed!==true || target.installed_role!=='validator') {
   return {available:false,blocker:'Inspect an installed Validator to start it from Validator setup. Use Management for other enrolled roles.'};
  }
 }
 return {available:true,blocker:null};
}
export function installParameters(form, selectedChainId){
 const chain_id=Number(form.chain_id);
 if (!/^[1-9][0-9]*$/.test(String(form.chain_id)) || !Number.isSafeInteger(chain_id)||chain_id<=0)throw new Error('Enter a nonzero safe integer chain ID.');
 if (selectedChainId !== undefined && chain_id !== Number(selectedChainId)) throw new Error('Installation chain does not match the selected network.');
 if(!/^[a-z0-9][a-z0-9_-]{1,127}$/.test(form.network_id||''))throw new Error('Enter the exact approved network incarnation.');
 if(!/^[a-zA-Z0-9_-]{1,64}$/.test(form.node_name||''))throw new Error('Enter a node name using letters, digits, underscores or hyphens.');
 return {...releaseParameters(form),network_id:form.network_id,chain_id,node_name:form.node_name};
}

// Only the target service controller supplies these observations. Membership
// and reward settlement require separate authenticated protocol records.
export function serviceProgress(operation, result) {
 if (!['register', 'commission', 'health'].includes(operation)) return null;
 const unavailable = 'Unreported';
 const flag = value => value === true ? 'Yes' : value === false ? 'No' : unavailable;
 if (operation === 'register') {
   const services = result?.registered;
   return {
     'Registered service units': Array.isArray(services) && services.every(s => typeof s === 'string' && s.length > 0) ?
       new Set(services).size : unavailable,
     'Services started': flag(result?.services_started),
     'Boot enabled': flag(result?.boot_enabled),
   };
 }
 if (operation === 'commission') {
   return {
     'Custody commissioned': flag(result?.commissioned),
     ...(result?.profile === 'current_r1' ? {
       'Commissioning profile':'current_r1',
       'Native runtime permissions verified':flag(result.native_runtime_permissions_verified),
       'Private custody copied':flag(result.private_custody_copied)
     } : {}),
     'Consensus process started': flag(result?.consensus_started),
     'Production approval reported': flag(result?.production_approved),
   };
 }
 if (result?.schema_version !== 1 || !Array.isArray(result.services)) return {'Service health':unavailable};
 if (!result.services.length) return {'Service health':'No service observations returned'};
 const token = value => typeof value === 'string' && /^[a-z][a-z0-9_-]{0,63}$/i.test(value) ? value : unavailable;
 return {'Observed services':result.services.map(service => ({
   service:token(service?.id),state:token(service?.state),health:token(service?.health),readiness:token(service?.readiness),
 }))};
}
