// Public observations never grant enrollment, installation or signing authority.
import {rpcReadinessObservation} from '@synergy-network/dapp-data-view/protocol-observations';
import {confirmReportedGenesis,genesisDigest,readTestnetIdentity} from './genesis-pin.js';
import {isCurrentCanaryReadProfile,canaryRuntimeObservation} from './canary-runtime.js';
export const CANARY_PROFILE = Object.freeze({
 id:'posy-canary', name:'PoSy Canary', chainId:99999,
 rpc:'https://canary-rpc.synergy-network.io',
});

export function nodeNetworkTarget(value) {
 if(value?.root!==undefined&&value.root!=='/opt/synergy')throw Error('Saved validator root is unsupported; recover the original configuration before selecting a target.');
 if(value?.kind==='local'&&value.roleAccount!=null)throw Error('Local setup uses your signed-in account.');
 if(value?.kind==='local'&&value.guest!=null)throw Error('Managed guest requires its physical host.');
 if(value?.kind==='local')return {kind:'local',root:'/opt/synergy'};
 if(value?.kind!=='remote' || typeof value.host!=='string')throw new Error('Choose this machine or a remote host.');
 const host=value.host.trim().toLowerCase();
 const ipv6=/^\[[0-9a-f:]+\]$/.test(host);
 const hostname=host.length<=253 && host.split('.').every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
 if(!host || !(ipv6||hostname))throw new Error('Enter a hostname or IP address without credentials, paths or commands.');
 try {new URL(`https://${host}`);}catch{throw new Error('Invalid remote hostname or IP address.');}
 const rawPort=value.port;
 if(rawPort!=null&&typeof rawPort!=='string'&&typeof rawPort!=='number')throw Error('SSH port must be a decimal number.');
 if(typeof rawPort==='string'&&rawPort!==''&&!/^[0-9]{1,5}$/.test(rawPort))throw Error('SSH port must contain decimal digits only.');
 const port=rawPort==null||rawPort===''?22:Number(rawPort);
 if(!Number.isInteger(port)||port<1||port>65535)throw new Error('Enter an SSH port between 1 and 65535.');
 const target={kind:'remote',host,...(port!==22?{port}:{}),root:'/opt/synergy'};
 if(value.roleAccount!=null){
  if(typeof value.roleAccount!=='string'||!/^[a-zA-Z0-9_.][a-zA-Z0-9_.-]*$/.test(value.roleAccount)||['.','..'].includes(value.roleAccount))
   throw Error('Enter the SSH account name without an address or password.');
  target.roleAccount=value.roleAccount;
 }
 if(value.guest!=null){const g=value.guest;if(!g||Object.keys(g).sort().join(',')!=='create_request_sha256,guest_id,ssh_host_fingerprint,ssh_host_public_key'||!/^[a-z][a-z0-9-]{0,31}$/.test(g.guest_id)||!/^[a-f0-9]{64}$/.test(g.create_request_sha256)||!/^ssh-ed25519 [A-Za-z0-9+/]{68}$/.test(g.ssh_host_public_key)||!/^SHA256:[A-Za-z0-9+/]{43}$/.test(g.ssh_host_fingerprint))throw Error('Saved managed guest identity is malformed; no direct endpoint is inferred.');target.guest={...g};}
 return target;
}

export function nodeNetworkObservationScope(profile,permitted) {
 return JSON.stringify([profile.id,profile.rpc,profile.chainId,profile.networkKey,profile.genesisHash??null,permitted]);
}

export async function readNodeNetwork(request, profile, signal) {
 const expected=Number(profile.chainId),pin=genesisDigest(profile.genesisHash);
 if(profile.genesisHash!=null&&!pin)throw Error('The configured observation Genesis pin is invalid.');
 signal?.throwIfAborted();
 const options={endpoint:profile.rpc,signal};
 const chain=await request('synergy_chainStatus',[],options);
 signal?.throwIfAborted();
 const currentTestnet=expected===9969;
 if (currentTestnet ? chain?.chain_id!=='9969' : !Number.isSafeInteger(chain?.chain_id)||chain.chain_id!==expected) {
  throw new Error(`Network mismatch: expected chain ${expected}. No node operations are authorized.`);
 }
 const chainReceivedAt=Date.now();
 let reportedNetwork=null,canaryRuntime=null;
 let reportedHeight=null;
 if(currentTestnet){
  reportedNetwork=await readTestnetIdentity(request,profile,signal);
  reportedHeight=await request('synergy_blockNumber',[],options);
  signal?.throwIfAborted();
  if(typeof reportedHeight!=='string'||!/^(0|[1-9][0-9]*)$/.test(reportedHeight))
   throw Error('The Core RPC did not report a block height.');
 }else if(isCurrentCanaryReadProfile(profile)){
  const value=await request('synergy_chainTelemetry',{},options);
  signal?.throwIfAborted();
  canaryRuntime=canaryRuntimeObservation(value,profile);
  reportedNetwork={chainId:canaryRuntime.chainId,network:canaryRuntime.networkId,genesis:canaryRuntime.genesisHash};
 }else if(pin){
  const readiness=await request('synergy_getReadiness',[],options);
  signal?.throwIfAborted();
  const report=rpcReadinessObservation(readiness,expected);
  confirmReportedGenesis(report.chain.genesis,pin);
  reportedNetwork=report.chain;
 }
 const names=['node','posy','sync'];
 const results=await Promise.allSettled(names.map(async name=>{
  const value=await request(`synergy_${name}Status`,[],options);
  if(!value||typeof value!=='object'||Array.isArray(value))throw new Error(`${name} status response is unavailable or unsupported; no healthy or empty state is inferred.`);
  return {value,receivedAt:Date.now()};
 }));
 signal?.throwIfAborted();
 const observations={}, errors={},receivedAt={};
 results.forEach((result,index)=>{
  if(result.status==='fulfilled'){observations[names[index]]=result.value.value;receivedAt[names[index]]=result.value.receivedAt;}
  else errors[names[index]]=String(result.reason?.message||result.reason);
 });
 return {chain,chainReceivedAt,configuredGenesis:pin,reportedNetwork,reportedHeight,canaryRuntime,observations,receivedAt,errors,checkedAt:Date.now()};
}

export const R5_BASELINE=Object.freeze({release_id:'synergy-linux-389c509e47e55219',manifest_sha256:'43eae3fdc42a2bff9e0ba2fa369d708fb60d14e90c6e18a6f344f5071c6cb23b'});
export function controllerOperation(target,operation){
 const unavailable={available:false,blocker:'Inspect an enrolled target to establish unambiguous controller capabilities.'};
 if(!Array.isArray(target?.operations)||target.operations.length>128)return unavailable;
 const matches=target.operations.filter(row=>row&&typeof row==='object'&&!Array.isArray(row)&&row.operation===operation);
 if(matches.length!==1)return unavailable;
 const entry=matches[0];
 return entry.available===true||(target.engineeringContinuation===true&&entry.engineeringContinuation===true)?{available:true,blocker:null}:{available:false,blocker:typeof entry.blocker==='string'&&entry.blocker.length>0&&entry.blocker.length<=512&&!/[\u0000-\u001f\u007f]/.test(entry.blocker)?entry.blocker:unavailable.blocker};
}
export const validReleaseId=value=>typeof value==='string'&&value.length>0&&value.length<=128&&!/[^a-zA-Z0-9._-]/.test(value);
const releaseFields=[
 ['release_id','Release ID',validReleaseId,'Enter the approved release ID using letters, digits, dots, underscores or hyphens.'],
 ['manifest_sha256','Manifest SHA-256',value=>typeof value==='string'&&value.length===64&&!/[^0-9a-f]/.test(value),'Enter the exact 64-character lowercase manifest SHA-256.'],
];
const checkFields=(fields,form)=>fields.map(([field,label,accept,message])=>({field,label,valid:accept(form?.[field]),message}));
export const releaseReferenceChecks=form=>checkFields(releaseFields,form);
export const validInstallNetworkId=value=>typeof value==='string'&&value.length>=2&&value.length<=128
 && /^[a-z0-9]/.test(value)&&!/[^a-z0-9_-]/.test(value);
export const validNetworkChainId = value => typeof value === 'string'
 && /^[1-9][0-9]{0,19}$/.test(value) && BigInt(value) <= 18446744073709551615n;
export const validInstallNodeName=value=>typeof value==='string'&&value.length>=1&&value.length<=64
 && !/[^a-zA-Z0-9_-]/.test(value);

export function provisioningChecks(form){
 return checkFields([
  ...releaseFields,
  ['network_id','Network incarnation',validInstallNetworkId,'Enter the exact approved network incarnation.'],
  ['chain_id','Chain ID',value=>typeof value==='string'&&value.length<=16&&/^[1-9]/.test(value)&&!/\D/.test(value)&&Number.isSafeInteger(Number(value)),'Enter a positive safe integer chain ID in decimal digits without leading zeros.'],
  ['node_name','Node name',validInstallNodeName,'Enter a node name using up to 64 letters, digits, underscores or hyphens.'],
 ],form);
}
export function installParameters(form){
 const failed=provisioningChecks(form).find(check=>!check.valid);if(failed)throw Error(failed.message);
 return {release_id:form.release_id,manifest_sha256:form.manifest_sha256,network_id:form.network_id,chain_id:Number(form.chain_id),node_name:form.node_name};
}

export function upgradeParameters(form){
 const failed=releaseReferenceChecks(form).find(check=>!check.valid);
 if(failed)throw Error(failed.message);
 return {release_id:form.release_id,manifest_sha256:form.manifest_sha256};
}

export function sameUpgradeParameters(first,second){
 return Boolean(first&&second&&releaseReferenceChecks(first).every(check=>check.valid)
  &&first.release_id===second.release_id&&first.manifest_sha256===second.manifest_sha256);
}
