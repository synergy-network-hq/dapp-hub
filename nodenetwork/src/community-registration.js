import {localSha256} from './local-sha256.js';

const hex=(value,n)=>typeof value==='string'&&value.length===n&&/^[0-9a-f]+$/.test(value);
const digest=value=>typeof value==='string'&&value.startsWith('0x')&&hex(value.slice(2),96);
const decimal=value=>typeof value==='string'&&/^(0|[1-9][0-9]{0,19})$/.test(value)&&BigInt(value)<(1n<<64n);
const bytes=value=>Uint8Array.from(value.match(/../g),pair=>parseInt(pair,16));
const own=(object,keys)=>!!object&&typeof object==='object'&&!Array.isArray(object)
 &&Object.keys(object).sort().join(',')===keys;
const equalOwner=(a,b)=>a?.text===b?.text&&a?.kind==='0'&&b?.kind==='0'&&a?.full_commitment===b?.full_commitment;
const stateNames=new Set(['ACCEPTED','RUNNING','PENDING_EVIDENCE','SUCCEEDED','REJECTED','CANCELLED','OUTCOME_UNKNOWN']);
export const terminalStatus=status=>['SUCCEEDED','CANCELLED','REJECTED'].includes(status);
export const walletAddress=value=>typeof value==='string'&&/^synw[0-9a-fA-F]{40}$/.test(value);
export const ownerRef=text=>({kind:'0',text});
export const retryDelay=attempt=>[1000,2000,4000,8000,16000][attempt]??30000;
export function communityTarget(selected){
 if(!selected||selected.guest)return null;
 if(selected.kind==='local')return {kind:'local',root:''};
 if(selected.kind!=='remote'||!selected.host)return null;
 return {kind:'remote',host:selected.host,port:selected.port??22,roleAccount:selected.roleAccount||'synergy',root:''};
}
function expect(ok){if(!ok)throw Error('UNVERIFIED_RESPONSE');}
function transactionId(hash){
 return 'syntxn'+btoa(String.fromCharCode(...bytes(hash.slice(2)))).replaceAll('+','-').replaceAll('/','_');
}

// The native controller authenticates possession and the finality evidence.
// Keep renderer actions pinned to the exact review and the selected operation.
export async function registrationOffer(progress,profile){
 const raw=progress.wallet_request_json;
 expect(typeof raw==='string'&&raw.length>0&&raw.length<=128*1024);
 let tx;
 try{tx=JSON.parse(raw);}catch{throw Error('UNVERIFIED_RESPONSE');}
 expect(own(tx,'chain_id,genesis_digest,intent_bytes,nic_hex,operation,operation_id,owner_wallet,profile_set,request_id,validator_id')
  &&JSON.stringify(tx)===raw&&tx.operation==='validator_lifecycle'&&tx.chain_id==='9969'
  &&Number(profile.chainId)===9969&&hex(tx.nic_hex,128)&&tx.nic_hex===profile.nic
  &&hex(tx.genesis_digest,96)&&tx.genesis_digest===profile.genesisHash
  &&hex(tx.profile_set,128)&&tx.profile_set===profile.profileSet
  &&own(tx.owner_wallet,'full_commitment,kind,text')&&equalOwner(tx.owner_wallet,progress.owner_wallet)
  &&hex(tx.request_id,32)&&hex(tx.operation_id,64)&&tx.validator_id===progress.validator_id&&tx.request_id===progress.request_id
  &&tx.operation_id===progress.operation_id&&typeof tx.intent_bytes==='string'&&/^(?:[0-9a-f]{2})+$/.test(tx.intent_bytes));
 const [operationId,requestSha256]=await Promise.all([
  localSha256(bytes(tx.request_id+tx.intent_bytes)),localSha256(new TextEncoder().encode(raw))
 ]);
 expect(operationId===tx.operation_id);
 return {chainId:9969,genesisHash:tx.genesis_digest,requestJson:raw,requestSha256};
}

export async function readProgress(value,{profile,owner,prior,started=false}){
 expect(value&&typeof value.active==='boolean');
 if(!value.active){
  expect(!started&&!prior?.active&&!value.registration&&!value.status&&typeof value.preflight_available==='boolean');
  if(value.preflight_available){
   expect(value.condition_code==='READY'&&hex(value.review_sha256,64)&&typeof value.installed==='boolean'
    &&[value.platform,value.arch,value.role_root,value.release_id].every(v=>typeof v==='string'&&v.length>0&&!/[\u0000-\u001f]/.test(v)));
  }
  return value;
 }
 expect(value.chain_id==='9969'&&stateNames.has(value.status)&&['installation','identity','registration'].includes(value.stage)
  &&hex(value.request_id,32)&&(!prior?.active||prior.request_id===value.request_id)
  &&Array.isArray(value.evidence_refs)&&value.evidence_refs.every(ref=>hex(ref,64))
  &&typeof value.condition_code==='string'&&/^[A-Z0-9_]{1,64}$/.test(value.condition_code)
   );
 const selected=value.selected_owner;
 const resolved=value.owner_wallet;
 expect(selected===undefined||own(selected,'kind,text')&&!resolved);
 if(resolved!==undefined)expect(own(resolved,'full_commitment,kind,text')&&hex(resolved.full_commitment,64));
 const account=selected??resolved;
 if(account){
  expect(account.kind==='0'&&walletAddress(account.text));
  if(account.text!==owner)throw Error('OWNER_CHANGED');
 }
 const localOnly=value.observed_generation===undefined;
 if(value.condition_code==='PROVISIONING'){
  expect(localOnly&&value.status==='RUNNING'&&['installation','identity'].includes(value.stage)
   &&!resolved&&value.validator_id===undefined&&value.operation_id===undefined
   &&value.review_sha256===undefined&&value.submission_started===undefined&&value.evidence_refs.length===0);
 }else if(localOnly){
  expect(value.status==='OUTCOME_UNKNOWN'&&['RECONCILE_REQUEST','DELIVERY_UNKNOWN'].includes(value.condition_code)
   &&!resolved&&!value.validator_id&&!value.operation_id&&!value.submission_started);
 }else{
  const lostReply=value.status==='OUTCOME_UNKNOWN'&&value.condition_code==='DELIVERY_UNKNOWN'
   &&value.operation_id&&!value.wallet_request_json&&value.submission_started===undefined;
  expect(decimal(value.observed_generation)&&(typeof value.submission_started==='boolean'||lostReply)
   &&(!selected||value.stage==='registration'));
 }
 if(value.condition_code==='OWNER_WALLET_REQUIRED'){
  expect(!account&&value.stage==='identity'&&value.status==='PENDING_EVIDENCE'&&!!value.validator_id);
 }
 if(value.review_sha256!==undefined||value.condition_code==='RECONCILE_REQUEST')
  expect(hex(value.review_sha256,64)&&['RECONCILE_REQUEST','OWNER_WALLET_REQUIRED'].includes(value.condition_code));
 if(value.validator_id!==undefined)expect(/^synv1[0-9a-fA-F]{40}$/.test(value.validator_id));
 if(value.operation_id!==undefined)
  expect(hex(value.operation_id,64)&&resolved&&value.stage==='registration'&&value.validator_id);
 if(value.submission_started)expect(value.operation_id&&!value.wallet_request_json);
 const previous=value.prior_operation_id;
 const previousSha=value.prior_request_sha256;
 if(previous!==undefined||previousSha!==undefined)
  expect(hex(previous,64)&&hex(previousSha,64)&&previous!==value.operation_id&&(value.operation_id||selected)&&!localOnly);
 // The authenticated worker can retire a stale, unsubmitted quote. Keep the
 // original Wallet commitment through its intervening proof refresh. A
 // different quote always needs a new review, even for this same account.
 let reviewedSha,boundOwner=resolved;
 if(prior?.active){
  if(prior.validator_id)expect(value.validator_id===prior.validator_id);
  const before=prior.owner_wallet??prior.selected_owner;
  if(before)expect(before.text===account?.text);
  if(prior.boundOwner){
   expect(!resolved||equalOwner(resolved,prior.boundOwner));
   boundOwner=prior.boundOwner;
  }
  if(prior.observed_generation!==undefined)
   expect(!localOnly&&BigInt(value.observed_generation)>=BigInt(prior.observed_generation));
  if(prior.submission_started)expect(value.submission_started);
  if(terminalStatus(prior.status))expect(value.status===prior.status);
  if(prior.operation_id&&prior.operation_id!==value.operation_id){
   expect(!prior.submission_started&&!value.submission_started&&previous===prior.operation_id
    &&(!prior.reviewedSha||previousSha===prior.reviewedSha)
    &&BigInt(value.observed_generation)>BigInt(prior.observed_generation));
  }else{
   if(prior.prior_operation_id)
    expect(previous===prior.prior_operation_id&&previousSha===prior.prior_request_sha256);
   if(prior.operation_id)reviewedSha=prior.reviewedSha;
  }
 }
 const r=value.registration;
 expect((value.status==='SUCCEEDED')===(r!==undefined));
 if(r||value.wallet_request_json!==undefined){
  expect(value.stage==='registration'&&value.validator_id&&hex(value.operation_id,64)
   &&hex(value.owner_wallet.full_commitment,64)&&decimal(value.observed_generation));
 }
 if(r){
  expect(value.condition_code==='REGISTRATION_VERIFIED'&&value.submission_started&&!value.wallet_request_json&&r?.receipt_verified===true&&r.record_verified===true
   &&r.validator_id===value.validator_id&&equalOwner(r.owner_wallet,value.owner_wallet)
   &&digest(r.transaction_digest)&&transactionId(r.transaction_digest)===r.transaction_id
   &&decimal(r.finalized_height)&&r.finalized_height!=='0'&&digest(r.block_digest)&&digest(r.state_root));
 }
 let offer;
 if(value.wallet_request_json!==undefined){
  expect(!terminalStatus(value.status));
  offer=await registrationOffer(value,profile);
  if(reviewedSha)expect(reviewedSha===offer.requestSha256);
  reviewedSha=offer.requestSha256;
 }
 return {...value,offer,boundOwner,reviewedSha};
}
