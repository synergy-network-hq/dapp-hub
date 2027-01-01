import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {communityTarget,ownerRef,readProgress,retryDelay} from '../src/community-registration.js';

const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const profile={chainId:9969,genesisHash:'a2'.repeat(48),nic:'b8'.repeat(64),profileSet:'d3'.repeat(64)};
const owner='synw'+'ba'.repeat(20);
const wallet={...ownerRef(owner),full_commitment:'13'.repeat(32)};
const validator='synv1'+'02'.repeat(20);
const request='09'.repeat(16);
const pin='ea'.repeat(32);
const context=prior=>({owner,profile,prior});
const inactive={active:false,preflight_available:true,condition_code:'READY',installed:false,
 review_sha256:pin,role_root:'/home/test/synergy',release_id:'release',arch:'x86_64',platform:'linux'};
const active={active:true,request_id:request,status:'PENDING_EVIDENCE',condition_code:'OWNER_WALLET_REQUIRED',
 chain_id:'9969',stage:'identity',observed_generation:'1',validator_id:validator,evidence_refs:[],submission_started:false};
function quote(intent='abcd',generation='3'){
 const op=sha(Buffer.from(request+intent,'hex'));
 const tx={chain_id:'9969',nic_hex:profile.nic,genesis_digest:profile.genesisHash,profile_set:profile.profileSet,
  owner_wallet:wallet,validator_id:validator,operation_id:op,request_id:request,operation:'validator_lifecycle',intent_bytes:intent};
 return {...active,stage:'registration',observed_generation:generation,condition_code:'WALLET_APPROVAL_REQUIRED',
  operation_id:op,owner_wallet:wallet,wallet_request_json:JSON.stringify(tx)};
}
const offered=quote();
const {wallet_request_json:json,...retained}=offered;
const tx=JSON.parse(json);
const submitted={...retained,submission_started:true,observed_generation:'4',condition_code:'SUBMISSION_UNKNOWN',status:'OUTCOME_UNKNOWN'};
const hash='f0'.repeat(48);
const record={receipt_verified:true,record_verified:true,validator_id:validator,owner_wallet:wallet,
 transaction_digest:'0x'+hash,transaction_id:'syntxn'+Buffer.from(hash,'hex').toString('base64url'),
 finalized_height:'9007199254740995',state_root:'0x'+'ff'.repeat(48),block_digest:'0x'+'ab'.repeat(48)};
const success={...submitted,status:'SUCCEEDED',condition_code:'REGISTRATION_VERIFIED',observed_generation:'5',registration:record};
const rejected=(value,prior)=>assert.rejects(readProgress(value,context(prior)),/UNVERIFIED_RESPONSE|OWNER_CHANGED/);

test('Uses the role home on the selected computer and rechecks outstanding work with D17 backoff',()=>{
 assert.deepEqual(communityTarget({kind:'remote',host:'validator',roleAccount:'test',port:2222,root:'/opt/synergy'}),
  {kind:'remote',host:'validator',roleAccount:'test',port:2222,root:''});
 assert.deepEqual(communityTarget({kind:'local'}),{kind:'local',root:''});
 assert.equal(communityTarget({kind:'monitor'}),null);
 assert.equal(communityTarget({kind:'remote',host:'validator',guest:{}}),null);
 assert.deepEqual([0,1,2,3,4,5,6].map(retryDelay),[1000,2000,4000,8000,16000,30000,30000]);
});
test('A signed installer is a review, and a lost reply cannot reset an accepted request',async()=>{
 const ready=await readProgress(inactive,context());
 assert.equal(ready.review_sha256,pin);
 await rejected({...inactive,review_sha256:undefined});
 const pending=await readProgress({active:true,status:'OUTCOME_UNKNOWN',stage:'installation',request_id:request,
  selected_owner:ownerRef(owner),evidence_refs:[],condition_code:'RECONCILE_REQUEST',review_sha256:pin,chain_id:'9969'},context(ready));
 assert(!pending.registration);
 await rejected(inactive,pending);
 await rejected({...offered,request_id:'42'.repeat(16)},pending);
 await rejected({...offered,owner_wallet:{...wallet,text:'synw'+'aa'.repeat(20)}},pending);
 const next=await readProgress(offered,context(pending));
 assert.equal(next.offer.requestSha256,sha(json));
});
test('A slow installation stays on the original job until the authenticated role is ready',async()=>{
 const ready=await readProgress(inactive,context());
 const running={active:true,status:'RUNNING',stage:'installation',request_id:request,
  selected_owner:ownerRef(owner),evidence_refs:[],condition_code:'PROVISIONING',chain_id:'9969'};
 const installing=await readProgress(running,{...context(ready),started:true});
 assert.equal(installing.review_sha256,undefined);
 const identity=await readProgress({...running,stage:'identity'},context(installing));
 const complete=await readProgress(offered,context(identity));
 assert.deepEqual(complete.offer,(await readProgress(offered,{...context(ready),started:true})).offer);
 await rejected({...running,review_sha256:pin},installing);
 await rejected({...running,request_id:'42'.repeat(16)},installing);
 await rejected({...running,validator_id:validator},installing);
 await rejected({...running,observed_generation:'0',submission_started:false},installing);
 await rejected(running,complete);
 const resume=await readProgress({...running,status:'OUTCOME_UNKNOWN',condition_code:'RECONCILE_REQUEST',
  review_sha256:pin},context(installing));
 assert.equal(resume.request_id,request);
 assert.equal(resume.review_sha256,pin);
});
test('Offline identity needs no owner. A pending owner may resolve only to the selected account',async()=>{
 const identity=await readProgress(active,{profile,owner:null});
 const pending=await readProgress({...active,stage:'registration',condition_code:'OWNER_PROOF_PENDING',
  selected_owner:ownerRef(owner),observed_generation:'2'},context(identity));
 assert.equal(pending.offer,undefined);
 assert.equal((await readProgress(offered,context(pending))).offer.requestJson,json);
 await rejected({...pending,selected_owner:ownerRef('synw'+'23'.repeat(20))},identity);
 await rejected({...offered,selected_owner:ownerRef(owner)},pending);
 await rejected({...offered,submission_started:true},pending);
});
test('The typed Wallet review binds every coordinate, exact original and operation digest',async()=>{
 for(const change of [{profile_set:'0'.repeat(128)},{chain_id:'1266'},{nic_hex:'1'.repeat(128)},
  {genesis_digest:'3'.repeat(96)},{validator_id:'synv1'+'0'.repeat(40)},{request_id:'2'.repeat(32)},
  {owner_wallet:{...wallet,full_commitment:'b'.repeat(64)}},{operation:'transfer'},{intent_bytes:'f1'},{extra:'x'}])
  await rejected({...offered,wallet_request_json:JSON.stringify({...tx,...change})});
 for(const raw of [' {}',json+'\n','{"chain_id":"9969",'+json.slice(1),'{'])
  await rejected({...offered,wallet_request_json:raw});
});
test('Only exact unsubmitted withdrawal links allow a new quote through an account refresh',async()=>{
 const first=await readProgress(offered,context());
 const previous={prior_operation_id:first.operation_id,prior_request_sha256:sha(json)};
 const pending={...active,...previous,stage:'registration',condition_code:'OWNER_APPROVAL_STALE',
  selected_owner:ownerRef(owner),observed_generation:'4'};
 const next={...quote('deab','5'),...previous};
 for(const change of [{prior_request_sha256:'aa'.repeat(32)},{prior_operation_id:'bb'.repeat(32)},
  {observed_generation:'3'},{prior_request_sha256:undefined},{selected_owner:undefined}])
  await rejected({...pending,...change},first);
 await rejected(quote('deab','5'),first);
 const refresh=await readProgress(pending,context(first));
 assert(!refresh.offer);
 const renewed=await readProgress(next,context(refresh));
 assert.notEqual(renewed.offer.requestSha256,first.offer.requestSha256);
 assert.equal(renewed.offer.requestSha256,(await readProgress(next,context(first))).offer.requestSha256);
 await rejected({...next,owner_wallet:{...wallet,full_commitment:'ca'.repeat(32)}},refresh);
 await rejected({...next,prior_operation_id:'cd'.repeat(32)},refresh);
 await rejected(next,await readProgress(submitted,context(first)));
});
test('A delayed Wallet response retains the original operation until receipt and record are verified',async()=>{
 const first=await readProgress(offered,context());
 const lost=await readProgress({...retained,submission_started:undefined,status:'OUTCOME_UNKNOWN',
  condition_code:'DELIVERY_UNKNOWN'},context(first));
 assert.equal(lost.reviewedSha,sha(json));
 assert.equal(lost.offer,undefined);
 const accepted=await readProgress(submitted,context(lost));
 assert(!accepted.registration);
 await rejected({...offered,observed_generation:'5'},accepted);
 const final=await readProgress(success,context(accepted));
 assert.equal(final.registration.finalized_height,'9007199254740995');
 assert.deepEqual((await readProgress(success,context())).registration,record);
 await rejected({...submitted,observed_generation:'6'},final);
});
test('Rejects premature success, mismatched or incomplete evidence and loss of continuity',async()=>{
 for(const change of [{receipt_verified:false},{record_verified:false},{transaction_id:'syntxn'},
  {validator_id:validator+'a'},{owner_wallet:{...wallet,full_commitment:'ef'.repeat(32)}},
  {block_digest:'ab'},{state_root:null},{finalized_height:'0'},{finalized_height:'18446744073709551616'}])
  await rejected({...success,registration:{...record,...change}},submitted);
 for(const change of [{registration:undefined},{submission_started:false},{condition_code:'SUBMISSION_UNKNOWN'},
  {status:'PENDING_EVIDENCE'},{observed_generation:'1'},{stage:'identity'},{request_id:'52'.repeat(16)}])
  await rejected({...success,...change},submitted);
});
